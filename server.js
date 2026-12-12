"use strict";
/* PYQPulse — SSC CGL DEST typing test (pyqpulse.in)
   Static page + account API: email-OTP login, MongoDB users/attempts. */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { MongoClient, ObjectId } = require("mongodb");
const nodemailer = require("nodemailer");

const PORT = Number(process.env.PORT || 3010);
const MONGO_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.MONGODB_DB || "pyqpulse";
const SECRET = process.env.SESSION_SECRET || "pyqpulse-dev-secret";
const INDEX = path.join(__dirname, "index.html");

if (!MONGO_URI) { console.error("MONGODB_URI is not set"); process.exit(1); }

const client = new MongoClient(MONGO_URI, { maxPoolSize: 5 });
let db;
async function connectDb() {
  await client.connect();
  db = client.db(DB_NAME);
  await db.collection("users").createIndex({ email: 1 }, { unique: true });
  await db.collection("otps").createIndex({ email: 1 }, { unique: true });
  await db.collection("otps").createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  await db.collection("sessions").createIndex({ tokenHash: 1 }, { unique: true });
  await db.collection("sessions").createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  await db.collection("attempts").createIndex({ userId: 1, createdAt: -1 });
  console.log("MongoDB connected:", DB_NAME);
}

const mailer = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: String(process.env.SMTP_SECURE || "false") === "true",
  auth: process.env.SMTP_USER
    ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    : undefined,
});
const MAIL_FROM = process.env.SMTP_FROM || "hello@upscone.in";

const sha = (s) => crypto.createHash("sha256").update(SECRET + ":" + s).digest("hex");
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const normEmail = (e) => String(e || "").trim().toLowerCase();

function sendJson(res, code, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 65536) req.destroy(); });
    req.on("end", () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error("bad json")); }
    });
    req.on("error", reject);
  });
}
function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
async function currentUser(req) {
  const token = cookies(req).pyq_session;
  if (!token) return null;
  const session = await db.collection("sessions").findOne({
    tokenHash: sha(token), expiresAt: { $gt: new Date() },
  });
  if (!session) return null;
  return db.collection("users").findOne({ _id: session.userId });
}
const publicUser = (u) => ({ name: u.name || "", email: u.email });

/* simple per-email/IP rate limit for OTP requests */
const otpHits = new Map();
function rateLimited(key) {
  const now = Date.now();
  const hits = (otpHits.get(key) || []).filter((t) => now - t < 10 * 60 * 1000);
  hits.push(now);
  otpHits.set(key, hits);
  return hits.length > 5;
}

async function requestOtp(req, res) {
  const { email: rawEmail, name } = await readBody(req);
  const email = normEmail(rawEmail);
  if (!EMAIL_RE.test(email)) return sendJson(res, 400, { ok: false, error: "Enter a valid email address." });
  const ip = req.headers["x-real-ip"] || req.socket.remoteAddress || "";
  if (rateLimited(email) || rateLimited("ip:" + ip))
    return sendJson(res, 429, { ok: false, error: "Too many OTP requests. Please wait a few minutes." });

  const otp = String(crypto.randomInt(100000, 1000000));
  await db.collection("otps").updateOne(
    { email },
    { $set: { email, hash: sha(email + ":" + otp), attempts: 0,
              expiresAt: new Date(Date.now() + 10 * 60 * 1000), createdAt: new Date() } },
    { upsert: true }
  );
  const displayName = String(name || "").trim().slice(0, 80);
  await mailer.sendMail({
    from: `PYQPulse <${MAIL_FROM}>`,
    to: email,
    subject: `${otp} is your PYQPulse OTP`,
    text: `Hello${displayName ? " " + displayName : ""},\n\nYour PYQPulse OTP is ${otp}. It is valid for 10 minutes.\n\nIf you did not request this, please ignore this email.\n\nPYQPulse — SSC CGL Typing Test\nhttps://pyqpulse.in`,
    html: `<div style="font-family:Arial,sans-serif;color:#17233b">
      <div style="background:#1a3a5f;color:#fff;padding:14px 18px;font-size:18px;font-weight:bold">PYQPulse — SSC CGL Typing Test</div>
      <div style="padding:18px;border:1px solid #d7dee9">
        <p>Hello${displayName ? " " + displayName : ""},</p>
        <p>Your OTP is:</p>
        <p style="font-size:32px;font-weight:bold;letter-spacing:6px;color:#1a3a5f">${otp}</p>
        <p>Valid for 10 minutes. If you did not request this, please ignore this email.</p>
        <p><a href="https://pyqpulse.in">pyqpulse.in</a></p>
      </div></div>`,
  });
  return sendJson(res, 200, { ok: true });
}

/* ---- password auth: OTP only for registration + reset ---- */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}
function checkPassword(password, stored) {
  if (!stored || !stored.startsWith("scrypt:")) return false;
  const [, salt, hash] = stored.split(":");
  const calc = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(calc, Buffer.from(hash, "hex"));
}
async function checkOtp(email, code) {
  if (!/^\d{6}$/.test(code)) return "Enter the 6-digit OTP sent to your email.";
  const rec = await db.collection("otps").findOne({ email });
  if (!rec || rec.expiresAt < new Date()) return "OTP expired. Please request a new OTP.";
  if (rec.attempts >= 5) return "Too many wrong attempts. Please request a new OTP.";
  if (rec.hash !== sha(email + ":" + code)) {
    await db.collection("otps").updateOne({ email }, { $inc: { attempts: 1 } });
    return "Wrong OTP. Please check and try again.";
  }
  await db.collection("otps").deleteOne({ email });
  return null;
}
async function startSession(res, user) {
  const token = crypto.randomBytes(32).toString("hex");
  await db.collection("sessions").insertOne({
    tokenHash: sha(token), userId: user._id,
    expiresAt: new Date(Date.now() + 30 * 24 * 3600 * 1000), createdAt: new Date(),
  });
  return sendJson(res, 200, { ok: true, user: publicUser(user) }, {
    "Set-Cookie": `pyq_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${30 * 24 * 3600}`,
  });
}
function validPassword(res, password) {
  if (typeof password !== "string" || password.length < 8) {
    sendJson(res, 400, { ok: false, error: "Password must be at least 8 characters." });
    return false;
  }
  return true;
}

async function register(req, res) {
  const { email: rawEmail, otp, name, password } = await readBody(req);
  const email = normEmail(rawEmail);
  if (!EMAIL_RE.test(email)) return sendJson(res, 400, { ok: false, error: "Enter a valid email address." });
  if (!validPassword(res, password)) return;
  const existing = await db.collection("users").findOne({ email });
  if (existing && existing.passwordHash)
    return sendJson(res, 400, { ok: false, error: "Account already exists. Please login with your password." });
  const otpError = await checkOtp(email, String(otp || "").trim());
  if (otpError) return sendJson(res, 400, { ok: false, error: otpError });
  const displayName = String(name || "").trim().slice(0, 80);
  const now = new Date();
  await db.collection("users").updateOne(
    { email },
    { $set: { passwordHash: hashPassword(password), lastLoginAt: now,
              ...(displayName ? { name: displayName } : {}) },
      $setOnInsert: { email, createdAt: now, ...(displayName ? {} : { name: "" }) } },
    { upsert: true }
  );
  const user = await db.collection("users").findOne({ email });
  return startSession(res, user);
}

async function login(req, res) {
  const { email: rawEmail, password } = await readBody(req);
  const email = normEmail(rawEmail);
  const ip = req.headers["x-real-ip"] || req.socket.remoteAddress || "";
  if (rateLimited("login:" + email) || rateLimited("login-ip:" + ip))
    return sendJson(res, 429, { ok: false, error: "Too many login attempts. Please wait a few minutes." });
  const user = EMAIL_RE.test(email) ? await db.collection("users").findOne({ email }) : null;
  if (!user) return sendJson(res, 400, { ok: false, error: "No account with this email. Please register first." });
  if (!user.passwordHash)
    return sendJson(res, 400, { ok: false, error: "No password set for this account. Use Forgot Password to set one." });
  if (!checkPassword(String(password || ""), user.passwordHash))
    return sendJson(res, 400, { ok: false, error: "Wrong password. Please try again." });
  await db.collection("users").updateOne({ _id: user._id }, { $set: { lastLoginAt: new Date() } });
  return startSession(res, user);
}

async function resetPassword(req, res) {
  const { email: rawEmail, otp, password } = await readBody(req);
  const email = normEmail(rawEmail);
  if (!EMAIL_RE.test(email)) return sendJson(res, 400, { ok: false, error: "Enter a valid email address." });
  if (!validPassword(res, password)) return;
  const user = await db.collection("users").findOne({ email });
  if (!user) return sendJson(res, 400, { ok: false, error: "No account with this email. Please register first." });
  const otpError = await checkOtp(email, String(otp || "").trim());
  if (otpError) return sendJson(res, 400, { ok: false, error: otpError });
  await db.collection("users").updateOne(
    { _id: user._id },
    { $set: { passwordHash: hashPassword(password), lastLoginAt: new Date() } }
  );
  await db.collection("sessions").deleteMany({ userId: user._id });
  return startSession(res, user);
}

async function saveAttempt(req, res) {
  const user = await currentUser(req);
  if (!user) return sendJson(res, 401, { ok: false, error: "Please login first." });
  const b = await readBody(req);
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const doc = {
    userId: user._id, email: user.email, createdAt: new Date(),
    passageId: String(b.passageId || "").slice(0, 60),
    passageTitle: String(b.passageTitle || "").slice(0, 160),
    mode: String(b.mode || "cgl").slice(0, 30),
    category: String(b.category || "UR").slice(0, 20),
    durationSec: num(b.durationSec), keyDepressions: num(b.keyDepressions),
    grossWpm: num(b.grossWpm), netWpm: num(b.netWpm), kdph: num(b.kdph),
    accuracy: num(b.accuracy), errorPercent: num(b.errorPercent),
    fullMistakes: num(b.fullMistakes), halfMistakes: num(b.halfMistakes),
    correctWords: num(b.correctWords), incorrectWords: num(b.incorrectWords),
    missedWords: num(b.missedWords), extraWords: num(b.extraWords),
    backspaces: num(b.backspaces),
    perMinute: Array.isArray(b.perMinute)
      ? b.perMinute.slice(0, 30).map((m) => ({
          minute: num(m && m.minute), grossWpm: num(m && m.grossWpm),
          netWpm: num(m && m.netWpm), keyDepressions: num(m && m.keyDepressions),
        }))
      : [],
    qualified: Boolean(b.qualified),
  };
  const r = await db.collection("attempts").insertOne(doc);
  return sendJson(res, 200, { ok: true, id: String(r.insertedId) });
}

async function listAttempts(req, res) {
  const user = await currentUser(req);
  if (!user) return sendJson(res, 401, { ok: false, error: "Please login first." });
  const attempts = await db.collection("attempts")
    .find({ userId: user._id }).sort({ createdAt: -1 }).limit(50).toArray();
  return sendJson(res, 200, {
    ok: true,
    attempts: attempts.map((a) => ({ ...a, _id: String(a._id), userId: undefined })),
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    const p = url.pathname;
    if (p === "/api/health") return sendJson(res, 200, { ok: true, db: Boolean(db) });
    if (p === "/api/auth/request-otp" && req.method === "POST") return await requestOtp(req, res);
    if (p === "/api/auth/register" && req.method === "POST") return await register(req, res);
    if (p === "/api/auth/login" && req.method === "POST") return await login(req, res);
    if (p === "/api/auth/reset-password" && req.method === "POST") return await resetPassword(req, res);
    if (p === "/api/auth/me" && req.method === "GET") {
      const user = await currentUser(req);
      return user ? sendJson(res, 200, { ok: true, user: publicUser(user) })
                  : sendJson(res, 401, { ok: false });
    }
    if (p === "/api/auth/logout" && req.method === "POST") {
      const token = cookies(req).pyq_session;
      if (token) await db.collection("sessions").deleteOne({ tokenHash: sha(token) });
      return sendJson(res, 200, { ok: true }, {
        "Set-Cookie": "pyq_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
      });
    }
    if (p === "/api/attempts" && req.method === "POST") return await saveAttempt(req, res);
    if (p === "/api/attempts" && req.method === "GET") return await listAttempts(req, res);
    if (p.startsWith("/api/")) return sendJson(res, 404, { ok: false, error: "Not found" });

    /* static site (single page) */
    const html = await fs.promises.readFile(INDEX);
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin",
    });
    return res.end(html);
  } catch (err) {
    console.error(err);
    return sendJson(res, 500, { ok: false, error: "Something went wrong. Please try again." });
  }
});

connectDb()
  .then(() => server.listen(PORT, "127.0.0.1", () => console.log("PYQPulse listening on", PORT)))
  .catch((err) => { console.error("MongoDB connection failed", err.message); process.exit(1); });

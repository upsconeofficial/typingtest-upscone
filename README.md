# SSC CGL Typing Test — typingtest.upscone.in

Standalone SSC CGL DEST typing-test website (separate from UPSCOne web/native repos).

- Exact exam-style interface: navy/grey TCS iON look, candidate panel, Time Left timer
- CGL DEST: 15 minutes, ~2,000 key depressions, auto-submit at zero
- 24 CGL-pattern passages + CHSL 10-min and 5/10-min practice modes
- SSC result & analysis: gross/net WPM + KDPH, accuracy, error %, full/half mistakes,
  qualified/not-qualified by category, word-by-word comparison, per-minute chart

## Deploy (Oracle VM)
Static site served by nginx from `/opt/apps/typingtest`.

```bash
cd /opt/apps/typingtest && ./deploy.sh
```

DNS: GoDaddy A record `typingtest` -> Oracle VM IP. HTTPS via certbot after DNS resolves.

#!/usr/bin/env bash
set -euo pipefail
cd /opt/apps/typingtest
git pull --ff-only
npm install --omit=dev --no-audit --no-fund
sudo systemctl restart pyqpulse
sleep 2
curl -fsS http://127.0.0.1:3010/api/health
echo
echo "pyqpulse.in deployed: $(git rev-parse --short HEAD)"

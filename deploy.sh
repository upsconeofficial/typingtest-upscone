#!/usr/bin/env bash
set -euo pipefail
cd /opt/apps/typingtest
git pull --ff-only
sudo nginx -t
sudo systemctl reload nginx
curl -fsS -H "Host: typingtest.upscone.in" http://127.0.0.1/ >/dev/null
echo "typingtest.upscone.in deployed: $(git rev-parse --short HEAD)"

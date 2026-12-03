#!/usr/bin/env bash
# Run AS the hosting user, from the repo checkout:  deploy/deploy.sh chat-api.example.com
set -euo pipefail
API_HOST=${1:?usage: deploy.sh <api-hostname>}
cd "$(dirname "$0")/.."
mkdir -p ~/apps/silentchat/data ~/.config/containers/systemd ~/.config/systemd/user
podman build -f deploy/backend.Containerfile -t silentchat-backend .
podman build -f deploy/web.Containerfile --build-arg VITE_SERVER_URL="https://$API_HOST" -t silentchat-web web-react
if [ ! -f ~/apps/silentchat/backend.env ]; then
  sed "s/CHANGE_ME_openssl_rand_hex_32/$(openssl rand -hex 32)/" deploy/backend.env.example > ~/apps/silentchat/backend.env
  chmod 600 ~/apps/silentchat/backend.env
fi
cp deploy/*.container ~/.config/containers/systemd/
cp deploy/cloudflared.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user reset-failed silentchat-backend silentchat-web 2>/dev/null || true
systemctl --user restart silentchat-backend silentchat-web
echo OK

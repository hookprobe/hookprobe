#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Sign-in with a real browser through every part, down to a MySQL that is thrown away.
# Needs podman or docker, node, and Playwright with its Chromium (PLAYWRIGHT_FROM: a folder with node_modules).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
export PLAYWRIGHT_FROM=${PLAYWRIGHT_FROM:-$root/os/kernel/tools/mc-e2e} CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$here/target}
if [ -z "${IDSTORE_TEST_PORT:-}" ]; then
  exec "$root/onboarding/identity-store/tests/with-mysql.sh" "$0"
fi
for c in "$here" "$root/onboarding/identity-store"; do (cd "$c" && cargo +stable build -q --locked --target x86_64-unknown-linux-gnu); done
bin=$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/debug
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; umask 077
free() { python3 -Ic 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
web=$(free); store=$(free)
public=$("$bin/identity-store" keygen "$tmp/key")
printf test-only > "$tmp/password"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=signin.example" -addext "subjectAltName=DNS:signin.example" \
  -keyout "$tmp/tls.key" -out "$tmp/tls.pem" 2>/dev/null
openssl x509 -in "$tmp/tls.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 > "$tmp/spki"
cat > "$tmp/conf" <<CONF
listen = 127.0.0.1:$store
heqk = $("$bin/iam-e2e" public)
key_file = $tmp/key
db_host = localhost
db_port = $IDSTORE_TEST_PORT
db_user = connector
db_password_file = $tmp/password
db_ca = $IDSTORE_TEST_CA
CONF
node "$here/browser.mjs" "$bin/iam-e2e" "$bin/identity-store" "$web" "$store" "$public" "$tmp"

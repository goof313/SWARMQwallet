#!/usr/bin/env bash
# Rebuilds vendor/crypto.js, the bundled crypto the wallet signs with.
#
# The wallet vendors its crypto rather than pulling it from a CDN: a wallet
# should not put a third party in the path of its own signing code, and this
# way it works offline.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP="$(mktemp -d)"
cd "$TMP"
npm init -y >/dev/null
npm install @noble/post-quantum@0.8.1 @noble/hashes@2.5.1 @scure/base@2.5.1 esbuild >/dev/null

cat > entry.mjs <<'ENTRY'
export { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
export { blake3 } from '@noble/hashes/blake3.js';
export { bech32m } from '@scure/base';
ENTRY

npx esbuild entry.mjs --bundle --format=esm --minify --target=es2022 \
  --outfile="$OLDPWD/vendor/crypto.js"
echo "rebuilt vendor/crypto.js"

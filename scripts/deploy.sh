#!/bin/bash
set -e
# Full deploy: contract → WASM → frontend → Cloudflare Pages

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY_TREE="${NEAR_PW_DEPLOY_TREE:-/tmp/near-passkey-wallet-gh}"
# Pin wrangler to the repo-local install — bare npx downloads unsigned
# latest code at deploy time (scan hsf_4ee6139d).
WRANGLER="$REPO_ROOT/node_modules/.bin/wrangler"
[ -x "$WRANGLER" ] || { echo "✗ local wrangler missing — run npm i in $REPO_ROOT first"; exit 1; }

# Integrity (scan hsf_8436653b): a fixed /tmp path ships whatever sits in it.
# Only deploy from OUR checkout: correct origin, clean tree, on main, up to date.
cd "$DEPLOY_TREE"
remote=$(git remote get-url origin 2>/dev/null || true)
case "$remote" in
  *near-passkey-wallet*) ;;
  *) echo "✗ $DEPLOY_TREE is not a near-passkey-wallet checkout (origin: ${remote:-none})"; exit 1 ;;
esac
[ -z "$(git status --porcelain)" ] || { echo "✗ deploy tree has uncommitted changes"; exit 1; }
branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = "main" ] || { echo "✗ deploy tree on '$branch', not main"; exit 1; }
git fetch origin main --quiet
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "✗ deploy tree is not origin/main HEAD"; exit 1; }

echo "🔨 Building contract..."
cd "$DEPLOY_TREE/wallet-contract"
cargo near build non-reproducible-wasm --no-abi --no-default-features --features contract,webauthn-p256

echo "📦 Building frontend..."
cd "$DEPLOY_TREE"
npm run build

echo "📦 Copying WASM to dist..."
cp target/near/defuse_wallet/defuse_wallet.wasm dist/wallet-p256.wasm
sha256sum dist/wallet-p256.wasm

echo "☁️  Deploying to Cloudflare Pages..."
"$WRANGLER" pages deploy dist --project-name=near-passkey-wallet

echo "✅ Done! New accounts will use the updated contract."
echo "   WASM hash: $(sha256sum dist/wallet-p256.wasm | cut -d' ' -f1)"
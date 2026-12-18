#!/usr/bin/env bash
# Pull, install, build (serv00-safe), restart standalone 9router.
set -euo pipefail

APP_ROOT="${NINEROUTER_APP_ROOT:-$HOME/apps/9router}"
BUILD_CPUS="${NINEROUTER_BUILD_CPUS:-2}"
BRANCH="${NINEROUTER_GIT_BRANCH:-master}"

export PATH="${HOME}/.npm-global/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}"

cd "$APP_ROOT"
echo "==> git pull origin $BRANCH"
git pull origin "$BRANCH"
echo "==> npm install"
npm install
echo "==> npm run build (NINEROUTER_BUILD_CPUS=$BUILD_CPUS)"
export NINEROUTER_BUILD_CPUS="$BUILD_CPUS"
npm run build
echo "==> restart"
exec "$(dirname "$0")/restart.sh"
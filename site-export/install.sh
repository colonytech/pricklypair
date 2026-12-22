#!/bin/sh
# pricklypair 0.3.0 / self-hosted installer
# Works without root. All application state stays under the operator account.
set -eu
umask 077
VERSION='0.3.0'
PACKAGE_SHA256='86668de520c73413ab2fbe8189c147531b82976274d02ce493655da33155dc7e'
BASE_URL="${PRICKLYPAIR_DOWNLOAD_BASE:-https://github.com/colonytech/pricklypair/releases/download/v0.3.0}"
PREFIX="${PRICKLYPAIR_PREFIX:-${HOME:?}/.local/share/pricklypair}"
BIN="${PRICKLYPAIR_BIN:-${HOME:?}/.local/bin}"

fail() { printf 'pricklypair: %s\n' "$*" >&2; exit 1; }
fetch() { curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2" || fail "download failed: $1"; }
verify_sha256() {
  file=$1
  expected=$2
  if command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$file" | awk '{print $1}')
  elif command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$file" | awk '{print $1}')
  else fail 'SHA-256 verification requires shasum or sha256sum'
  fi
  [ "$expected" = "$actual" ] || fail "digest mismatch for $file"
}
[ -n "$HOME" ] || fail 'HOME must be set'
command -v curl >/dev/null 2>&1 || fail 'curl is required'
command -v tar >/dev/null 2>&1 || fail 'tar is required'
mkdir -p "$PREFIX" "$BIN"
chmod 700 "$PREFIX" || true
STAGE=$(mktemp -d "$PREFIX/.stage.XXXXXX") || fail 'cannot create local install staging'
clean() { rm -rf "$STAGE"; }
trap clean EXIT HUP INT TERM
NODE=''
NPM=''
if command -v node >/dev/null 2>&1; then
  major=$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || printf 0)
  if [ "$major" -ge 24 ] && command -v npm >/dev/null 2>&1; then
    NODE=$(command -v node)
    NPM=$(command -v npm)
  fi
fi
if [ -z "$NODE" ]; then
  printf 'Installing isolated Node.js runtime for pricklypair.\n'
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail 'Automatic Node installation supports macOS and Linux; install Node 24 manually.' ;;
  esac
  case "$(uname -m)" in
    arm64|aarch64) arch=arm64 ;;
    x86_64|amd64) arch=x64 ;;
    *) fail 'Unsupported CPU architecture; install Node 24 manually.' ;;
  esac
  NODE_VERSION=v26.13.0
  NODE_NAME="node-${NODE_VERSION}-${os}-${arch}.tar.xz"
  NODE_BASE="https://nodejs.org/dist/${NODE_VERSION}"
  fetch "$NODE_BASE/SHASUMS256.txt" "$STAGE/SHASUMS256.txt"
  expected=$(awk -v n="$NODE_NAME" '$2 == n {print $1}' "$STAGE/SHASUMS256.txt")
  [ -n "$expected" ] || fail 'Official Node archive not present in checksum manifest'
  fetch "$NODE_BASE/$NODE_NAME" "$STAGE/node.tar.xz"
  verify_sha256 "$STAGE/node.tar.xz" "$expected"
  mkdir -p "$STAGE/toolchain"
  tar -xJf "$STAGE/node.tar.xz" -C "$STAGE/toolchain" --strip-components=1
  NODE="$PREFIX/toolchain/bin/node"
  NPM="$PREFIX/toolchain/lib/node_modules/npm/bin/npm-cli.js"
  [ -d "$PREFIX/toolchain" ] || mv "$STAGE/toolchain" "$PREFIX/toolchain"
  export PATH="$PREFIX/toolchain/bin:$PATH"
  NODE="$PREFIX/toolchain/bin/node"
fi

printf 'Downloading pricklypair %s.\n' "$VERSION"
PACKAGE="pricklypair-${VERSION}.tgz"
fetch "$BASE_URL/$PACKAGE" "$STAGE/$PACKAGE"
verify_sha256 "$STAGE/$PACKAGE" "$PACKAGE_SHA256"
mkdir "$STAGE/app"
tar -xzf "$STAGE/$PACKAGE" -C "$STAGE/app" --strip-components=1
[ -f "$STAGE/app/npm-shrinkwrap.json" ] || fail 'Pinned dependency lockfile missing'
printf 'Installing pinned dependencies under your account.\n'
(
  cd "$STAGE/app"
  if [ -f "$NPM" ] && [ -n "$NODE" ]; then
    "$NODE" "$NPM" ci --omit=dev --ignore-scripts --no-audit --no-fund
  else
    "$NPM" ci --omit=dev --ignore-scripts --no-audit --no-fund
  fi
) || fail 'dependency installation failed'
[ -f "$STAGE/app/bin/pricklypair.js" ] || fail 'CLI missing from archive'
chmod 755 "$STAGE/app/bin/pricklypair.js"
if [ -e "$BIN/pricklypair" ] && [ ! -L "$BIN/pricklypair" ]; then
  fail "refusing to replace existing non-symlink: $BIN/pricklypair"
fi
if [ -e "$PREFIX/runtime" ]; then
  mv "$PREFIX/runtime" "$STAGE/previous-runtime"
fi
if ! mv "$STAGE/app" "$PREFIX/runtime"; then
  [ -d "$STAGE/previous-runtime" ] && mv "$STAGE/previous-runtime" "$PREFIX/runtime"
  fail 'failed to install runtime'
fi
if [ "$NODE" = "$PREFIX/toolchain/bin/node" ]; then
  cat > "$PREFIX/runtime/pricklypair" <<'SH'
#!/bin/sh
tool=$(readlink "$0" || printf '%s' "$0")
dir=$(dirname "$tool")
exec "$dir/../toolchain/bin/node" "$dir/bin/pricklypair.js" "$@"
SH
  chmod 755 "$PREFIX/runtime/pricklypair"
  ln -sfn "$PREFIX/runtime/pricklypair" "$BIN/pricklypair"
else
  ln -sfn "$PREFIX/runtime/bin/pricklypair.js" "$BIN/pricklypair"
fi
printf '\npricklypair installed.\n\n'
printf '  %s\n\n' "$BIN/pricklypair"
printf 'NEXT:\n'
printf '  %s init\n' "$BIN/pricklypair"
printf '  %s worker\n' "$BIN/pricklypair"
printf '  %s invite --kind fido --label "my key"\n\n' "$BIN/pricklypair"
printf 'No signup. No hosted secrets. The worker runs under your control.\n'

#!/usr/bin/env bash
# Build the release artifacts: one tarball per (platform, program set) plus checksums.
#
# The three programs are shipped together in every archive because they are one product: the
# control plane, the sharing agent and the consumer client share a wire protocol and a version
# number, and a mismatch between them is the failure mode the protocol is designed to make loud.
# A user who only needs the client still gets a tarball whose other binaries are inert.
#
# Usage: scripts/package.sh [--target <triple>]...
#
# With no arguments, packages the host target. Artifacts land in dist/ and are named
# tether-<version>-<target>.tar.gz (Linux/macOS) or .zip (Windows).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(cargo metadata --format-version 1 --no-deps |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["packages"][0]["version"])')
DIST="$ROOT/dist"
mkdir -p "$DIST"

targets=()
while [ $# -gt 0 ]; do
  case "$1" in
    --target) targets+=("$2"); shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ ${#targets[@]} -eq 0 ]; then
  targets=("$(rustc -vV | sed -n 's/^host: //p')")
fi

# A Windows build needs the mimalloc C sources to see ERROR_COMMITMENT_MINIMUM, which the Ubuntu
# mingw-w64 8.0 headers do not define (Windows SDK has it as 635). Define it for the C compiler only;
# Rust code is unaffected and the constant's value is fixed by the Windows ABI.
cross_env() {
  local target=$1
  if [[ "$target" == *windows* ]]; then
    echo "CFLAGS_${target//-/_}=-DERROR_COMMITMENT_MINIMUM=635"
  fi
}

for target in "${targets[@]}"; do
  echo "==> building $target"
  # shellcheck disable=SC2046
  env $(cross_env "$target") cargo build --release --workspace --target "$target"

  bindir="target/$target/release"
  name="tether-$VERSION-$target"
  stage="$DIST/$name"
  rm -rf "$stage"
  mkdir -p "$stage/bin"

  ext=""
  [[ "$target" == *windows* ]] && ext=".exe"
  for prog in tether tetherd tether-server; do
    src="$bindir/$prog$ext"
    [ -f "$src" ] || { echo "missing $src" >&2; exit 1; }
    cp "$src" "$stage/bin/"
  done

  # Ship the operator-facing pieces with the binaries so an archive is self-contained: the service
  # unit, the compose topology and the deployment guide. A release that is only binaries forces the
  # user back to the repo at the exact moment they are trying to leave it.
  cp deploy/tetherd.service "$stage/"
  cp deploy/docker-compose.host-nginx.yml "$stage/"
  cp deploy/.env.example "$stage/"
  cp docs/DEPLOY.md "$stage/"
  cp README.md "$stage/"
  cp LICENSE "$stage/" 2>/dev/null || true

  # An install note that answers the two questions the docs assume: where do the files go, and what
  # is the shortest path to a working line.
  cat >"$stage/INSTALL.txt" <<EOF
Tether $VERSION — $target

bin/tether-server   control plane (runs in Docker; see docker-compose.host-nginx.yml)
bin/tetherd         sharing agent: install on the machine that owns the credential
bin/tether          consumer client: install on the machine that uses the shared line

Consumer client (the common case)
  1. Put bin/tether on your PATH.
  2. tether login --server https://your-control-plane
  3. tether                 # starts the always-on supervisor and installs autostart
  4. Point your tool at the address the panel shows:
       ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude

Sharing agent (the machine with the credential)
  1. Put bin/tetherd on your PATH.
  2. Create /etc/tether/node.toml (see DEPLOY.md), then:
       sudo cp tetherd.service /etc/systemd/system/
       sudo systemctl enable --now tetherd

Control plane
  See DEPLOY.md and docker-compose.host-nginx.yml.

Every program accepts --version and --help. They are built from one commit and share a wire
protocol, so run matching versions on both ends of a line.
EOF

  if [[ "$target" == *windows* ]]; then
    (cd "$DIST" && zip -qr "$name.zip" "$name")
    rm -rf "$stage"
    echo "    dist/$name.zip"
  else
    tar -C "$DIST" -czf "$DIST/$name.tar.gz" "$name"
    rm -rf "$stage"
    echo "    dist/$name.tar.gz"
  fi
done

# Checksums last, over whatever was produced, so a download can be verified without the repo.
if command -v sha256sum >/dev/null 2>&1; then
  checksum_cmd=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  checksum_cmd=(shasum -a 256)
else
  echo "sha256sum or shasum is required to write checksums" >&2
  exit 1
fi
(cd "$DIST" && "${checksum_cmd[@]}" tether-*.tar.gz tether-*.zip 2>/dev/null >SHA256SUMS || true)
echo "==> dist/SHA256SUMS"
cat "$DIST/SHA256SUMS"

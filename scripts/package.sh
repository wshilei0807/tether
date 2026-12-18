#!/usr/bin/env bash
# Build the release artifacts: one tarball per (platform, program set) plus checksums.
#
# The three programs are shipped together in every archive because they are one product: the
# control plane, the sharing agent and the consumer client share a wire protocol and a version
# number, and a mismatch between them is the failure mode the protocol is designed to make loud.
# A user who only needs the client still gets a tarball whose other binaries are inert.
#
# Usage: scripts/package.sh [--target <triple>]... [--component client|server]
#
# Desktop targets package only the consumer client. The control plane is packaged only for Linux;
# production deployments run it in Ubuntu Docker rather than on Windows or macOS.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(cargo metadata --format-version 1 --no-deps |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["packages"][0]["version"])')
DIST="$ROOT/dist"
mkdir -p "$DIST"

targets=()
component=auto
while [ $# -gt 0 ]; do
  case "$1" in
    --target) targets+=("$2"); shift 2 ;;
    --component) component=${2:?--component needs client or server}; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$component" in auto|client|server) ;; *) echo "--component must be client or server" >&2; exit 2 ;; esac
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
  echo "==> building $target ($component)"
  if [ "$component" = server ] && [[ "$target" != *linux* ]]; then
    echo "server component is only supported for a Linux target (the production server runs in Ubuntu Docker)" >&2
    exit 2
  fi
  selected_component=$component
  if [ "$selected_component" = auto ]; then
    if [[ "$target" == *windows* || "$target" == *apple* ]]; then
      selected_component=client
    else
      selected_component=server
    fi
  fi
  # Build only the component shipped in this archive. In particular, desktop targets must not
  # cross-compile the Ubuntu control plane and node binaries.
  packages=()
  if [ "$selected_component" = client ]; then
    packages=(-p tether-client)
  else
    packages=(-p tether-server -p tether-node)
  fi
  # shellcheck disable=SC2046
  env $(cross_env "$target") cargo build --release "${packages[@]}" --target "$target"

  bindir="target/$target/release"
  name="tether-$VERSION-$target"
  stage="$DIST/$name"
  rm -rf "$stage"
  mkdir -p "$stage/bin"

  ext=""
  [[ "$target" == *windows* ]] && ext=".exe"
  programs=(tether)
  if [ "$selected_component" = server ]; then
    programs=(tether-server tetherd)
  fi
  for prog in "${programs[@]}"; do
    src="$bindir/$prog$ext"
    [ -f "$src" ] || { echo "missing $src" >&2; exit 1; }
    cp "$src" "$stage/bin/"
  done

  # Ship only the operator-facing material relevant to this component. Desktop archives must not
  # suggest that a Windows/macOS user should run the Ubuntu control plane locally.
  if [ "$selected_component" = client ]; then
    cp README.md "$stage/"
    cat >"$stage/INSTALL.txt" <<EOF
Tether $VERSION — $target consumer client

1. Put bin/tether on your PATH.
2. Start PowerShell or Terminal and run:
     tether login --server https://your-control-plane
     tether daemon install
3. Launch a supported Agent through the private line:
     tether app run claude -- claude
     tether app run codex -- codex

The control plane and relay run in Ubuntu Docker. This archive contains only the Windows/macOS
consumer client. See README.md for the supported environment variables and fail-closed behavior.
EOF
  else
    cp deploy/tetherd.service "$stage/"
    cp deploy/docker-compose.host-nginx.yml "$stage/"
    cp deploy/.env.example "$stage/"
    cp docs/DEPLOY.md "$stage/"
    cp README.md "$stage/"
    cp LICENSE "$stage/" 2>/dev/null || true
    cat >"$stage/INSTALL.txt" <<EOF
Tether $VERSION — $target Ubuntu server/node components

The control plane runs in Ubuntu Docker. See docker-compose.host-nginx.yml and DEPLOY.md.
The sharing agent runs on the machine that owns the provider credential.
EOF
  fi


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

#!/usr/bin/env bash
# Render the landing page and publish the release archives into a web root.
#
# Why this exists: the download page used to be a hand-edited `index.html` on the host, outside the
# repository. Its links, its "tether 0.1.0" labels and its file sizes were typed in by hand next to
# a `Cargo.toml` that also carries a version, so a version bump meant a page that quietly handed out
# 404s until somebody remembered to edit the host. This script derives every one of those numbers
# from the artefacts themselves and fails loudly when they disagree with `Cargo.toml`.
#
# Where the archives come from matters more than it looks. A local `dist/` is a rebuild: same source,
# but a different zip timestamp and therefore a different checksum from the archive on the GitHub
# Release. Publishing it silently makes the site and the release disagree, so the default source is
# the Release itself (`--from-release`); `--from dist` exists for testing the page against a local
# build and refuses to install archives that do not match the release.
#
# Usage:
#   scripts/publish-site.sh --webroot /var/www/tether                 # fetch the latest release
#   scripts/publish-site.sh --webroot /var/www/tether --version 0.1.0
#   scripts/publish-site.sh --webroot /var/www/tether --check         # verify the live page agrees
#   scripts/publish-site.sh --webroot /tmp/site --from dist --no-install-archives
#
# Environment:
#   BASE_URL   public origin used in the page's links (default: https://tether.tokensrelay.cn)
#   REFERENCE_DIR
#              use this directory's archives as "the published release" instead of fetching it.
#              Only for offline tests of the comparison; the default is always the real release.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

WEBROOT=""
SOURCE=release
DIST="$ROOT/dist"
BASE_URL=${BASE_URL:-https://tether.tokensrelay.cn}
VERSION=""
CHECK=0
INSTALL_ARCHIVES=1
LINUX_TARGET=x86_64-unknown-linux-gnu
WINDOWS_TARGET=x86_64-pc-windows-gnu
MAC_INTEL_TARGET=x86_64-apple-darwin
MAC_ARM_TARGET=aarch64-apple-darwin

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --webroot) WEBROOT=${2:?--webroot needs a path}; shift 2 ;;
    --dist) DIST=${2:?--dist needs a path}; shift 2 ;;
    --version) VERSION=${2:?--version needs a value}; shift 2 ;;
    --base-url) BASE_URL=${2:?--base-url needs a value}; shift 2 ;;
    --from) SOURCE=${2:?--from needs 'release' or 'dist'}; shift 2 ;;
    --no-install-archives) INSTALL_ARCHIVES=0; shift ;;
    --check) CHECK=1; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[ -n "$WEBROOT" ] || fail "--webroot is required (e.g. /var/www/tether)"
case "$SOURCE" in release|dist) ;; *) fail "--from must be 'release' or 'dist', not '$SOURCE'" ;; esac

TMPL="$ROOT/deploy/www/index.html.tmpl"
[ -f "$TMPL" ] || fail "no template at $TMPL"

# The version of record is the workspace version, which the release workflow also uses to name the
# archives. Reading it here is what keeps the page and the files from drifting apart.
WORKSPACE_VERSION=$(cargo metadata --format-version 1 --no-deps 2>/dev/null |
  python3 -c 'import json,sys;print(json.load(sys.stdin)["packages"][0]["version"])') ||
  fail "could not read the workspace version from cargo metadata"
if [ -n "$VERSION" ] && [ "$VERSION" != "$WORKSPACE_VERSION" ]; then
  fail "--version $VERSION disagrees with the workspace version $WORKSPACE_VERSION"
fi
VERSION=$WORKSPACE_VERSION
log "version $VERSION"

LINUX_NAME=tether-$VERSION-$LINUX_TARGET.tar.gz
WINDOWS_NAME=tether-$VERSION-$WINDOWS_TARGET.zip
MAC_INTEL_NAME=tether-$VERSION-$MAC_INTEL_TARGET.tar.gz
MAC_ARM_NAME=tether-$VERSION-$MAC_ARM_TARGET.tar.gz
SUMS_NAME=SHA256SUMS

# Resolve owner/repo and the token once; both the release fetch and the local-build check need them.
ORIGIN_URL=$(git config --get remote.origin.url || true)
TOKEN=""
case "$ORIGIN_URL" in
  https://*@github.com/*)
    USERINFO=${ORIGIN_URL#https://}
    USERINFO=${USERINFO%%@*}
    case "$USERINFO" in *:*) TOKEN=${USERINFO#*:} ;; *) TOKEN=$USERINFO ;; esac
    ;;
esac
REPO_PATH=${ORIGIN_URL##*github.com}
REPO_PATH=${REPO_PATH#/}
REPO_PATH=${REPO_PATH#:}
REPO_PATH=${REPO_PATH%.git}
case "$REPO_PATH" in */*) ;; *) fail "could not parse owner/repo from the origin URL" ;; esac

github_api() {
  local url=$1
  if [ -n "$TOKEN" ]; then
    curl -fsSL --max-time 60 -H "authorization: Bearer $TOKEN" \
      -H 'accept: application/vnd.github+json' "$url"
  else
    curl -fsSL --max-time 60 "$url"
  fi
}

# The release for this exact version, as JSON. Asking for the tag rather than "latest" is what makes
# a workspace version ahead of its release a loud failure instead of a silently stale page.
release_json() {
  command -v curl >/dev/null || fail "curl is required to read the release"
  local body
  body=$(github_api "https://api.github.com/repos/$REPO_PATH/releases/tags/v$VERSION") ||
    fail "no release v$VERSION in $REPO_PATH; tag and let the Release workflow attach its assets first"
  printf '%s' "$body"
}

fetch_release() {
  local dest=$1 json
  dest=${dest%/}
  json=$(release_json)
  local release_tag
  release_tag=$(printf '%s' "$json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["tag_name"])')
  [ "$release_tag" = "v$VERSION" ] ||
    fail "asked for v$VERSION but got $release_tag from $REPO_PATH"

  mkdir -p "$dest"
  for name in "$LINUX_NAME" "$WINDOWS_NAME" "$MAC_INTEL_NAME" "$MAC_ARM_NAME" "$SUMS_NAME"; do
    local id
    id=$(printf '%s' "$json" |
      python3 -c "import json,sys;print(next((a['id'] for a in json.load(sys.stdin)['assets'] if a['name']=='$name'),''))")
    [ -n "$id" ] || fail "release $release_tag has no asset named $name"
    curl -fsSL --max-time 600 ${TOKEN:+-H "authorization: Bearer $TOKEN"} \
      -H 'accept: application/octet-stream' \
      "https://api.github.com/repos/$REPO_PATH/releases/assets/$id" -o "$dest/$name" ||
      fail "could not download $name from release $release_tag"
  done
  log "fetched $release_tag assets from $REPO_PATH"
}

human() {
  python3 -c "import sys;b=int(sys.argv[1]);print(f'{b/1e6:.1f} MB')" "$1"
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [ "$SOURCE" = "release" ]; then
  SRC=$TMP/release
  fetch_release "$SRC"
else
  SRC=$DIST
  [ -d "$SRC" ] || fail "no dist directory at $SRC"
fi

# Where "the published release" comes from. A fixture directory lets the byte comparison below be
# tested without GitHub access; the deployment itself always takes the real release.
release_dir() {
  if [ -n "${REFERENCE_DIR:-}" ]; then
    printf '%s' "$REFERENCE_DIR"
  else
    fetch_release "$TMP/release"
    printf '%s' "$TMP/release"
  fi
}

LINUX_FILE=$SRC/$LINUX_NAME
WINDOWS_FILE=$SRC/$WINDOWS_NAME
MAC_INTEL_FILE=$SRC/$MAC_INTEL_NAME
MAC_ARM_FILE=$SRC/$MAC_ARM_NAME
SUMS_FILE=$SRC/$SUMS_NAME

# A page that links a missing archive serves a 404, which is exactly the failure this script exists
# to prevent. Require both archives and the checksum file to exist under this version's names.
for f in "$LINUX_FILE" "$WINDOWS_FILE" "$MAC_INTEL_FILE" "$MAC_ARM_FILE"; do
  [ -f "$f" ] || fail "missing $f; build it with scripts/package.sh before publishing $VERSION"
done
[ -f "$SUMS_FILE" ] || fail "missing $SUMS_FILE; checksums are part of the download"

# The checksums must describe these files, or `sha256sum -c` on the user's machine fails.
for f in "$LINUX_FILE" "$WINDOWS_FILE" "$MAC_INTEL_FILE" "$MAC_ARM_FILE"; do
  base=$(basename "$f")
  want=$(awk -v n="$base" '{sub(/^\.\//,"",$2); if ($2==n) print $1}' "$SUMS_FILE" | head -1)
  [ -n "$want" ] || fail "$SUMS_FILE has no entry for $base; rebuild the checksums so they match the archives"
  got=$(sha256sum "$f" | awk '{print $1}')
  [ "$got" = "$want" ] ||
    fail "$base hashes to $got but $SUMS_FILE says $want; the checksums do not describe these files"
done

# A local build is self-consistent — package.sh writes both the archive and its checksum — so the
# check above cannot tell it apart from the published one. It is still not the published artifact: a
# rebuild has a different zip timestamp and therefore a different digest. Publishing it makes the
# site and the GitHub Release hand out two different files under one version, which is why this
# compares the local files against the release itself instead of trusting `dist/`.
if [ "$SOURCE" = "dist" ]; then
  REL=$(release_dir)
  for name in "$LINUX_NAME" "$WINDOWS_NAME" "$MAC_INTEL_NAME" "$MAC_ARM_NAME"; do
    cmp -s "$DIST/$name" "$REL/$name" || fail "\
$DIST/$name is not the archive published in release v$VERSION (a local rebuild differs byte for byte).
  Publish from the release with no --from flag, or re-tag to publish this build."
  done
  log "local archives are byte-identical to release v$VERSION"
fi

LINUX_SIZE=$(human "$(stat -c %s "$LINUX_FILE")")
WINDOWS_SIZE=$(human "$(stat -c %s "$WINDOWS_FILE")")
MAC_INTEL_SIZE=$(human "$(stat -c %s "$MAC_INTEL_FILE")")
MAC_ARM_SIZE=$(human "$(stat -c %s "$MAC_ARM_FILE")")
HOST=$(printf '%s' "$BASE_URL" | sed -E 's|^https?://||; s|/.*$||')

render() {
  sed -e "s|{{VERSION}}|$VERSION|g" \
      -e "s|{{LINUX_SIZE}}|$LINUX_SIZE|g" \
      -e "s|{{WINDOWS_SIZE}}|$WINDOWS_SIZE|g" \
      -e "s|{{MAC_INTEL_SIZE}}|$MAC_INTEL_SIZE|g" \
      -e "s|{{MAC_ARM_SIZE}}|$MAC_ARM_SIZE|g" \
      -e "s|{{BASE_URL}}|$BASE_URL|g" \
      -e "s|{{HOST}}|$HOST|g" \
      "$TMPL"
}

if [ "$CHECK" = "1" ]; then
  live=$WEBROOT/index.html
  [ -f "$live" ] || fail "no published page at $live"
  if diff -q <(render) "$live" >/dev/null; then
    log "published page matches the template at $VERSION"
  else
    echo "--- what differs (template render vs published) ---" >&2
    diff -u <(render) "$live" | head -40 >&2 || true
    fail "$live is stale; rerun without --check to publish"
  fi
  # The page is only as good as the files behind it.
  for name in "$LINUX_NAME" "$WINDOWS_NAME" "$MAC_INTEL_NAME" "$MAC_ARM_NAME" "$SUMS_NAME"; do
    [ -f "$WEBROOT/download/$name" ] || fail "the page links $name but $WEBROOT/download/$name is missing"
    cmp -s "$SRC/$name" "$WEBROOT/download/$name" ||
      fail "$WEBROOT/download/$name differs from the published release $name"
  done
  log "published archives match the release"
  exit 0
fi

if [ "$INSTALL_ARCHIVES" = "1" ]; then
  log "installing archives into $WEBROOT/download"
  mkdir -p "$WEBROOT/download"
  install -m 0644 "$LINUX_FILE" "$WINDOWS_FILE" "$MAC_INTEL_FILE" "$MAC_ARM_FILE" "$SUMS_FILE" "$WEBROOT/download/"

  # Superseded archives are removed, not left next to the current one. The page only links this
  # version, but the directory is public: an old file stays downloadable by anyone who kept the URL,
  # and those are exactly the builds a bug fix was published to replace. Matching is anchored on the
  # archive names this script writes, so nothing else in the web root can be caught by it.
  for stale in "$WEBROOT/download/tether-"*"-$LINUX_TARGET.tar.gz" \
               "$WEBROOT/download/tether-"*"-$WINDOWS_TARGET.zip" \
               "$WEBROOT/download/tether-"*"-$MAC_INTEL_TARGET.tar.gz" \
               "$WEBROOT/download/tether-"*"-$MAC_ARM_TARGET.tar.gz"; do
    [ -e "$stale" ] || continue
    base=$(basename "$stale")
    case "$base" in
      "$LINUX_NAME"|"$WINDOWS_NAME"|"$MAC_INTEL_NAME"|"$MAC_ARM_NAME") continue ;;
      "tether-$VERSION"-*) continue ;;
    esac
    rm -f "$stale"
    log "removed superseded archive $base"
  done
fi

# Publish atomically: a browser hitting the page mid-write should see the old page or the new one,
# never a half-rendered file.
render >"$WEBROOT/index.html.new"
chmod 0644 "$WEBROOT/index.html.new"
mv "$WEBROOT/index.html.new" "$WEBROOT/index.html"
log "published $BASE_URL/ (tether $VERSION)"

# Prove the result rather than assuming sed did what was asked: an unsubstituted placeholder in a
# live page is a broken link generator.
if grep -q '{{' "$WEBROOT/index.html"; then
  fail "the rendered page still contains template placeholders"
fi
for name in "$LINUX_NAME" "$WINDOWS_NAME" "$MAC_INTEL_NAME" "$MAC_ARM_NAME"; do
  grep -q "/download/$name" "$WEBROOT/index.html" ||
    fail "the rendered page does not link /download/$name"
done
log "page links all platform archives and SHA256SUMS for $VERSION"

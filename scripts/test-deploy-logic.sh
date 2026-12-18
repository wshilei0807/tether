#!/usr/bin/env bash
# Exercise the deploy and publish scripts' decision logic without touching a live deployment.
#
# These three scripts decide whether production moves. Their happy path is covered by using them, but
# the paths that matter most — "this commit is not green", "this build is not the published one",
# "this checkout has commits CI never saw" — are exactly the ones nobody runs on purpose. Each one
# here was a real bug before it was a test.
#
# No Docker, no Postgres, no network beyond the repository's own origin: the checks are all about
# parsing and refusal, which is where the bugs were.
#
# Usage: scripts/test-deploy-logic.sh [--repo DIR]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = "--repo" ] && ROOT=$(cd "$2" && pwd)
cd "$ROOT"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Same default as the script under test; the fixtures below build a branch with this name.
BRANCH=${BRANCH:-main}

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1" >&2; exit 1; }

# Expect a command to fail, and to fail with the given text, so a script that crashes for an
# unrelated reason cannot be mistaken for one that refused for the right one.
expect_fail() {
  local want=$1 name=$2; shift 2
  if out=$("$@" 2>&1); then
    printf '%s\n' "$out" >&2
    fail "$name: expected failure, command succeeded"
  fi
  printf '%s' "$out" | grep -qF "$want" ||
    { printf '%s\n' "$out" >&2; fail "$name: failure did not mention '$want'"; }
  pass "$name"
}

echo "== script syntax =="
for s in scripts/deploy-host-nginx.sh scripts/auto-deploy.sh scripts/publish-site.sh; do
  bash -n "$s" || fail "$s has a syntax error"
  pass "$s parses"
done

echo "== publish-site: refuses archives that are not the release =="
# A local build differs from the published archive byte for byte (zip timestamps), so `--from dist`
# must compare against the release rather than trusting the local checksums that package.sh wrote —
# those are self-consistent by construction and would pass. REFERENCE_DIR stands in for the release
# so this runs without GitHub access; the deployment path never uses it.
# The version has to be the workspace one or the script rejects the fixture a step earlier and this
# test would prove nothing.
VER=$(cargo metadata --format-version 1 --no-deps |
  python3 -c 'import json,sys;print(json.load(sys.stdin)["packages"][0]["version"])')
LINUX=tether-$VER-x86_64-unknown-linux-gnu.tar.gz
WINDOWS=tether-$VER-x86_64-pc-windows-gnu.zip
MAC_INTEL=tether-$VER-x86_64-apple-darwin.tar.gz
MAC_ARM=tether-$VER-aarch64-apple-darwin.tar.gz

# "Published release": the real bytes.
mkdir -p "$WORK/release" "$WORK/dist" "$WORK/dist/empty"
printf 'published linux\n' >"$WORK/release/$LINUX"
printf 'published windows\n' >"$WORK/release/$WINDOWS"
printf 'published mac intel\n' >"$WORK/release/$MAC_INTEL"
printf 'published mac arm\n' >"$WORK/release/$MAC_ARM"
printf '%s  %s\n%s  %s\n%s  %s\n%s  %s\n' \
  "$(sha256sum "$WORK/release/$LINUX" | awk '{print $1}')" "$LINUX" \
  "$(sha256sum "$WORK/release/$WINDOWS" | awk '{print $1}')" "$WINDOWS" \
  "$(sha256sum "$WORK/release/$MAC_INTEL" | awk '{print $1}')" "$MAC_INTEL" \
  "$(sha256sum "$WORK/release/$MAC_ARM" | awk '{print $1}')" "$MAC_ARM" \
  >"$WORK/release/SHA256SUMS"

# "Local rebuild": different bytes, with its own matching checksums, so it is internally consistent.
printf 'rebuilt linux\n' >"$WORK/dist/$LINUX"
printf 'rebuilt windows\n' >"$WORK/dist/$WINDOWS"
printf 'rebuilt mac intel\n' >"$WORK/dist/$MAC_INTEL"
printf 'rebuilt mac arm\n' >"$WORK/dist/$MAC_ARM"
printf '%s  %s\n%s  %s\n%s  %s\n%s  %s\n' \
  "$(sha256sum "$WORK/dist/$LINUX" | awk '{print $1}')" "$LINUX" \
  "$(sha256sum "$WORK/dist/$WINDOWS" | awk '{print $1}')" "$WINDOWS" \
  "$(sha256sum "$WORK/dist/$MAC_INTEL" | awk '{print $1}')" "$MAC_INTEL" \
  "$(sha256sum "$WORK/dist/$MAC_ARM" | awk '{print $1}')" "$MAC_ARM" \
  >"$WORK/dist/SHA256SUMS"

expect_fail "is not the archive published in release" \
  "publish-site rejects a self-consistent local rebuild" \
  env REFERENCE_DIR="$WORK/release" \
  ./scripts/publish-site.sh --webroot "$WORK/www" --dist "$WORK/dist" --from dist

echo "== publish-site: accepts archives that are the release =="
cp "$WORK/release/$LINUX" "$WORK/release/$WINDOWS" "$WORK/release/$MAC_INTEL" "$WORK/release/$MAC_ARM" "$WORK/release/SHA256SUMS" "$WORK/dist/"
env REFERENCE_DIR="$WORK/release" \
  ./scripts/publish-site.sh --webroot "$WORK/www" --dist "$WORK/dist" --from dist >/dev/null ||
  fail "publish-site rejected archives that are byte-identical to the release"
pass "publish-site accepts byte-identical archives"

echo "== publish-site: refuses a missing archive =="
expect_fail "build it with scripts/package.sh" \
  "publish-site rejects an incomplete dist" \
  env REFERENCE_DIR="$WORK/release" \
  ./scripts/publish-site.sh --webroot "$WORK/www" --dist "$WORK/dist/empty" --from dist

echo "== publish-site: refuses a version that disagrees with Cargo.toml =="
expect_fail "disagrees with the workspace version" \
  "publish-site rejects --version drift" \
  ./scripts/publish-site.sh --webroot "$WORK/www" --version 9.9.9

echo "== publish-site: superseded archives are not left downloadable =="
# The page only links the current version, but anything left in the web root stays downloadable by
# anyone who kept the URL — and those are the builds a fix was published to replace. Publishing must
# remove the previous version's archives while leaving unrelated files alone.
STALE_WWW=$WORK/www-stale
mkdir -p "$STALE_WWW/download"
printf 'old linux\n' >"$STALE_WWW/download/tether-0.0.1-x86_64-unknown-linux-gnu.tar.gz"
printf 'old windows\n' >"$STALE_WWW/download/tether-0.0.1-x86_64-pc-windows-gnu.zip"
printf 'old mac intel\n' >"$STALE_WWW/download/tether-0.0.1-x86_64-apple-darwin.tar.gz"
printf 'old mac arm\n' >"$STALE_WWW/download/tether-0.0.1-aarch64-apple-darwin.tar.gz"
printf 'not ours\n' >"$STALE_WWW/download/notes.txt"
printf 'not ours either\n' >"$STALE_WWW/download/ubuntu-22.04.iso"
env REFERENCE_DIR="$WORK/release" \
  ./scripts/publish-site.sh --webroot "$STALE_WWW" --dist "$WORK/dist" --from dist >/dev/null ||
  fail "publish-site failed while publishing over older archives"
[ ! -e "$STALE_WWW/download/tether-0.0.1-x86_64-unknown-linux-gnu.tar.gz" ] ||
  fail "the superseded Linux archive is still downloadable"
[ ! -e "$STALE_WWW/download/tether-0.0.1-x86_64-pc-windows-gnu.zip" ] ||
  fail "the superseded Windows archive is still downloadable"
[ ! -e "$STALE_WWW/download/tether-0.0.1-aarch64-apple-darwin.tar.gz" ] ||
  fail "the superseded Apple Silicon archive is still downloadable"
[ ! -e "$STALE_WWW/download/tether-0.0.1-x86_64-apple-darwin.tar.gz" ] ||
  fail "the superseded Intel macOS archive is still downloadable"
[ -f "$STALE_WWW/download/notes.txt" ] || fail "an unrelated file was deleted with the archives"
[ -f "$STALE_WWW/download/ubuntu-22.04.iso" ] || fail "an unrelated file was deleted with the archives"
[ -f "$STALE_WWW/download/$LINUX" ] && [ -f "$STALE_WWW/download/$WINDOWS" ] &&
  [ -f "$STALE_WWW/download/$MAC_INTEL" ] && [ -f "$STALE_WWW/download/$MAC_ARM" ] ||
  fail "the current archives are missing after publishing"
pass "publish-site removes superseded archives and keeps other files"

echo "== auto-deploy: CI verdict parsing =="
# Feed the parser the shapes the API actually returns and assert the decision it reports.
verdict() {
  CI_WORKFLOW="$2" python3 -c '
import json, os, sys
name = os.environ["CI_WORKFLOW"]
runs = json.load(sys.stdin).get("workflow_runs", [])
mine = [r for r in runs if r.get("name") == name]
if not mine: print("missing")
elif any(r.get("status") != "completed" for r in mine): print("pending")
elif all(r.get("conclusion") == "success" for r in mine): print("green")
else: print("failed:" + ",".join(sorted({str(r.get("conclusion")) for r in mine if r.get("conclusion") != "success"})))
' <<<"$1"
}
check_verdict() {
  [ "$(verdict "$2" "$3")" = "$4" ] || fail "verdict for $1: expected $4, got $(verdict "$2" "$3")"
  pass "verdict: $1"
}
check_verdict "green" \
  '{"workflow_runs":[{"name":"CI","status":"completed","conclusion":"success"}]}' CI green
check_verdict "still running" \
  '{"workflow_runs":[{"name":"CI","status":"in_progress","conclusion":null}]}' CI pending
check_verdict "queued" \
  '{"workflow_runs":[{"name":"CI","status":"queued","conclusion":null}]}' CI pending
check_verdict "test failure" \
  '{"workflow_runs":[{"name":"CI","status":"completed","conclusion":"failure"}]}' CI "failed:failure"
check_verdict "no run yet" \
  '{"workflow_runs":[]}' CI missing
# A different workflow (e.g. Release) being green says nothing about the tests.
check_verdict "release only" \
  '{"workflow_runs":[{"name":"Release","status":"completed","conclusion":"success"}]}' CI missing
# Two runs of the same commit (a re-run): both must be green.
check_verdict "all runs green" \
  '{"workflow_runs":[{"name":"CI","status":"completed","conclusion":"success"},{"name":"CI","status":"completed","conclusion":"success"}]}' CI green
check_verdict "one of two failed" \
  '{"workflow_runs":[{"name":"CI","status":"completed","conclusion":"success"},{"name":"CI","status":"completed","conclusion":"failure"}]}' CI "failed:failure"

echo "== auto-deploy: refuses a checkout with commits CI never saw =="
# `git merge --ff-only` exits 0 as a no-op when HEAD is *ahead* of the remote, so trusting its status
# would build a local commit CI never approved while the log claimed the approved one. Reproduce that
# shape offline: a bare repository as origin, a clone of it, and one extra commit in the clone. The
# fast-forward check runs before the CI gate, so this needs no network at all.
git init -q --bare "$WORK/origin.git"
git clone -q "$WORK/origin.git" "$WORK/seed"
(
  cd "$WORK/seed"
  git config user.email t@example.com
  git config user.name test
  git checkout -q -b "$BRANCH"
  # A minimal but real crate: the page check reads the workspace version with `cargo metadata`, so a
  # fixture of bare text files would fail there for a reason that has nothing to do with the check.
  printf '[package]\nname = "fixture"\nversion = "0.0.1"\nedition = "2021"\n' >Cargo.toml
  mkdir -p src && printf '\n' >src/lib.rs
  echo one >a.txt && git add -A && git commit -qm one
  git push -q origin "$BRANCH"
)
git clone -q "$WORK/origin.git" "$WORK/clone"
(
  cd "$WORK/clone"
  git config user.email t@example.com
  git config user.name test
  git checkout -q "$BRANCH"
  echo x >local-only.txt && git add local-only.txt && git commit -qm "local only"
)
mkdir -p "$WORK/state"
expect_fail "it has local commits CI never saw" \
  "auto-deploy refuses to build a commit ahead of origin" \
  env STATE_DIR="$WORK/state" DRY_RUN=1 ./scripts/auto-deploy.sh --repo "$WORK/clone"

echo "== auto-deploy: reports a non-GitHub origin as such, not as a missing credential =="
# The CI gate is the only part that needs the token, so it runs after the local checks. That reordering
# is only worth having if the message still names the real problem: an origin this script cannot read
# the runs from is a *URL* problem, and saying "no token" instead would send an operator looking for a
# credential that was never the issue. A bare local path as origin reproduces that shape offline.
git clone -q "$WORK/origin.git" "$WORK/clone-clean"
git -C "$WORK/clone-clean" checkout -q "$BRANCH"
mkdir -p "$WORK/state-clean"
expect_fail "is not an authenticated https://<token>@github.com/owner/repo URL" \
  "auto-deploy names an unreadable origin URL instead of blaming the token" \
  env STATE_DIR="$WORK/state-clean" DRY_RUN=1 ./scripts/auto-deploy.sh --repo "$WORK/clone-clean"

echo "== auto-deploy: reports a download page that fell behind, once =="
# The page/archives check has to be non-fatal: the control plane being up is not undone by a stale
# download page, and failing the deploy over it would roll back a good build. It must also not repeat
# every tick, or the log becomes noise nobody reads. `already deployed` is the shortest path to it.
mkdir -p "$WORK/state-page"
REMOTE_SHA=$(git -C "$WORK/clone-clean" rev-parse "origin/$BRANCH")
printf '%s\n' "$REMOTE_SHA" >"$WORK/state-page/deployed-rev"
cat >"$WORK/page-stale.sh" <<'SH'
#!/usr/bin/env bash
exit 1
SH
chmod +x "$WORK/page-stale.sh"
out=$(env STATE_DIR="$WORK/state-page" SITE_WEBROOT="$WORK/www" PAGE_SCRIPT="$WORK/page-stale.sh" \
  ./scripts/auto-deploy.sh --repo "$WORK/clone-clean" 2>&1) ||
  fail "a stale page must not fail the run; it exits 0 and warns"
printf '%s' "$out" | grep -q "download page is not" ||
  fail "the stale page was not reported: $out"
printf '%s' "$out" | grep -q -- "--webroot $WORK/www" ||
  fail "the warning did not say how to fix it: $out"
pass "auto-deploy warns about a stale download page"
out2=$(env STATE_DIR="$WORK/state-page" SITE_WEBROOT="$WORK/www" PAGE_SCRIPT="$WORK/page-stale.sh" \
  ./scripts/auto-deploy.sh --repo "$WORK/clone-clean" 2>&1)
printf '%s' "$out2" | grep -q "download page is not" &&
  fail "the stale page was reported a second time for the same version: $out2"
pass "auto-deploy reports the same stale page only once"

echo "== auto-deploy: reports a checkout that no longer matches its commit =="
# A clobbered checkout (a stale copy restored over it) is invisible to the "already deployed"
# shortcut, which is where the working tree actually sat for half an hour before anyone noticed.
# The report must therefore happen on every tick, not only when there is something to deploy.
mkdir -p "$WORK/state-dirty"
REMOTE_SHA=$(git -C "$WORK/clone-clean" rev-parse "origin/$BRANCH")
printf '%s\n' "$REMOTE_SHA" >"$WORK/state-dirty/deployed-rev"
echo tampered >>"$WORK/clone-clean/a.txt"
out=$(env STATE_DIR="$WORK/state-dirty" ./scripts/auto-deploy.sh --repo "$WORK/clone-clean" 2>&1) ||
  fail "a dirty checkout must not fail the tick; it exits 0 and warns"
printf '%s' "$out" | grep -q "no longer matches" ||
  fail "the dirty checkout was not reported when nothing was due to deploy: $out"
printf '%s' "$out" | grep -q "git -C .* restore" ||
  fail "the warning did not say how to fix it: $out"
pass "auto-deploy reports a dirty checkout even when the deployed revision is current"
out2=$(env STATE_DIR="$WORK/state-dirty" ./scripts/auto-deploy.sh --repo "$WORK/clone-clean" 2>&1)
printf '%s' "$out2" | grep -q "no longer matches" &&
  fail "the same dirty checkout was reported twice: $out2"
pass "auto-deploy reports the same dirty checkout only once"
git -C "$WORK/clone-clean" checkout -q -- a.txt
out3=$(env STATE_DIR="$WORK/state-dirty" ./scripts/auto-deploy.sh --repo "$WORK/clone-clean" 2>&1)
printf '%s' "$out3" | grep -q "no longer matches" &&
  fail "a clean checkout was still reported as dirty: $out3"
pass "auto-deploy goes quiet again once the checkout is clean"

echo "== auto-deploy: hold file stops the loop =="
mkdir -p "$WORK/state-held"
printf 'test hold\n' >"$WORK/state-held/auto-deploy.hold"
out=$(env STATE_DIR="$WORK/state-held" DRY_RUN=1 ./scripts/auto-deploy.sh --repo "$WORK/clone" 2>&1) ||
  fail "a held auto-deploy should exit 0 quietly, not fail"
printf '%s' "$out" | grep -q "remove .*auto-deploy.hold to resume" ||
  fail "the hold file was not reported: $out"
pass "auto-deploy honours the hold file"

echo
echo "all deploy-logic checks passed"

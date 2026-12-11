#!/usr/bin/env bash
# Deploy `main` automatically when — and only when — CI has proven that commit green.
#
# Why this shape, and not the two obvious alternatives:
#
# * A self-hosted GitHub Actions runner means an inbound agent on the production box. This host has
#   two cores and under a gigabyte of RAM; an agent would compete with the control plane it is
#   deploying, and it would hold a credential that can execute arbitrary code from the repository.
# * A CI job that SSHes in needs the host's key stored in GitHub, plus inbound SSH, for a payoff no
#   better than the third option.
# * A local timer that polls the remote costs one fetch per tick, needs no new credential (it reuses
#   the one already in `.git/config`), opens no port, and leaves the build on the machine that will
#   run the result. The deploy script refuses to recreate a service it could not build and rolls
#   back when the new one does not come up healthy, so a bad commit does not stay live.
#
# The CI gate is the part that matters: pushing to `main` is not permission to deploy. This script
# reads the workflow runs for the exact commit and refuses anything that is not a completed success,
# so a red test or a build still in progress simply waits for the next tick.
#
# It also has to be able to stop. After MAX_FAILURES consecutive deploy failures it writes a hold
# file and every later tick exits quietly until an operator removes it. A deployment loop that
# retries a broken commit forever is a way to keep the line flapping at 3am.
#
# Usage: scripts/auto-deploy.sh [--repo DIR]
#
# Environment:
#   BRANCH        branch to follow (default: main)
#   CI_WORKFLOW   workflow name that must be green (default: CI)
#   STATE_DIR     deployed revision, failure count and hold file (default: /var/lib/tether)
#   DEPLOY_SCRIPT script that does the work (default: <repo>/scripts/deploy-host-nginx.sh)
#   SITE_WEBROOT  web root of the download page (default: empty = skip the page check). When set, a
#                 successful deploy verifies that the published page and archives match the workspace
#                 version, and warns once per version when they do not.
#   PAGE_SCRIPT   script that checks the page (default: <repo>/scripts/publish-site.sh)
#   MAX_FAILURES  consecutive deploy failures before holding (default: 3)
#   DRY_RUN       set to 1 to report the decision without deploying
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = "--repo" ] && ROOT=$(cd "$2" && pwd)
BRANCH=${BRANCH:-main}
CI_WORKFLOW=${CI_WORKFLOW:-CI}
STATE_DIR=${STATE_DIR:-/var/lib/tether}
DEPLOY_SCRIPT=${DEPLOY_SCRIPT:-$ROOT/scripts/deploy-host-nginx.sh}
SITE_WEBROOT=${SITE_WEBROOT:-}
PAGE_SCRIPT=${PAGE_SCRIPT:-$ROOT/scripts/publish-site.sh}
MAX_FAILURES=${MAX_FAILURES:-3}

DEPLOYED_REV_FILE=$STATE_DIR/deployed-rev
FAILURES_FILE=$STATE_DIR/deploy-failures
HOLD_FILE=$STATE_DIR/auto-deploy.hold
# The commit whose CI already failed. Remembered so the tick logs the rejection once instead of
# every five minutes until somebody pushes a fix.
REJECTED_FILE=$STATE_DIR/ci-rejected
# The version whose stale page has already been reported, so the warning appears once instead of
# every five minutes until the operator publishes.
PAGE_WARNED_FILE=$STATE_DIR/page-stale-reported
LOG_TAG=tether-autodeploy

log() { printf '%s: %s\n' "$LOG_TAG" "$*"; }
warn() { printf '%s: WARN: %s\n' "$LOG_TAG" "$*" >&2; }
die() { printf '%s: ERROR: %s\n' "$LOG_TAG" "$*" >&2; exit 1; }

mkdir -p "$STATE_DIR"

# One deploy at a time. Two ticks overlapping (a build takes minutes on this host) would race on the
# same image tag and the same containers.
exec 9>"$STATE_DIR/auto-deploy.lock"
if command -v flock >/dev/null 2>&1; then
  flock -n 9 || { log "another run holds the lock; skipping"; exit 0; }
fi

if [ -f "$HOLD_FILE" ]; then
  log "held: $(cat "$HOLD_FILE") — remove $HOLD_FILE to resume"
  exit 0
fi

cd "$ROOT"
[ -d .git ] || die "$ROOT is not a git checkout"

# The token is already in the remote URL; read it from there rather than introducing a second secret
# that can fall out of sync. It is never printed.
REMOTE_URL=$(git config --get remote.origin.url || true)
[ -n "$REMOTE_URL" ] || die "no origin remote configured"

# Split the URL by hand rather than with a regex: lazy quantifiers do not exist in POSIX ERE, and a
# regex that half-matches a token is worse than none. The token is only *required* at the CI gate
# below; the local checks (dirty tree, fast-forward) run first so that a problem with the checkout is
# reported as such instead of as a credential problem.
userinfo=""
REPO_PATH=""
TOKEN=""
case "$REMOTE_URL" in
  https://*@github.com/*)
    userinfo=${REMOTE_URL#https://}
    userinfo=${userinfo%%@*}
    REPO_PATH=${REMOTE_URL##*github.com}
    REPO_PATH=${REPO_PATH#/}
    REPO_PATH=${REPO_PATH#:}
    REPO_PATH=${REPO_PATH%.git}
    case "$userinfo" in
      *:*) TOKEN=${userinfo#*:} ;;
      *) TOKEN=$userinfo ;;
    esac
    ;;
esac

git fetch --quiet origin "$BRANCH" || die "git fetch failed"
# A detached HEAD or a shallow single-branch clone may not have the remote-tracking ref; say that
# rather than letting `set -e` exit 128 with no explanation.
REMOTE_SHA=$(git rev-parse "origin/$BRANCH" 2>/dev/null) ||
  die "origin/$BRANCH does not exist after fetching; is this a full checkout of $BRANCH?"
LOCAL_SHA=$(git rev-parse HEAD)
DEPLOYED_SHA=$(cat "$DEPLOYED_REV_FILE" 2>/dev/null || true)

log "remote ${REMOTE_SHA:0:7}, checkout ${LOCAL_SHA:0:7}, deployed ${DEPLOYED_SHA:0:7}"

# The download page is what a new user actually installs. It is published by hand, from a release
# that only exists after a tag is pushed — so the two ways it goes stale are "version bumped, tag
# forgotten" and "release built before a fix". Both leave the site handing out old binaries while
# the control plane runs the new build, which no other check here would notice. Report it once per
# version: repeating it every tick would be noise, and it is not a deploy failure (the line is up).
check_download_page() {
  [ -n "$SITE_WEBROOT" ] || return 0
  [ -x "$PAGE_SCRIPT" ] || { warn "no page check script at $PAGE_SCRIPT"; return 0; }

  local version
  # `cargo` lives in ~/.cargo/bin, which is not on the default PATH of a system service. Without this
  # the check degrades to a warning every tick and never actually compares anything, which is the
  # silent-no-op failure the check exists to catch. Resolve it explicitly instead of trusting PATH.
  local cargo_bin
  cargo_bin=$(command -v cargo 2>/dev/null || true)
  [ -n "$cargo_bin" ] || cargo_bin=$HOME/.cargo/bin/cargo
  [ -x "$cargo_bin" ] || { warn "no cargo at $cargo_bin; cannot read the workspace version for the page check"; return 0; }
  version=$("$cargo_bin" metadata --format-version 1 --no-deps 2>/dev/null |
    python3 -c 'import json,sys;print(json.load(sys.stdin)["packages"][0]["version"])' 2>/dev/null) ||
    { warn "could not read the workspace version for the page check"; return 0; }
  [ -n "$version" ] ||
    { warn "could not read the workspace version for the page check"; return 0; }

  [ "$(cat "$PAGE_WARNED_FILE" 2>/dev/null || true)" = "$version" ] && return 0

  if "$PAGE_SCRIPT" --webroot "$SITE_WEBROOT" --check >/dev/null 2>&1; then
    rm -f "$PAGE_WARNED_FILE"
    log "download page matches $version"
    return 0
  fi

  printf '%s\n' "$version" >"$PAGE_WARNED_FILE"
  warn "download page is not $version: push tag v$version, wait for the Release, then run"
  warn "  $PAGE_SCRIPT --webroot $SITE_WEBROOT"
  warn "until then the site hands out an older build. Re-check with:"
  warn "  $PAGE_SCRIPT --webroot $SITE_WEBROOT --check"
  return 0
}

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  # Checked before the "already deployed" shortcut, not after it. A tree that does not match its
  # commit is not harmless just because the deployed revision is current: it means the checkout the
  # next deploy will build from has been overwritten (a stale copy restored over it, an editor
  # reverted a rename, a half-finished merge), and reporting it only on the tick that actually has
  # something to deploy would hide exactly that. Warned once per HEAD so a genuinely in-progress
  # edit does not become five-minute noise.
  DIRTY_MARKER=$STATE_DIR/dirty-reported
  if [ "$(cat "$DIRTY_MARKER" 2>/dev/null || true)" != "$LOCAL_SHA" ]; then
    printf '%s\n' "$LOCAL_SHA" >"$DIRTY_MARKER"
    warn "tracked files are modified in $ROOT ($(git status --porcelain --untracked-files=no | wc -l) files)."
    warn "the checkout no longer matches ${LOCAL_SHA:0:7}; nothing will deploy until it is clean:"
    git status --porcelain --untracked-files=no | head -10 | sed 's/^/  /' >&2
    warn "  git -C $ROOT restore -- .   # discard local edits, or commit/stash them"
  fi
  if [ "$REMOTE_SHA" = "$DEPLOYED_SHA" ]; then
    log "already deployed; nothing to do (checkout is dirty, see above)"
    check_download_page
    exit 0
  fi
  warn "refusing to move the checkout while it is dirty"
  exit 0
fi
rm -f "$STATE_DIR/dirty-reported"

if [ "$REMOTE_SHA" = "$DEPLOYED_SHA" ]; then
  log "already deployed; nothing to do"
  check_download_page
  exit 0
fi

# The checked-out commit is what gets built, so it has to be the one CI approved. Fast-forward only,
# and then verify it actually moved: `git merge --ff-only` succeeds as a no-op when HEAD is a
# *descendant* of origin/$BRANCH, so trusting its exit status alone would build a local commit that
# CI never saw while the log claimed the approved one.
if [ "$LOCAL_SHA" != "$REMOTE_SHA" ]; then
  git merge --ff-only --quiet "origin/$BRANCH" ||
    die "cannot fast-forward to origin/$BRANCH; the checkout has diverged"
  [ "$(git rev-parse HEAD)" = "$REMOTE_SHA" ] ||
    die "checkout is at $(git rev-parse --short HEAD) after the merge, not ${REMOTE_SHA:0:7}; it has local commits CI never saw"
fi

# CI gate. The legacy commit-status API is empty on an Actions repository, so ask for the runs of
# this exact commit and require a completed success from the named workflow. This is the first point
# that needs the token, and needing it here rather than earlier keeps the diagnostics honest: an SSH
# or local origin is reported as an unusable URL, and only a URL that did carry an owner/repo but no
# token is reported as a missing credential. Neither message echoes the URL, which holds the token.
case "$REPO_PATH" in
  */*) ;;
  *) die "origin is not an authenticated https://<token>@github.com/owner/repo URL; cannot read the CI status" ;;
esac
[ -n "$TOKEN" ] || die "origin URL has no token for $REPO_PATH; cannot read the CI status"

api() {
  curl -fsS --max-time 20 \
    -H "authorization: Bearer $TOKEN" \
    -H 'accept: application/vnd.github+json' \
    "https://api.github.com/repos/$REPO_PATH/$1"
}

runs=$(api "actions/runs?head_sha=$REMOTE_SHA&branch=$BRANCH&per_page=50") ||
  die "could not read the workflow runs for ${REMOTE_SHA:0:7}"

# Four outcomes from one response: green, still running, absent (the push is seconds old), or failed.
verdict=$(printf '%s' "$runs" | CI_WORKFLOW="$CI_WORKFLOW" python3 -c '
import json, os, sys
name = os.environ["CI_WORKFLOW"]
try:
    runs = json.load(sys.stdin).get("workflow_runs", [])
except Exception:
    print("error"); raise SystemExit
mine = [r for r in runs if r.get("name") == name]
if not mine:
    print("missing")
elif any(r.get("status") != "completed" for r in mine):
    print("pending")
elif all(r.get("conclusion") == "success" for r in mine):
    print("green")
else:
    bad = sorted({str(r.get("conclusion")) for r in mine if r.get("conclusion") != "success"})
    print("failed:" + ",".join(bad))
')

case "$verdict" in
  green)
    log "CI is green for ${REMOTE_SHA:0:7}"
    rm -f "$REJECTED_FILE"
    ;;
  pending)
    log "CI still running for ${REMOTE_SHA:0:7}; will retry next tick"
    exit 0
    ;;
  missing)
    log "no $CI_WORKFLOW run yet for ${REMOTE_SHA:0:7}; will retry next tick"
    exit 0
    ;;
  failed:*)
    if [ "$(cat "$REJECTED_FILE" 2>/dev/null || true)" = "$REMOTE_SHA" ]; then
      exit 0
    fi
    printf '%s\n' "$REMOTE_SHA" >"$REJECTED_FILE"
    log "CI is ${verdict#failed:} for ${REMOTE_SHA:0:7}; not deploying"
    exit 1
    ;;
  *) die "could not interpret the CI status ($verdict)" ;;
esac

if [ "${DRY_RUN:-0}" = "1" ]; then
  log "DRY_RUN: would deploy ${REMOTE_SHA:0:7}"
  exit 0
fi

if "$DEPLOY_SCRIPT" --repo "$ROOT"; then
  printf '%s\n' "$REMOTE_SHA" >"$DEPLOYED_REV_FILE"
  rm -f "$FAILURES_FILE"
  log "deployed ${REMOTE_SHA:0:7}"
  check_download_page
else
  n=$(( $(cat "$FAILURES_FILE" 2>/dev/null || echo 0) + 1 ))
  printf '%s\n' "$n" >"$FAILURES_FILE"
  if [ "$n" -ge "$MAX_FAILURES" ]; then
    printf 'deploy of %s failed %s times in a row\n' "${REMOTE_SHA:0:7}" "$n" >"$HOLD_FILE"
    die "deploy failed $n times; holding until $HOLD_FILE is removed"
  fi
  die "deploy failed ($n/$MAX_FAILURES); will retry next tick"
fi

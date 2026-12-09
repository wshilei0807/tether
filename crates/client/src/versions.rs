//! Claude Code / GPT CLI version policy.
//!
//! The gateway sits between a client binary (`claude`, `codex`, an SDK) and the shared node. Those
//! binaries change their request shape between releases: new beta headers, renamed fields, a
//! different `anthropic-version`. A gateway that blindly forwards whatever it receives breaks the
//! day a client auto-updates, and the failure looks like "the shared line is down" rather than
//! "your CLI moved ahead of this gateway".
//!
//! So the gateway carries an explicit, user-editable policy:
//!
//! * **tested through** — the newest client version validated against this build. Newer versions
//!   still work, but are reported as *held*: the user is told to hold the update until the gateway
//!   catches up. This is the "延缓更新" behaviour: warn first, never silently break.
//! * **minimum** — older versions are refused, because they speak a protocol shape the node no
//!   longer translates.
//! * **blocked** — a version with a known incompatibility (for example one that changed a request
//!   field the node's upstream adapter cannot express). Refused with the reason.
//! * **pin api version** — rewrite `anthropic-version` to a known value. This is a *compatibility*
//!   control: it keeps an old client working against a node that only speaks one API version.
//!
//! The policy is deliberately local and explicit. It is not a way to disguise which client is
//! talking; the client's own headers are forwarded unchanged.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A dotted numeric version, e.g. `2.0.14`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Pull the first `N.N[.N]` run out of a user-agent string. Claude Code reports itself as
    /// `claude-cli/2.0.14 (external, cli)`, the Anthropic SDK as `Anthropic/JS 0.65.0`, and plain
    /// values like `2.0.14` also appear.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut digits = String::new();
        let mut parts: Vec<u32> = Vec::new();
        let mut started = false;
        for ch in raw.chars() {
            if ch.is_ascii_digit() {
                started = true;
                digits.push(ch);
            } else if ch == '.' && started && parts.len() < 2 {
                parts.push(digits.parse().ok()?);
                digits.clear();
            } else if started {
                break;
            }
        }
        if !digits.is_empty() {
            parts.push(digits.parse().ok()?);
        }
        match parts.len() {
            2 => Some(Self::new(parts[0], parts[1], 0)),
            3 => Some(Self::new(parts[0], parts[1], parts[2])),
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// What the gateway decided about one request's client version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// At or below the tested ceiling and above the minimum: nothing to say.
    Supported { version: Version },
    /// Newer than the tested ceiling. Allowed, but the user should hold the update.
    Held { version: Version, tested: Version },
    /// Below the minimum, or explicitly blocked. Refused with a reason.
    Refused {
        version: Option<Version>,
        reason: String,
    },
    /// No version could be read from the request (curl, a bare SDK, a test script).
    Unknown,
}

impl Verdict {
    /// True when the gateway should refuse the request.
    pub fn refused(&self) -> bool {
        matches!(self, Verdict::Refused { .. })
    }

    /// The message shown to the user, for the cases that need one.
    pub fn message(&self) -> Option<String> {
        match self {
            Verdict::Held { version, tested } => Some(format!(
                "Claude Code {version} is newer than the version this Tether build was tested with \
                 ({tested}). It is allowed for now, but please hold the update until Tether catches \
                 up: `tether claude hold {version}` after verifying, or pin the client back to {tested}."
            )),
            Verdict::Refused { reason, .. } => Some(reason.clone()),
            _ => None,
        }
    }
}

/// The policy itself, stored in the client state file so it survives upgrades.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Set to false to pass every version through (debugging only).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Newest client version validated against this build.
    #[serde(default = "default_tested")]
    pub tested_through: String,
    /// Oldest client version still accepted.
    #[serde(default = "default_minimum")]
    pub minimum: String,
    /// Versions with a known incompatibility, with a reason each.
    #[serde(default)]
    pub blocked: Vec<BlockedVersion>,
    /// When non-empty, `anthropic-version` is rewritten to this value.
    #[serde(default)]
    pub pin_api_version: String,
    /// Observed client versions newer than [`tested_through`], so the user can be told to hold the
    /// update instead of finding out from a log. Appended by the gateway, never hand-edited.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<Notice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedVersion {
    pub version: String,
    #[serde(default)]
    pub reason: String,
}

fn yes() -> bool {
    true
}

fn default_tested() -> String {
    // Keep in step with the `anthropic-version` the node's upstream adapter is written against.
    "2.0.14".to_string()
}

fn default_minimum() -> String {
    "1.0.0".to_string()
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: yes(),
            tested_through: default_tested(),
            minimum: default_minimum(),
            blocked: Vec::new(),
            pin_api_version: String::new(),
            seen: Vec::new(),
        }
    }
}

impl Policy {
    /// Read a policy from the environment, for one-off runs and for tests.
    ///
    /// `TETHER_CLAUDE_TESTED`, `TETHER_CLAUDE_MIN`, `TETHER_CLAUDE_PIN_API`, `TETHER_CLAUDE_POLICY=off`.
    pub fn with_env(mut self) -> Self {
        if let Ok(v) = std::env::var("TETHER_CLAUDE_TESTED") {
            self.tested_through = v;
        }
        if let Ok(v) = std::env::var("TETHER_CLAUDE_MIN") {
            self.minimum = v;
        }
        if let Ok(v) = std::env::var("TETHER_CLAUDE_PIN_API") {
            self.pin_api_version = v;
        }
        if std::env::var("TETHER_CLAUDE_POLICY")
            .map(|v| matches!(v.as_str(), "off" | "0" | "false"))
            .unwrap_or(false)
        {
            self.enabled = false;
        }
        self
    }

    /// Decide what to do with an already-extracted client version.
    pub fn evaluate(&self, version: Option<Version>) -> Verdict {
        if !self.enabled {
            return Verdict::Unknown;
        }
        let Some(version) = version else {
            return Verdict::Unknown;
        };
        // An explicit block wins over the range checks: it names a real breakage.
        for blocked in &self.blocked {
            if Version::parse(&blocked.version) == Some(version) {
                let reason = if blocked.reason.is_empty() {
                    format!(
                        "Claude Code {version} is blocked by the local version policy. \
                         Downgrade to {} or newer, or remove the block with `tether claude unblock {version}`.",
                        self.minimum
                    )
                } else {
                    blocked.reason.clone()
                };
                return Verdict::Refused {
                    version: Some(version),
                    reason,
                };
            }
        }
        let minimum = Version::parse(&self.minimum).unwrap_or(Version::new(0, 0, 0));
        if version < minimum {
            return Verdict::Refused {
                version: Some(version),
                reason: format!(
                    "Claude Code {version} is older than the minimum this Tether build supports \
                     ({minimum}). Upgrade the client; older versions speak a request shape the \
                     gateway cannot translate."
                ),
            };
        }
        let tested = Version::parse(&self.tested_through).unwrap_or(Version::new(0, 0, 0));
        if version > tested {
            return Verdict::Held { version, tested };
        }
        Verdict::Supported { version }
    }

    /// Convenience for the CLI: evaluate a raw string.
    pub fn evaluate_raw(&self, raw: &str) -> Verdict {
        self.evaluate(Version::parse(raw))
    }

    /// The `anthropic-version` value to send upstream: the pinned one when set, else the client's.
    pub fn api_version<'a>(&'a self, from_client: Option<&'a str>) -> Option<&'a str> {
        if !self.pin_api_version.is_empty() {
            return Some(&self.pin_api_version);
        }
        from_client
    }

    /// Mark a version as tested, so it stops being reported as held.
    pub fn mark_tested(&mut self, raw: &str) -> Result<(), String> {
        let version = Version::parse(raw)
            .ok_or_else(|| format!("'{raw}' is not a version (expected something like 2.0.14)"))?;
        self.tested_through = version.to_string();
        Ok(())
    }

    pub fn block(&mut self, raw: &str, reason: &str) -> Result<(), String> {
        let version = Version::parse(raw)
            .ok_or_else(|| format!("'{raw}' is not a version (expected something like 2.0.14)"))?;
        let version = version.to_string();
        self.blocked.retain(|b| b.version != version);
        self.blocked.push(BlockedVersion {
            version,
            reason: reason.to_string(),
        });
        Ok(())
    }

    pub fn unblock(&mut self, raw: &str) -> bool {
        let Some(version) = Version::parse(raw).map(|v| v.to_string()) else {
            return false;
        };
        let before = self.blocked.len();
        self.blocked.retain(|b| b.version != version);
        self.blocked.len() != before
    }

    /// A short human-readable summary, used by `tether claude status` and the dashboard.
    pub fn summary(&self) -> String {
        if !self.enabled {
            return "disabled (every client version is passed through)".to_string();
        }
        let blocked = if self.blocked.is_empty() {
            "none".to_string()
        } else {
            self.blocked
                .iter()
                .map(|b| b.version.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let base = format!(
            "accept {}+ .. {}, held above {}, blocked: {}, api pin: {}",
            self.minimum,
            self.tested_through,
            self.tested_through,
            blocked,
            if self.pin_api_version.is_empty() {
                "-"
            } else {
                &self.pin_api_version
            }
        );
        match self.newest_seen() {
            Some(n) => format!("{base}; seen {n} (hold the update)"),
            None => base,
        }
    }

    /// The newest client version observed above the tested ceiling, if any.
    pub fn newest_seen(&self) -> Option<&str> {
        self.seen
            .iter()
            .map(|n| n.version.as_str())
            .max_by_key(|v| Version::parse(v))
    }

    /// True when a newer-than-tested client has been seen, i.e. the user should hold an update.
    pub fn update_should_be_held(&self) -> bool {
        self.enabled && self.newest_seen().is_some()
    }
}

/// Header names a client uses to report itself. First match wins.
pub const VERSION_HEADERS: &[&str] = &["x-claude-code-version", "x-stainless-package-version"];

/// A client version newer than this build was tested with, as observed on the wire.
///
/// The policy allows such a version through (breaking it outright would be worse), but the user has
/// to be told, or the warning only ever exists in a log nobody reads. A notice is persisted so
/// `tether claude status`, the dashboard and `tether status` can all say "you are running ahead of this
/// build; hold the update".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Notice {
    /// The client version seen.
    pub version: String,
    /// The newest version this build was tested with at the time.
    pub tested: String,
    /// Unix seconds when it was first seen.
    pub first_seen: i64,
    /// Unix seconds when it was last seen.
    pub last_seen: i64,
    /// How many requests carried it, so a single stray probe does not look like daily use.
    pub requests: u64,
}

/// Record one observation of a newer client version. Returns true when this is the first sighting,
/// which is what the caller uses to decide whether to print a warning.
pub fn record_notice(notices: &mut Vec<Notice>, version: &Version, tested: &Version) -> bool {
    let now = chrono::Utc::now().timestamp();
    let version = version.to_string();
    match notices.iter_mut().find(|n| n.version == version) {
        Some(existing) => {
            existing.last_seen = now;
            existing.requests = existing.requests.saturating_add(1);
            existing.tested = tested.to_string();
            false
        }
        None => {
            notices.push(Notice {
                version,
                tested: tested.to_string(),
                first_seen: now,
                last_seen: now,
                requests: 1,
            });
            // Newest first is the order the UI wants; the list stays tiny (one entry per version).
            notices.sort_by(|a, b| b.version.cmp(&a.version));
            true
        }
    }
}

fn notices_path() -> std::path::PathBuf {
    crate::brand::state_dir().join("version-notices.json")
}

/// Load the persisted notices. A missing or unreadable file is an empty list, never an error: a
/// corrupt notice file must not stop the gateway from serving.
pub fn load_notices() -> Vec<Notice> {
    let Ok(text) = std::fs::read_to_string(notices_path()) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Persist the notices. Best effort: the file is a convenience, not a source of truth.
pub fn save_notices(notices: &[Notice]) {
    let path = notices_path();
    if let Some(parent) = path.parent() {
        let _ = crate::brand::ensure_dir(parent);
    }
    if let Ok(text) = serde_json::to_string_pretty(notices) {
        let _ = std::fs::write(&path, text);
    }
}

/// The `claude` executable to interrogate, honouring `TETHER_CLAUDE_BIN` for a non-standard install.
fn claude_bin() -> String {
    std::env::var("TETHER_CLAUDE_BIN").unwrap_or_else(|_| "claude".to_string())
}

/// A live view of the version policy.
///
/// The policy lives in the state file, which `tether claude hold|block|pin` rewrites. Reading it once
/// at start-up would mean every policy change needs a gateway restart, so a user who blocks a broken
/// version keeps being served the broken version until they notice. This cell re-reads the file when
/// its modification time changes, which is one `stat` per request and no parsing in the common case.
pub struct PolicyCell {
    inner: std::sync::Mutex<CellInner>,
}

struct CellInner {
    policy: Policy,
    /// Modification time of the state file the policy came from, if it came from a file.
    mtime: Option<std::time::SystemTime>,
}

impl PolicyCell {
    /// Build a cell from the policy already loaded at start-up, recording the file's mtime so an
    /// unchanged file is not re-parsed.
    pub fn new(policy: Policy) -> Self {
        Self {
            inner: std::sync::Mutex::new(CellInner {
                policy,
                mtime: state_mtime(),
            }),
        }
    }

    /// The current policy, reloaded from the state file when it changed since the last call.
    pub fn current(&self) -> Policy {
        let now = state_mtime();
        let mut inner = self.inner.lock().unwrap();
        if now.is_some() && now != inner.mtime {
            if let Ok(state) = crate::store::State::load() {
                inner.policy = state.claude.with_env();
                inner.mtime = now;
            }
        }
        inner.policy.clone()
    }
}

fn state_mtime() -> Option<std::time::SystemTime> {
    std::fs::metadata(crate::store::state_path())
        .ok()
        .and_then(|m| m.modified().ok())
}

/// Read the version of the *installed* Claude Code CLI, if one is present.
///
/// This is the other half of the version policy. `client_version` answers "what is talking to the
/// gateway right now"; this answers "what is installed on this machine", which is what the user
/// needs in order to decide whether to accept an update.
pub fn installed_client_version() -> Option<(String, Version)> {
    let bin = claude_bin();
    let output = std::process::Command::new(&bin)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        return None;
    }
    let version = Version::parse(&text)?;
    Some((text, version))
}

/// Extract the Claude Code client version from request headers.
///
/// Only strings that positively identify the client count. A `curl/8.5.0` or `python-requests/2.31`
/// user agent is *not* a Claude Code version, and treating its leading digits as one would hold or
/// refuse every script. The dedicated header wins; otherwise the `claude-cli/<version>` token in the
/// user agent is used.
pub fn client_version(headers: &[(String, String)]) -> Option<Version> {
    for name in VERSION_HEADERS {
        if let Some(value) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
        {
            if let Some(v) = Version::parse(value) {
                return Some(v);
            }
        }
    }
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str())?;
    let idx = ua.find("claude-cli/")?;
    Version::parse(&ua[idx + "claude-cli/".len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_shapes_clients_actually_send() {
        assert_eq!(Version::parse("2.0.14"), Some(Version::new(2, 0, 14)));
        assert_eq!(
            Version::parse("claude-cli/2.0.14 (external, cli)"),
            Some(Version::new(2, 0, 14))
        );
        assert_eq!(
            Version::parse("Anthropic/JS 0.65.0"),
            Some(Version::new(0, 65, 0))
        );
        assert_eq!(Version::parse("2.1"), Some(Version::new(2, 1, 0)));
        assert_eq!(Version::parse("no digits here"), None);
        assert_eq!(Version::parse(""), None);
    }

    #[test]
    fn ordering_is_numeric_not_lexical() {
        // The bug this guards against: "2.0.9" > "2.0.14" under string comparison.
        let a = Version::parse("2.0.9").unwrap();
        let b = Version::parse("2.0.14").unwrap();
        assert!(a < b);
    }

    #[test]
    fn versions_at_or_below_the_ceiling_are_supported() {
        let p = Policy::default();
        assert!(matches!(
            p.evaluate_raw("claude-cli/2.0.14 (external, cli)"),
            Verdict::Supported { .. }
        ));
        assert!(matches!(p.evaluate_raw("2.0.9"), Verdict::Supported { .. }));
    }

    #[test]
    fn newer_versions_are_held_with_an_actionable_message() {
        let p = Policy::default();
        let v = p.evaluate_raw("claude-cli/2.1.0 (external, cli)");
        assert!(matches!(v, Verdict::Held { .. }));
        let msg = v.message().unwrap();
        assert!(msg.contains("hold the update"));
        assert!(msg.contains("2.0.14"));
    }

    #[test]
    fn older_than_minimum_is_refused() {
        let p = Policy::default();
        let v = p.evaluate_raw("claude-cli/0.9.0");
        assert!(v.refused());
        assert!(v.message().unwrap().contains("minimum"));
    }

    #[test]
    fn explicit_block_wins_and_carries_its_reason() {
        let mut p = Policy::default();
        p.block("2.0.12", "2.0.12 dropped the `system` field")
            .unwrap();
        let v = p.evaluate_raw("claude-cli/2.0.12");
        assert!(v.refused());
        assert!(v.message().unwrap().contains("dropped the `system` field"));
        // Unblocking restores normal treatment.
        assert!(p.unblock("2.0.12"));
        assert!(!p.evaluate_raw("claude-cli/2.0.12").refused());
    }

    #[test]
    fn disabled_policy_passes_everything() {
        let p = Policy {
            enabled: false,
            ..Policy::default()
        };
        assert_eq!(p.evaluate_raw("claude-cli/99.0.0"), Verdict::Unknown);
        assert!(!p.evaluate_raw("claude-cli/0.0.1").refused());
    }

    #[test]
    fn a_client_that_does_not_report_a_claude_version_is_not_policed() {
        // curl and a bare SDK send no `claude-cli` version; refusing them would break every script.
        let p = Policy::default();
        assert_eq!(p.evaluate(client_version(&[])), Verdict::Unknown);
        assert_eq!(
            p.evaluate(client_version(&[(
                "user-agent".into(),
                "curl/8.5.0".into()
            )])),
            Verdict::Unknown
        );
        assert_eq!(
            p.evaluate(client_version(&[(
                "user-agent".into(),
                "python-requests/2.31.0".into()
            )])),
            Verdict::Unknown
        );
    }

    #[test]
    fn claude_code_is_identified_from_its_own_user_agent() {
        let headers = vec![(
            "user-agent".to_string(),
            "claude-cli/2.0.14 (external, cli)".to_string(),
        )];
        assert_eq!(client_version(&headers), Some(Version::new(2, 0, 14)));
        // A dedicated header wins over the user agent when both are present.
        let headers = vec![
            ("user-agent".to_string(), "claude-cli/2.0.14".to_string()),
            ("x-claude-code-version".to_string(), "2.1.0".to_string()),
        ];
        assert_eq!(client_version(&headers), Some(Version::new(2, 1, 0)));
    }

    #[test]
    fn api_version_pin_overrides_the_client_value() {
        let mut p = Policy {
            pin_api_version: "2023-06-01".to_string(),
            ..Policy::default()
        };
        assert_eq!(p.api_version(Some("2025-01-01")), Some("2023-06-01"));
        p.pin_api_version.clear();
        assert_eq!(p.api_version(Some("2025-01-01")), Some("2025-01-01"));
        assert_eq!(p.api_version(None), None);
    }

    #[test]
    fn mark_tested_accepts_the_raw_client_string() {
        let mut p = Policy::default();
        p.mark_tested("claude-cli/2.1.3 (external, cli)").unwrap();
        assert_eq!(p.tested_through, "2.1.3");
        assert!(!p.evaluate_raw("claude-cli/2.1.3").refused());
        assert!(p.mark_tested("not a version").is_err());
    }

    #[test]
    fn a_newer_client_version_is_recorded_once_and_then_counted() {
        let mut notices = Vec::new();
        let tested = Version::new(2, 0, 14);
        // First sighting: the caller warns.
        assert!(record_notice(&mut notices, &Version::new(2, 1, 0), &tested));
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].requests, 1);
        // Second sighting of the same version: no new warning, but the count moves.
        assert!(!record_notice(
            &mut notices,
            &Version::new(2, 1, 0),
            &tested
        ));
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].requests, 2);
        // A different version is its own entry, newest first.
        assert!(record_notice(&mut notices, &Version::new(2, 2, 0), &tested));
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0].version, "2.2.0");
    }

    #[test]
    fn the_policy_surfaces_the_newest_seen_version() {
        let mut p = Policy::default();
        assert!(!p.update_should_be_held());
        assert_eq!(p.newest_seen(), None);
        let tested = Version::new(2, 0, 14);
        record_notice(&mut p.seen, &Version::new(2, 1, 0), &tested);
        record_notice(&mut p.seen, &Version::new(2, 10, 0), &tested);
        assert!(p.update_should_be_held());
        // Numeric comparison, not lexical: 2.10.0 is newer than 2.9.0.
        assert_eq!(p.newest_seen(), Some("2.10.0"));
        assert!(p.summary().contains("seen 2.10.0"));
        assert!(p.summary().contains("hold the update"));
    }

    #[test]
    fn a_disabled_policy_never_asks_the_user_to_hold() {
        let mut p = Policy {
            enabled: false,
            ..Policy::default()
        };
        record_notice(&mut p.seen, &Version::new(9, 0, 0), &Version::new(2, 0, 14));
        assert!(!p.update_should_be_held());
    }

    #[test]
    fn a_missing_claude_binary_is_not_an_error() {
        // The detection runs `claude --version`; on a machine without it the answer is simply
        // "unknown", which must not panic or block `tether claude status`.
        let bin = std::env::var("TETHER_CLAUDE_BIN").unwrap_or_default();
        if bin.is_empty() {
            // Only meaningful when the environment has no override, so the real lookup path runs.
            let _ = installed_client_version();
        }
    }

    #[test]
    fn installed_version_parses_a_fake_claude_binary() {
        // A shell script stands in for the CLI: this tests the parsing and the exit-status check
        // without depending on Claude Code being installed.
        let dir = std::env::temp_dir().join(format!("tether-ver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("claude");
        std::fs::write(&path, "#!/bin/sh\necho '2.0.14 (Claude Code)'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        std::env::set_var("TETHER_CLAUDE_BIN", path.to_str().unwrap());
        let got = installed_client_version();
        std::env::remove_var("TETHER_CLAUDE_BIN");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.map(|(_, v)| v), Some(Version::new(2, 0, 14)));
    }

    #[test]
    fn a_failing_claude_binary_reports_unknown_instead_of_a_bogus_version() {
        let dir = std::env::temp_dir().join(format!("tether-verfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("claude");
        std::fs::write(&path, "#!/bin/sh\necho 'boom' >&2\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        std::env::set_var("TETHER_CLAUDE_BIN", path.to_str().unwrap());
        let got = installed_client_version();
        std::env::remove_var("TETHER_CLAUDE_BIN");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, None);
    }

    #[test]
    fn the_policy_cell_picks_up_a_rewritten_state_file() {
        // `tether claude block` rewrites the state file; a gateway that cached the policy at start-up
        // would keep serving the blocked version. The cell must re-read on a changed mtime.
        let dir = std::env::temp_dir().join(format!("tether-cell-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("client.toml");
        let write = |blocked: bool| {
            let mut policy = Policy::default();
            if blocked {
                policy.block("2.0.12", "test").unwrap();
            }
            let state = crate::store::State {
                claude: policy,
                ..crate::store::State::default()
            };
            std::fs::write(&state_path, toml::to_string(&state).unwrap()).unwrap();
            // Some filesystems have coarse mtime; make the change observable.
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        std::env::set_var("TETHER_CLIENT_STATE", &state_path);
        write(false);
        let cell = PolicyCell::new(Policy::default());
        assert!(!cell.current().evaluate_raw("2.0.12").refused());

        write(true);
        assert!(
            cell.current().evaluate_raw("2.0.12").refused(),
            "the cell did not reload the rewritten state file"
        );

        std::env::remove_var("TETHER_CLIENT_STATE");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

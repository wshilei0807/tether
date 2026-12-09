//! Product naming, in one place so a rename is a single edit.
//!
//! The platform is `Hive` (the control plane and the sharing nodes). The *client* — the thing a
//! user installs on their own machine — is `Veil`: a veil over the line, which is what it does.
//! The pairing reads well in docs ("Hive serves, Veil hides") and the CLI prefix `veil` is short
//! enough to type.
//!
//! Renaming: change the constants below and the `[[bin]] name` in `crates/client/Cargo.toml`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Display name of the client product.
pub const PRODUCT: &str = "Veil";

/// Primary CLI binary.
pub const BIN: &str = "veil";

/// Name of the always-on supervisor, shown in `ps` and in service managers.
pub const DAEMON: &str = "veild";

/// One-line description used by `--help`, the tray and the doctor script.
pub const TAGLINE: &str = "Private Claude / GPT line, always on";

/// The disclaimer a user must acknowledge before the always-on client will exit.
///
/// Quitting is the one action that can move provider traffic back onto the local network, which is
/// the pattern provider risk controls act on. The client therefore never quits on a single
/// keystroke: the user re-confirms by typing a word, and the acknowledgement is recorded.
pub const QUIT_DISCLAIMER: &str = "\
Veil keeps Claude/GPT traffic on the private line. If you quit, the tunnel stops: provider traffic \
from this machine will no longer be routed through the shared line and may leave over your local \
network instead. Provider accounts have been restricted for exactly that pattern.

If you quit and Claude or GPT access is suspended afterwards, that is your decision and your risk. \
Veil cannot undo it and does not take responsibility for it.";

/// Directory where the client keeps its own files (state, policies).
///
/// Exposed so a `--where`-style command can print it and so the tests can assert the layout.
pub fn config_dir() -> PathBuf {
    base("XDG_CONFIG_HOME", ".config").join("veil")
}

/// Runtime state directory (pid file, logs, markers): `$XDG_STATE_HOME/veil`, else
/// `~/.local/state/veil`.
pub fn state_dir() -> PathBuf {
    base("XDG_STATE_HOME", ".local/state").join("veil")
}

fn base(var: &str, fallback: &str) -> PathBuf {
    if let Some(v) = std::env::var_os(var) {
        return PathBuf::from(v);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(fallback)
}

/// Create a directory (and parents) with `0700` on unix. Both the config and state directories hold
/// material that should not be world readable.
pub fn ensure_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    restrict(path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_non_empty_and_distinct() {
        assert!(!PRODUCT.is_empty());
        assert_ne!(BIN, DAEMON);
        // The tagline is what users see first; keep it one line.
        assert!(!TAGLINE.contains('\n'));
    }

    #[test]
    fn directories_are_named_after_the_product() {
        assert!(config_dir().ends_with("veil"));
        assert!(state_dir().ends_with("veil"));
    }

    #[test]
    fn disclaimer_states_the_risk_and_the_responsibility() {
        assert!(QUIT_DISCLAIMER.contains("restricted"));
        assert!(QUIT_DISCLAIMER.contains("your risk"));
        assert!(QUIT_DISCLAIMER.contains("does not take responsibility"));
    }
}

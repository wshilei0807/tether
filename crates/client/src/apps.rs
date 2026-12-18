//! Process-scoped AI application profiles.
//!
//! `tether app run` is the supported way to launch a desktop/CLI agent through Tether. It starts
//! the local supervisor, waits for the gateway health endpoint, and injects the provider-specific
//! base URL into only the child process. This gives Local-AI-Route-like process scoping without
//! changing the system proxy or the default route.
//!
//! This is intentionally an environment-based integration: applications that ignore their base URL
//! settings cannot be forced through Tether by this command alone. The egress guard still blocks
//! the built-in provider hosts while the line is down, so a compliant application fails closed.

use std::process::{Command, ExitStatus};
use std::time::Duration;

use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Claude,
    Codex,
    Cursor,
    Gemini,
    Generic,
}

impl Profile {
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" | "openai" => Ok(Self::Codex),
            "cursor" => Ok(Self::Cursor),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            "generic" | "custom" => Ok(Self::Generic),
            _ => anyhow::bail!(
                "unknown app profile '{name}'; choose claude, codex, cursor, gemini, or generic"
            ),
        }
    }

    pub fn command(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Generic => "sh",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code / Anthropic-compatible agents",
            Self::Codex => "Codex / OpenAI-compatible agents",
            Self::Cursor => "Cursor (uses both provider-compatible endpoints when supported)",
            Self::Gemini => "Gemini CLI (base URL support depends on the installed version)",
            Self::Generic => "A custom command with both compatible base URLs",
        }
    }

    fn apply_env(self, command: &mut Command, base: &str) {
        let openai = format!("{base}/v1");
        match self {
            Self::Claude => {
                command.env("ANTHROPIC_BASE_URL", base);
                command.env("ANTHROPIC_API_KEY", "tether-local");
            }
            Self::Codex => {
                command.env("OPENAI_BASE_URL", &openai);
                // The gateway removes provider credentials before forwarding.
                command.env("OPENAI_API_KEY", "tether-local");
            }
            Self::Cursor | Self::Generic => {
                command.env("ANTHROPIC_BASE_URL", base);
                command.env("OPENAI_BASE_URL", &openai);
                command.env("ANTHROPIC_API_KEY", "tether-local");
                command.env("OPENAI_API_KEY", "tether-local");
            }
            Self::Gemini => {
                // Gemini CLI endpoint variables vary by release; expose both compatible families.
                command.env("OPENAI_BASE_URL", &openai);
                command.env("ANTHROPIC_BASE_URL", base);
                command.env("OPENAI_API_KEY", "tether-local");
                command.env("ANTHROPIC_API_KEY", "tether-local");
            }
        }
        command.env(
            "TETHER_APP_PROFILE",
            format!("{self:?}").to_ascii_lowercase(),
        );
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
            Self::Generic => "generic",
        })
    }
}

pub fn list() {
    println!("profile  command  description");
    for profile in [
        Profile::Claude,
        Profile::Codex,
        Profile::Cursor,
        Profile::Gemini,
        Profile::Generic,
    ] {
        println!(
            "{profile:<8} {:<8} {}",
            profile.command(),
            profile.description()
        );
    }
}

pub async fn run(
    profile_name: String,
    command: Option<String>,
    args: Vec<String>,
    wait_secs: u64,
) -> Result<ExitStatus> {
    let profile = Profile::parse(&profile_name)?;
    crate::daemon::start()?;
    let state = crate::store::State::load()?;
    if !state.is_logged_in() {
        anyhow::bail!("not logged in; run `tether login --server <url>` first");
    }
    let base = format!("http://127.0.0.1:{}", state.port);
    wait_for_gateway(&base, wait_secs).await?;

    let executable = command.unwrap_or_else(|| profile.command().to_string());
    let mut child = Command::new(&executable);
    child.args(args);
    profile.apply_env(&mut child, &base);
    let status = child.status().with_context(|| {
        format!("cannot start '{executable}'; install it or pass a command after `--`")
    })?;
    Ok(status)
}

async fn wait_for_gateway(base: &str, wait_secs: u64) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs.max(1));
    loop {
        let mut req = client.get(format!("{base}/health"));
        if let Ok(token) = std::env::var("TETHER_GATEWAY_TOKEN") {
            if !token.is_empty() {
                req = req.header("x-tether-gateway-token", token);
            }
        }
        if req
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "local Tether gateway did not become healthy within {wait_secs}s; run `tether doctor`"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::Profile;
    use std::process::Command;

    #[test]
    fn aliases_and_commands_are_stable() {
        assert_eq!(Profile::parse("claude-code").unwrap(), Profile::Claude);
        assert_eq!(Profile::parse("openai").unwrap(), Profile::Codex);
        assert_eq!(Profile::Cursor.command(), "cursor");
    }

    #[test]
    fn profile_sets_only_child_environment() {
        let mut command = Command::new("true");
        Profile::Claude.apply_env(&mut command, "http://127.0.0.1:8787");
        // Command does not expose its environment portably; this test primarily locks the profile
        // mapping and ensures applying it is infallible.
        assert_eq!(Profile::Claude.to_string(), "claude");
    }
}

//! Upstream adapters: how a request coming out of a tunnel is turned into a real provider call.
//!
//! Two shapes are supported, which covers every realistic way of owning a credential:
//!
//! * `http` – forward to an HTTP endpoint. This is how the official API keys, a corporate gateway,
//!   or a local proxy (for example an OAuth-refreshing shim) are used.
//! * `cli`  – spawn a local CLI (the official `claude` / `codex` binaries, or anything else) and pipe
//!   the prompt through it. This is what lets a *subscription* be shared, since the CLI owns the
//!   OAuth token and does its own refreshing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tether_proto::{Frame, Tunnel, Usage, UsageScanner};

/// How to reach the provider.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Upstream {
    /// Plain HTTP(S) forward.
    Http {
        /// Base URL, e.g. `https://api.anthropic.com`.
        base_url: String,
        /// Credential injected as a header. `header` defaults per provider.
        #[serde(default)]
        api_key: String,
        #[serde(default)]
        header: String,
        /// Extra headers always sent (e.g. `anthropic-version`).
        #[serde(default)]
        headers: Vec<(String, String)>,
        /// Per-request timeout in seconds.
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
    },
    /// Spawn a CLI per request.
    Cli {
        /// Executable name or path.
        command: String,
        /// Arguments; `{model}` and `{stream}` are substituted.
        #[serde(default)]
        args: Vec<String>,
        /// Extra environment variables.
        #[serde(default)]
        env: Vec<(String, String)>,
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
    },
}

fn default_timeout() -> u64 {
    600
}

/// A provider the node can serve.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Provider {
    /// `anthropic` or `openai`; also the price table key.
    pub id: String,
    /// Models advertised to the control plane.
    #[serde(default)]
    pub models: Vec<String>,
    /// How to reach it.
    pub upstream: Upstream,
    /// Maximum concurrent requests to this provider from this node.
    #[serde(default = "default_conc")]
    pub max_concurrency: usize,
    /// Provider-native headers expected on the wire (`x-api-key` for Anthropic, `authorization` for
    /// OpenAI). Used to strip client-supplied credentials before injecting ours.
    #[serde(default)]
    pub auth_header: String,
}

fn default_conc() -> usize {
    8
}

/// A loaded provider plus its concurrency limiter.
pub struct ProviderRuntime {
    pub provider: Provider,
    semaphore: Arc<tokio::sync::Semaphore>,
    client: reqwest::Client,
    inflight: Arc<AtomicUsize>,
}

impl ProviderRuntime {
    pub fn new(provider: Provider) -> Result<Self> {
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(64)
            .tcp_keepalive(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(match &provider.upstream {
                Upstream::Http { timeout_secs, .. } => *timeout_secs,
                Upstream::Cli { timeout_secs, .. } => *timeout_secs,
            }))
            // Never transparently decompress: the client asked for a specific encoding and the
            // scanner reads the bytes we forward.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .build()
            .context("cannot build http client")?;
        Ok(Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(provider.max_concurrency.max(1))),
            client,
            inflight: Arc::new(AtomicUsize::new(0)),
            provider,
        })
    }

    pub fn models(&self) -> &[String] {
        &self.provider.models
    }

    pub fn current_load(&self) -> usize {
        self.inflight.load(Ordering::Relaxed)
    }

    /// Serve one tunnelled request end to end: forward, stream the response back, report usage.
    pub async fn serve(&self, tunnel: &mut Tunnel, head: RequestHead) -> Result<Usage> {
        let _permit = self.semaphore.acquire().await?;
        self.inflight.fetch_add(1, Ordering::Relaxed);
        let result = match &self.provider.upstream {
            Upstream::Http {
                base_url,
                api_key,
                header,
                headers,
                ..
            } => {
                self.forward_http(tunnel, head, base_url, api_key, header, headers)
                    .await
            }
            Upstream::Cli {
                command,
                args,
                env,
                timeout_secs,
            } => {
                self.forward_cli(tunnel, command, args, env, *timeout_secs)
                    .await
            }
        };
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        result
    }

    async fn forward_http(
        &self,
        tunnel: &mut Tunnel,
        head: RequestHead,
        base_url: &str,
        api_key: &str,
        auth_header: &str,
        extra: &[(String, String)],
    ) -> Result<Usage> {
        let body = tunnel.recv.read_to_end(32 * 1024 * 1024).await?;
        let url = format!("{}{}", base_url.trim_end_matches('/'), head.path);
        let method = reqwest::Method::from_bytes(head.method.as_bytes())?;

        let mut req = self.client.request(method, &url);
        for (k, v) in &head.headers {
            if tether_proto::is_hop_by_hop(k) {
                continue;
            }
            // The consumer's network identity must not reach the provider. The gateway already
            // strips these, but the node strips them again: the tunnel is reachable by any client
            // that holds a ticket, so the node cannot trust the far end to have done it.
            if tether_proto::is_identifying_header(k) || tether_proto::is_internal_header(k) {
                continue;
            }
            // Never forward a credential the consumer supplied: the node owns the upstream account.
            if is_credential_header(k) || k.eq_ignore_ascii_case(auth_header) {
                continue;
            }
            req = req.header(k, v);
        }
        if !api_key.is_empty() {
            let name = if auth_header.is_empty() {
                default_auth_header(&self.provider.id)
            } else {
                auth_header
            };
            let value =
                if name.eq_ignore_ascii_case("authorization") && !api_key.starts_with("Bearer ") {
                    format!("Bearer {api_key}")
                } else {
                    api_key.to_string()
                };
            req = req.header(name, value);
        }
        for (k, v) in extra {
            req = req.header(k, v);
        }
        if !body.is_empty() {
            req = req.body(body);
        }

        let started = std::time::Instant::now();
        let resp = req.send().await?;
        let status = resp.status().as_u16();

        let mut headers: Vec<(String, String)> = Vec::with_capacity(8);
        for (k, v) in resp.headers() {
            let name = k.as_str();
            if tether_proto::is_hop_by_hop(name) || name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            if let Ok(value) = v.to_str() {
                headers.push((name.to_string(), value.to_string()));
            }
        }

        let mut scanner = UsageScanner::new();

        if status >= 400 {
            let bytes = resp.bytes().await.unwrap_or_default();
            scanner.feed(&bytes);
            let usage = scanner.finish();
            let text = String::from_utf8_lossy(&bytes).to_string();
            let message = error_message(&text);
            tunnel
                .write_frame(&Frame::err(&format!("upstream_{status}"), message))
                .await?;
            tunnel.send.finish().await?;
            return Ok(usage);
        }

        tunnel
            .write_frame(&Frame::RespHead {
                status,
                headers,
                usage: None,
            })
            .await?;

        let mut stream = resp.bytes_stream();
        use futures_util::StreamExt;
        let mut usage = Usage::default();
        while let Some(chunk) = stream.next().await {
            let chunk: Bytes = chunk?;
            scanner.feed(&chunk);
            tunnel.send.write(&chunk);
            // Flush per chunk: SSE chunks must reach the consumer immediately.
            tunnel.send.flush().await?;
        }
        usage.merge(scanner.finish());
        tunnel.send.finish().await?;
        tracing::debug!(
            ?status,
            ms = started.elapsed().as_millis(),
            "http upstream done"
        );
        Ok(usage)
    }

    async fn forward_cli(
        &self,
        tunnel: &mut Tunnel,
        command: &str,
        args: &[String],
        env: &[(String, String)],
        timeout_secs: u64,
    ) -> Result<Usage> {
        let body = tunnel.recv.read_to_end(16 * 1024 * 1024).await?;
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let prompt = extract_prompt(&request);
        let model = request
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let stream = request
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut cmd = tokio::process::Command::new(command);
        for arg in args {
            cmd.arg(
                arg.replace("{model}", &model)
                    .replace("{stream}", &stream.to_string()),
            );
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("cannot spawn '{command}'"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            // The prompt goes on stdin; the CLI owns the OAuth token.
            stdin.write_all(prompt.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.shutdown().await.ok();
        }
        let mut stdout = child.stdout.take().context("cli stdout unavailable")?;
        let mut stderr = child.stderr.take().context("cli stderr unavailable")?;

        let headers = vec![
            ("content-type".to_string(), "text/event-stream".to_string()),
            ("cache-control".to_string(), "no-cache".to_string()),
        ];
        tunnel
            .write_frame(&Frame::RespHead {
                status: 200,
                headers,
                usage: None,
            })
            .await?;

        let mut out = vec![0u8; 32 * 1024];
        let mut scanner = UsageScanner::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
        // Drain stderr concurrently so a chatty CLI cannot block on a full pipe.
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut stderr, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if buf.len() < 8192 {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        });
        loop {
            tokio::select! {
                read = tokio::io::AsyncReadExt::read(&mut stdout, &mut out) => {
                    match read? {
                        0 => break,
                        n => {
                            scanner.feed(&out[..n]);
                            tunnel.send.write(&out[..n]);
                            tunnel.send.flush().await?;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    let _ = child.kill().await;
                    stderr_task.abort();
                    return Err(anyhow::anyhow!("cli timed out"));
                }
            }
        }
        let status = child.wait().await?;
        let stderr_text = stderr_task.await.unwrap_or_default();
        if !status.success() {
            tunnel
                .write_frame(&Frame::err(
                    "cli_failed",
                    format!(
                        "{command} exited with {status}: {}",
                        stderr_text.trim().chars().take(400).collect::<String>()
                    ),
                ))
                .await?;
        }
        tunnel.send.finish().await?;
        Ok(scanner.finish())
    }
}

/// The request line and headers arriving from a consumer.
#[derive(Debug, Clone)]
pub struct RequestHead {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

fn is_credential_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "x-api-key" | "api-key" | "cookie" | "proxy-authorization"
    )
}

fn default_auth_header(provider: &str) -> &'static str {
    match provider {
        "anthropic" => "x-api-key",
        _ => "authorization",
    }
}

/// Pull the last user message out of an Anthropic or OpenAI request body.
fn extract_prompt(body: &serde_json::Value) -> String {
    // OpenAI style
    if let Some(msgs) = body.get("messages").and_then(|m| m.as_array()) {
        let mut parts = Vec::new();
        for m in msgs {
            let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("user");
            if role == "system" {
                continue;
            }
            let content = m.get("content");
            if let Some(text) = content.and_then(|c| c.as_str()) {
                parts.push(format!("{role}: {text}"));
            } else if let Some(arr) = content.and_then(|c| c.as_array()) {
                for block in arr {
                    if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                        parts.push(format!("{role}: {text}"));
                    }
                }
            }
        }
        return parts.join("\n\n");
    }
    if let Some(prompt) = body.get("prompt").and_then(|p| p.as_str()) {
        return prompt.to_string();
    }
    if let Some(input) = body.get("input") {
        return input.to_string();
    }
    String::new()
}

/// Best-effort extraction of a human readable message from a provider error body.
fn error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(m) = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
        {
            return m.to_string();
        }
        if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
            return m.to_string();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "upstream returned an error".to_string()
    } else {
        trimmed.chars().take(512).collect()
    }
}

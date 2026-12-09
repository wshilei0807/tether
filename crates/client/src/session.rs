//! Session acquisition: talk to the control plane's REST API and cache tickets.
//!
//! A ticket lives for ~15 minutes and authorises one consumer on one node. Reusing it across
//! requests is what makes the steady state free of control-plane traffic: the local gateway asks
//! once, then keeps a QUIC connection open.
//!
//! The cache is keyed by the full request shape (provider, model, pinned node). Keying on provider
//! alone would hand an OpenAI request a cached Anthropic ticket, and the node would route it to the
//! wrong upstream.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Deserialize;
use tether_proto::Ticket;
use tokio::sync::Mutex;

use crate::config::Config;

#[derive(Debug, Clone)]
struct Cached {
    ticket: Ticket,
    fetched: Instant,
    /// The request shape this ticket was minted for. A ticket is only reusable for the same
    /// provider, model and pinned node.
    provider: String,
    model: String,
    node: String,
}

#[derive(Deserialize)]
struct SessionResp {
    ticket: Ticket,
}

/// Hands out valid tickets, refreshing shortly before they expire.
pub struct Sessions {
    cfg: Arc<Config>,
    http: reqwest::Client,
    cache: Mutex<Option<Cached>>,
    /// The consumer's reachable UDP endpoints, advertised so the node can dial the reverse
    /// direction. Filled in by the linker once the inbound listener is bound.
    local_endpoints: Mutex<Vec<String>>,
}

impl Sessions {
    pub fn new(cfg: Arc<Config>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(4)
            .build()
            .context("cannot build control plane client")?;
        Ok(Self {
            cfg,
            http,
            cache: Mutex::new(None),
            local_endpoints: Mutex::new(Vec::new()),
        })
    }

    pub async fn set_local_endpoints(&self, endpoints: Vec<String>) {
        *self.local_endpoints.lock().await = endpoints;
        // The cached ticket was minted without them; drop it so the next request advertises them.
        *self.cache.lock().await = None;
    }

    /// Get a ticket for `provider`, optionally for a specific model and node.
    pub async fn get(&self, provider: &str, model: &str) -> Result<Ticket> {
        let mut cache = self.cache.lock().await;
        let node = self.cfg.state.node.clone();
        if let Some(c) = cache.as_ref() {
            let age = c.fetched.elapsed().as_secs() as i64;
            let remaining = c.ticket.exp - chrono::Utc::now().timestamp();
            // Refresh a minute early so a request never starts on an expiring ticket.
            let same_request = c.provider == provider && c.model == model && c.node == node;
            if remaining > 60 && age < 900 && same_request {
                return Ok(c.ticket.clone());
            }
        }
        self.fetch_and_cache(&mut cache, provider, model, &node)
            .await
    }

    /// Like [`Sessions::get`] but always asks the control plane. Used by the health probe: a cached
    /// ticket says nothing about whether a node is still online, and reusing one would report a
    /// dead line as healthy.
    pub async fn get_fresh(&self, provider: &str, model: &str) -> Result<Ticket> {
        let mut cache = self.cache.lock().await;
        let node = self.cfg.state.node.clone();
        self.fetch_and_cache(&mut cache, provider, model, &node)
            .await
    }

    async fn fetch_and_cache(
        &self,
        cache: &mut Option<Cached>,
        provider: &str,
        model: &str,
        node: &str,
    ) -> Result<Ticket> {
        let endpoints = self.local_endpoints.lock().await.clone();
        let url = format!("{}/api/v1/sessions", self.cfg.state.base_url());
        let node_id = if node.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(node)
        };
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.state.token)
            .json(&serde_json::json!({
                "provider": provider,
                "model": model,
                "node_id": node_id,
                "endpoints": endpoints,
            }))
            .send()
            .await
            .context("cannot reach the control plane")?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let message = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(|m| m.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or(body);
            anyhow::bail!("control plane returned {status}: {message}");
        }
        let parsed: SessionResp = resp.json().await.context("malformed session response")?;
        *cache = Some(Cached {
            ticket: parsed.ticket.clone(),
            fetched: Instant::now(),
            provider: provider.to_string(),
            model: model.to_string(),
            node: node.to_string(),
        });
        Ok(parsed.ticket)
    }

    /// Drop the cached ticket (for example after a node restart).
    pub async fn invalidate(&self) {
        *self.cache.lock().await = None;
    }
}

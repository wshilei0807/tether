//! Token accounting.
//!
//! The node is the only party that sees the upstream response, so it reports usage back to the
//! control plane for every completed request. To keep that cheap it *sniffs* the response stream it
//! is already copying (zero extra parsing of the request path) and extracts the token counters that
//! Anthropic and OpenAI both put in the JSON body and in SSE `message_start` / final `usage` events.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Token usage of one request.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Usage {
    #[serde(default)]
    pub input: u64,
    #[serde(default)]
    pub output: u64,
    /// Tokens written to / read from the provider cache, billed at a discount.
    #[serde(default)]
    pub cache_read: u64,
    #[serde(default)]
    pub cache_write: u64,
}

impl Usage {
    pub fn is_zero(&self) -> bool {
        self.input == 0 && self.output == 0 && self.cache_read == 0 && self.cache_write == 0
    }

    /// Billable token total for a provider. Cache reads are billed separately by the control plane.
    pub fn total(&self) -> u64 {
        self.input + self.output + self.cache_read + self.cache_write
    }

    pub fn merge(&mut self, other: Usage) {
        self.input += other.input;
        self.output += other.output;
        self.cache_read += other.cache_read;
        self.cache_write += other.cache_write;
    }
}

/// Incremental scanner over a response stream. Feed it the bytes you are forwarding; it keeps only
/// a bounded tail buffer and extracts usage from complete JSON objects and SSE lines.
pub struct UsageScanner {
    tail: Vec<u8>,
    usage: Usage,
    sse: bool,
    /// Keep the head of the body so a non-streaming JSON response can be parsed at the end.
    head: Vec<u8>,
    seen_any: bool,
    max_tail: usize,
    max_head: usize,
}

impl Default for UsageScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl UsageScanner {
    pub fn new() -> Self {
        Self {
            tail: Vec::with_capacity(16 * 1024),
            usage: Usage::default(),
            sse: false,
            head: Vec::with_capacity(64 * 1024),
            seen_any: false,
            max_tail: 256 * 1024,
            max_head: 4 * 1024 * 1024,
        }
    }

    /// Feed a chunk of the response body.
    pub fn feed(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if !self.seen_any {
            self.seen_any = true;
            let probe = &data[..data.len().min(64)];
            self.sse = probe.starts_with(b"event:")
                || probe.starts_with(b"data:")
                || probe.windows(6).any(|w| w == b"data: ");
        }
        if self.sse {
            self.feed_sse(data);
        } else if self.head.len() < self.max_head {
            let take = (self.max_head - self.head.len()).min(data.len());
            self.head.extend_from_slice(&data[..take]);
        }
    }

    fn feed_sse(&mut self, data: &[u8]) {
        self.tail.extend_from_slice(data);
        if self.tail.len() > self.max_tail {
            // Keep only the last part; SSE events are line delimited so dropping a prefix is safe
            // as long as we drop up to a newline.
            let cut = self.tail.len() - self.max_tail;
            let cut = self
                .tail
                .iter()
                .position(|_| true)
                .map(|_| cut)
                .unwrap_or(cut);
            let nl = self.tail[cut..]
                .iter()
                .position(|b| *b == b'\n')
                .map(|p| cut + p + 1)
                .unwrap_or(self.tail.len());
            self.tail.drain(..nl);
        }
        // Walk complete lines only.
        let mut start = 0usize;
        let mut consumed = 0usize;
        while let Some(pos) = self.tail[start..].iter().position(|b| *b == b'\n') {
            let end = start + pos;
            let line = &self.tail[start..end];
            if let Some(payload) = line.strip_prefix(b"data: ") {
                if payload != b"[DONE]" {
                    if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                        self.absorb(&v);
                    }
                }
            }
            start = end + 1;
            consumed = start;
        }
        if consumed > 0 {
            self.tail.drain(..consumed);
        }
    }

    fn absorb(&mut self, v: &Value) {
        // Anthropic: {"type":"message_start","message":{"usage":{...}}} and
        //            {"type":"message_delta","usage":{"output_tokens":N}}
        if let Some(u) = v.get("usage") {
            self.absorb_usage_object(u);
        }
        if let Some(m) = v.get("message") {
            if let Some(u) = m.get("usage") {
                self.absorb_usage_object(u);
            }
        }
        // OpenAI chat completions: {"usage":{"prompt_tokens":..,"completion_tokens":..}}
        // OpenAI responses API:  {"response":{"usage":{"input_tokens":..,"output_tokens":..}}}
        if let Some(r) = v.get("response") {
            if let Some(u) = r.get("usage") {
                self.absorb_usage_object(u);
            }
        }
    }

    fn absorb_usage_object(&mut self, u: &Value) {
        // Use max() per field: streaming providers report cumulative totals, so a later event must
        // never be added on top of an earlier one.
        let take = |name: &str, slot: &mut u64| {
            if let Some(n) = u.get(name).and_then(|x| x.as_u64()) {
                *slot = (*slot).max(n);
            }
        };
        take("input_tokens", &mut self.usage.input);
        take("output_tokens", &mut self.usage.output);
        take("prompt_tokens", &mut self.usage.input);
        take("completion_tokens", &mut self.usage.output);
        take("cache_read_input_tokens", &mut self.usage.cache_read);
        take("cache_creation_input_tokens", &mut self.usage.cache_write);
        if let Some(details) = u.get("prompt_tokens_details") {
            if let Some(n) = details.get("cached_tokens").and_then(|x| x.as_u64()) {
                self.usage.cache_read = self.usage.cache_read.max(n);
            }
        }
    }

    /// Finish scanning and return the accumulated usage. Parses a buffered non-streaming body.
    pub fn finish(&mut self) -> Usage {
        if !self.sse && !self.head.is_empty() {
            if let Ok(v) = serde_json::from_slice::<Value>(&self.head) {
                self.absorb(&v);
            }
            self.head.clear();
        } else if self.sse && !self.tail.is_empty() {
            // Flush a trailing line without a newline.
            let tail = std::mem::take(&mut self.tail);
            let mut line = tail.as_slice();
            if let Some(rest) = line.strip_prefix(b"data: ") {
                line = rest;
            }
            if !line.is_empty() && line != b"[DONE]" {
                if let Ok(v) = serde_json::from_slice::<Value>(line) {
                    self.absorb(&v);
                }
            }
        }
        self.usage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_streaming() {
        let mut s = UsageScanner::new();
        s.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"cache_read_input_tokens\":10}}}\n\n");
        s.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":12}}\n\n");
        s.feed(b"data: [DONE]\n\n");
        let u = s.finish();
        assert_eq!(u.input, 25);
        assert_eq!(u.output, 12);
        assert_eq!(u.cache_read, 10);
    }

    #[test]
    fn parses_openai_non_streaming() {
        let mut s = UsageScanner::new();
        s.feed(br#"{"id":"x","usage":{"prompt_tokens":7,"completion_tokens":9,"prompt_tokens_details":{"cached_tokens":3}}}"#);
        let u = s.finish();
        assert_eq!(u.input, 7);
        assert_eq!(u.output, 9);
        assert_eq!(u.cache_read, 3);
    }

    #[test]
    fn parses_split_across_chunks() {
        let mut s = UsageScanner::new();
        s.feed(b"data: {\"usage\":{\"input_tok");
        s.feed(b"ens\":5,\"output_tokens\":6}}\n\n");
        let u = s.finish();
        assert_eq!(u.input, 5);
        assert_eq!(u.output, 6);
    }

    #[test]
    fn ignores_empty() {
        let mut s = UsageScanner::new();
        s.feed(b"data: [DONE]\n\n");
        assert!(s.finish().is_zero());
    }
}

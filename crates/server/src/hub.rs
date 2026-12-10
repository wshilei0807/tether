//! In-memory registry of live control channels plus the relay pairing table.
//!
//! Nothing here is required for correctness across replicas: it only holds the WebSocket senders of
//! the nodes/clients that happen to be attached to *this* replica. Cross-replica delivery of session
//! tickets goes through PostgreSQL `NOTIFY` (see [`crate::notify`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tether_proto::{Ticket, Usage};
use tokio::sync::mpsc;

/// Messages a node sends to the control plane over its WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum NodeMsg {
    /// First message: identify and authenticate.
    Hello {
        node_id: String,
        token: String,
        version: String,
    },
    /// Periodic advertisement of reachability and capability.
    Heartbeat {
        endpoints: Vec<String>,
        providers: Vec<String>,
        models: Vec<String>,
        concurrency: u32,
    },
    /// Token accounting for one finished request. Idempotent by `request_id`.
    Usage {
        request_id: String,
        sid: String,
        provider: String,
        model: String,
        usage: Usage,
        status: u16,
        latency_ms: u64,
        /// Whether the request travelled over the relay (used for relay billing/diagnostics).
        relayed: bool,
    },
    /// Answer to a punch request.
    PunchResult {
        sid: String,
        reachable: bool,
        endpoints: Vec<String>,
    },
    Pong,
}

/// Messages the control plane pushes to a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    Welcome {
        node_id: String,
        session_ttl: i64,
        relay: String,
        /// Address the node should report as its relay hop.
        relay_enabled: bool,
    },
    /// A consumer wants to reach this node directly; try connecting to these endpoints while the
    /// client tries ours (simultaneous open improves NAT traversal success).
    Punch {
        sid: String,
        endpoints: Vec<String>,
    },
    /// A session ticket this node is expected to serve.
    Session {
        ticket: Ticket,
    },
    /// A consumer could not reach this node directly; join the relay rendezvous for `sid`.
    RelayJoin {
        sid: String,
    },
    Ping,
    Kick {
        reason: String,
    },
}

/// Messages a consumer client sends to the control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        token: String,
        /// UDP endpoints the client is listening on, so the node can try the reverse direction.
        endpoints: Vec<String>,
    },
    /// Ask for a session on a node (or let the control plane choose).
    RequestSession {
        node_id: Option<String>,
        provider: String,
        model: String,
    },
    Pong,
}

/// Messages the control plane pushes to a consumer client.
///
/// The `Session` variant carries a whole `Ticket`; the enum is only ever moved through an mpsc
/// channel and serialised to JSON, so the size skew costs nothing worth an indirection.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientPush {
    Welcome {
        account_id: String,
        balance_micro: i64,
    },
    /// The granted session. `relay` is always present as a fallback when `Ticket::relay` is true.
    Session {
        ticket: Ticket,
    },
    Error {
        code: String,
        message: String,
    },
    Ping,
}

/// Handle to one connected node.
pub struct NodeHandle {
    pub node_id: String,
    pub tx: mpsc::Sender<ServerMsg>,
    pub endpoints: Mutex<Vec<String>>,
    pub providers: Mutex<Vec<String>>,
    pub models: Mutex<Vec<String>>,
    pub concurrency: Mutex<u32>,
}

/// Registry of everything attached to this replica.
#[derive(Default)]
pub struct NodeHub {
    nodes: Mutex<HashMap<String, std::sync::Arc<NodeHandle>>>,
    clients: Mutex<HashMap<String, mpsc::Sender<ClientPush>>>,
    /// Relay rendezvous: session id -> halves waiting for a partner.
    ///
    /// A slot holds a *queue* per role, not a single connection. Two consumers can legitimately ask
    /// for the same session at once (a health probe and a real request, or two tools sharing the
    /// client), and a node may join once per request. Replacing a waiting half instead of queueing it
    /// would orphan the replaced connection: its peer never arrives, and the stream that owns it hangs
    /// until timeout. Queuing pairs each client with a distinct node half, in arrival order.
    relay: Mutex<HashMap<String, RelaySlot>>,
}

pub struct RelaySlot {
    pub node_conns: Vec<RelayHalf>,
    pub client_conns: Vec<RelayHalf>,
    pub created: Instant,
}

pub struct RelayHalf {
    pub conn: quinn::Connection,
}

impl NodeHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_node(&self, handle: std::sync::Arc<NodeHandle>) {
        self.nodes
            .lock()
            .unwrap()
            .insert(handle.node_id.clone(), handle);
    }

    pub fn remove_node(&self, node_id: &str) -> Option<std::sync::Arc<NodeHandle>> {
        self.nodes.lock().unwrap().remove(node_id)
    }

    pub fn node(&self, node_id: &str) -> Option<std::sync::Arc<NodeHandle>> {
        self.nodes.lock().unwrap().get(node_id).cloned()
    }

    pub fn nodes(&self) -> Vec<std::sync::Arc<NodeHandle>> {
        self.nodes.lock().unwrap().values().cloned().collect()
    }

    /// Best public endpoint of a node, if it is attached here.
    pub fn node_endpoints(&self, node_id: &str) -> Vec<String> {
        self.node(node_id)
            .map(|n| n.endpoints.lock().unwrap().clone())
            .unwrap_or_default()
    }

    pub fn add_client(&self, id: String, tx: mpsc::Sender<ClientPush>) {
        self.clients.lock().unwrap().insert(id, tx);
    }

    pub fn remove_client(&self, id: &str) {
        self.clients.lock().unwrap().remove(id);
    }

    pub fn client(&self, id: &str) -> Option<mpsc::Sender<ClientPush>> {
        self.clients.lock().unwrap().get(id).cloned()
    }

    pub fn push_to_node(&self, node_id: &str, msg: ServerMsg) -> bool {
        if let Some(node) = self.node(node_id) {
            return node.tx.try_send(msg).is_ok();
        }
        false
    }

    pub fn push_to_client(&self, account_id: &str, msg: ClientPush) -> bool {
        if let Some(tx) = self.client(account_id) {
            return tx.try_send(msg).is_ok();
        }
        false
    }

    /// Register one half of a relay session. Returns the peer connection when a partner is already
    /// waiting, at which point the caller starts piping bytes between the two.
    ///
    /// Halves are queued per role and paired in arrival order (see [`NodeHub::relay`] for why a
    /// single slot would orphan a concurrent join). A slot is removed only when both queues are empty,
    /// so a burst of joins leaves no half behind.
    pub fn relay_join(
        &self,
        sid: &str,
        is_node: bool,
        conn: quinn::Connection,
    ) -> Option<(quinn::Connection, quinn::Connection)> {
        let mut map = self.relay.lock().unwrap();
        let slot = map.entry(sid.to_string()).or_insert_with(|| RelaySlot {
            node_conns: Vec::new(),
            client_conns: Vec::new(),
            created: Instant::now(),
        });
        let paired = pair_half(
            &mut slot.node_conns,
            &mut slot.client_conns,
            is_node,
            RelayHalf { conn },
        );
        if slot.node_conns.is_empty() && slot.client_conns.is_empty() {
            map.remove(sid);
        }
        paired.map(|(node, client)| (node.conn, client.conn))
    }

    /// Drop rendezvous entries that were never completed.
    pub fn sweep_relay(&self, older_than: std::time::Duration) {
        let mut map = self.relay.lock().unwrap();
        map.retain(|_, slot| slot.created.elapsed() < older_than);
    }
}

/// Pair one arriving half with the longest-waiting opposite half, or queue it.
///
/// Returns the (node, client) pair when a partner was waiting, or `None` when the half is queued.
/// Generic over the half so the ordering rule is testable without a QUIC connection: a regression
/// here silently orphans a stream instead of failing loudly.
fn pair_half<T>(
    node_conns: &mut Vec<T>,
    client_conns: &mut Vec<T>,
    is_node: bool,
    half: T,
) -> Option<(T, T)> {
    let (mine, theirs) = if is_node {
        (node_conns, client_conns)
    } else {
        (client_conns, node_conns)
    };
    if theirs.is_empty() {
        mine.push(half);
        return None;
    }
    // Pair with the longest-waiting partner so arrival order is preserved.
    let peer = theirs.remove(0);
    Some(if is_node { (half, peer) } else { (peer, half) })
}

#[cfg(test)]
mod tests {
    use super::pair_half;

    /// A lone half waits, and its partner pairs with it in the correct role order.
    #[test]
    fn a_lone_half_waits_for_its_partner() {
        let (mut n, mut c): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
        assert!(pair_half(&mut n, &mut c, false, 1).is_none());
        assert_eq!(c, vec![1]);
        assert!(n.is_empty());
        let (node, client) = pair_half(&mut n, &mut c, true, 2).expect("client was waiting");
        assert_eq!((node, client), (2, 1));
        assert!(n.is_empty() && c.is_empty());
    }

    /// Two clients racing the same session must each get their own node half. A single-slot table
    /// would replace the first client and orphan its stream, which is the bug this guards.
    #[test]
    fn concurrent_clients_each_pair_with_a_distinct_node_half() {
        let (mut n, mut c): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
        assert!(pair_half(&mut n, &mut c, false, 10).is_none());
        assert!(pair_half(&mut n, &mut c, false, 11).is_none());
        assert_eq!(c, vec![10, 11], "both clients are queued, none overwritten");
        let first = pair_half(&mut n, &mut c, true, 20).expect("first client pairs");
        let second = pair_half(&mut n, &mut c, true, 21).expect("second client pairs");
        assert_eq!(first, (20, 10), "arrival order is preserved");
        assert_eq!(second, (21, 11));
        assert!(n.is_empty() && c.is_empty());
    }
}

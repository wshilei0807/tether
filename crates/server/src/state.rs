//! Shared application state.

use std::sync::Arc;

use crate::config::Config;
use crate::db::Pool;
use crate::hub::NodeHub;

/// Everything a request handler needs. Cheap to clone; all heavy data lives behind `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub pool: Pool,
    pub cfg: Arc<Config>,
    pub hub: Arc<NodeHub>,
    /// This replica's relay address, as advertised to peers.
    pub relay_public: Arc<str>,
}

impl AppState {
    pub fn new(pool: Pool, cfg: Config) -> Self {
        let relay_public: Arc<str> = Arc::from(cfg.relay_public.as_str());
        Self {
            pool,
            cfg: Arc::new(cfg),
            hub: Arc::new(NodeHub::new()),
            relay_public,
        }
    }
}

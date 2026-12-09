//! Database access: pool creation and schema migration.

use anyhow::{Context, Result};
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

/// Embedded schema, applied on boot by every replica (idempotent, advisory-locked).
static MIGRATOR: Migrator = sqlx::migrate!();

pub type Pool = PgPool;

pub async fn connect(url: &str, max_connections: u32) -> Result<Pool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .min_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .test_before_acquire(true)
        .connect(url)
        .await
        .with_context(|| format!("cannot connect to postgres at {url}"))?;
    Ok(pool)
}

/// Apply the embedded schema. Idempotent, safe to run from every replica on boot: Postgres takes an
/// advisory lock inside `sqlx`'s migrator so concurrent replicas serialise.
pub async fn migrate(pool: &Pool) -> Result<()> {
    MIGRATOR
        .run(pool)
        .await
        .context("schema migration failed")?;
    Ok(())
}

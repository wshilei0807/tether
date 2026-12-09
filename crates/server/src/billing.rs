//! Billing: pricing lookup, ledger writes and balance reconciliation.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use tether_proto::Usage;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Price of one model in micro-credits per million tokens.
#[derive(Debug, Clone, Copy)]
pub struct Price {
    pub input: i64,
    pub output: i64,
    pub cache_read: i64,
    pub cache_write: i64,
}

/// Resolve the price of a model, falling back to the provider defaults.
pub async fn price_for(state: &AppState, provider: &str, model: &str) -> ApiResult<Price> {
    let row: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT input_micro, output_micro, cache_read_micro, cache_write_micro
         FROM prices WHERE provider = $1 AND model = $2",
    )
    .bind(provider)
    .bind(model)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((input, output, cache_read, cache_write)) = row {
        return Ok(Price {
            input,
            output,
            cache_read,
            cache_write,
        });
    }
    let fallback: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT input_micro, output_micro, cache_read_micro, cache_write_micro
         FROM price_defaults WHERE provider = $1",
    )
    .bind(provider)
    .fetch_optional(&state.pool)
    .await?;
    let (input, output, cache_read, cache_write) =
        fallback.ok_or_else(|| ApiError::bad_request(format!("unknown provider '{provider}'")))?;
    Ok(Price {
        input,
        output,
        cache_read,
        cache_write,
    })
}

/// Compute the charge in micro-credits. Token counts are per million, so the result is rounded up:
/// a fraction of a micro-credit still costs one.
pub fn cost_micro(p: &Price, u: &Usage, markup_micro: i64) -> i64 {
    let million: i128 = 1_000_000;
    let mut total: i128 = 0;
    total += (u.input as i128) * (p.input as i128);
    total += (u.output as i128) * (p.output as i128);
    total += (u.cache_read as i128) * (p.cache_read as i128);
    total += (u.cache_write as i128) * (p.cache_write as i128);
    // markup_micro is "credits per million tokens" added to the blended price.
    total += ((u.input + u.output + u.cache_read + u.cache_write) as i128) * (markup_micro as i128);
    let rounded = (total + million - 1) / million;
    rounded.clamp(0, i64::MAX as i128) as i64
}

/// Charge an account for one request. Idempotent by `request_id`, so a node may retry.
///
/// The ledger insert, the consumer debit and the owner's share all happen in one transaction, so a
/// crash between the statements can never leave the ledger and the balance disagreeing.
// Every parameter is a distinct piece of the charge; bundling them into a struct would only move
// the same list one call frame away.
#[allow(clippy::too_many_arguments)]
pub async fn charge(
    state: &AppState,
    account_id: Uuid,
    request_id: &str,
    provider: &str,
    model: &str,
    usage: &Usage,
    node_id: &str,
    markup_micro: i64,
    relayed: bool,
) -> ApiResult<Option<i64>> {
    if usage.is_zero() {
        return Ok(None);
    }
    let price = price_for(state, provider, model).await?;
    let amount = cost_micro(&price, usage, markup_micro);
    if amount <= 0 {
        return Ok(None);
    }

    let mut tx = state.pool.begin().await?;

    // The unique index on request_id makes the insert a no-op on retries; only the first report
    // moves money.
    let inserted: Option<(i64,)> = sqlx::query_as(
        "INSERT INTO ledger
           (account_id, request_id, kind, amount_micro, model, provider,
            input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, node_id, meta)
         VALUES ($1, $2, 'usage', $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (request_id) DO NOTHING
         RETURNING amount_micro",
    )
    .bind(account_id)
    .bind(request_id)
    .bind(-amount)
    .bind(model)
    .bind(provider)
    .bind(usage.input as i64)
    .bind(usage.output as i64)
    .bind(usage.cache_read as i64)
    .bind(usage.cache_write as i64)
    .bind(node_id)
    .bind(json!({ "relayed": relayed, "price": {
        "input": price.input, "output": price.output,
        "cache_read": price.cache_read, "cache_write": price.cache_write,
    }}))
    .fetch_optional(&mut *tx)
    .await?;

    if inserted.is_none() {
        // Another replica already billed this request; nothing to do.
        tx.rollback().await.ok();
        return Ok(None);
    }

    sqlx::query(
        "UPDATE accounts SET balance_micro = balance_micro - $1, updated_at = now() WHERE id = $2",
    )
    .bind(amount)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    // The sharing node's owner earns the markup.
    if markup_micro > 0 {
        let owner: Option<(Uuid,)> = sqlx::query_as("SELECT owner_id FROM nodes WHERE id = $1")
            .bind(node_id)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some((owner,)) = owner {
            let share = ((usage.input + usage.output + usage.cache_read + usage.cache_write)
                as i128
                * markup_micro as i128
                / 1_000_000) as i64;
            if share > 0 {
                sqlx::query(
                    "INSERT INTO ledger (account_id, request_id, kind, amount_micro, node_id, meta)
                     VALUES ($1, $2, 'share_income', $3, $4, $5)
                     ON CONFLICT (request_id) DO NOTHING",
                )
                .bind(owner)
                .bind(format!("share:{request_id}"))
                .bind(share)
                .bind(node_id)
                .bind(json!({ "source_account": account_id }))
                .execute(&mut *tx)
                .await?;
                sqlx::query("UPDATE accounts SET balance_micro = balance_micro + $1 WHERE id = $2")
                    .bind(share)
                    .bind(owner)
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }

    tx.commit().await?;
    Ok(Some(amount))
}

/// Top up an account (admin or payment webhook). Records the ledger entry and the new balance.
///
/// The reference is scoped to the account, so two accounts may legitimately use the same invoice
/// number. Both statements run in one transaction so the ledger and the balance cannot diverge.
pub async fn top_up(
    state: &AppState,
    account_id: Uuid,
    amount_micro: i64,
    reference: &str,
) -> ApiResult<i64> {
    if amount_micro == 0 {
        return Err(ApiError::bad_request("amount must be non zero"));
    }
    let mut tx = state.pool.begin().await?;
    let ledger_ref = format!("topup:{account_id}:{reference}");
    let inserted: Option<(i64,)> = sqlx::query_as(
        "INSERT INTO ledger (account_id, request_id, kind, amount_micro, meta)
         VALUES ($1, $2, 'topup', $3, $4)
         ON CONFLICT (request_id) DO NOTHING RETURNING amount_micro",
    )
    .bind(account_id)
    .bind(&ledger_ref)
    .bind(amount_micro)
    .bind(json!({ "reference": reference }))
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_none() {
        tx.rollback().await.ok();
        return Err(ApiError::conflict(
            "this top-up reference was already applied",
        ));
    }
    let row: (i64,) = sqlx::query_as(
        "UPDATE accounts SET balance_micro = balance_micro + $1, updated_at = now()
         WHERE id = $2 RETURNING balance_micro",
    )
    .bind(amount_micro)
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.0)
}

/// One ledger row for the usage history endpoint.
type LedgerRow = (
    i64,
    String,
    i64,
    String,
    String,
    i64,
    i64,
    i64,
    i64,
    String,
    DateTime<Utc>,
);

pub async fn history(
    state: &AppState,
    account_id: Uuid,
    limit: i64,
    before: Option<DateTime<Utc>>,
) -> ApiResult<Vec<Value>> {
    let limit = limit.clamp(1, 500);
    let rows: Vec<LedgerRow> = sqlx::query_as(
        "SELECT id, kind, amount_micro, model, provider, input_tokens, output_tokens,
                cache_read_tokens, cache_write_tokens, node_id, created_at
         FROM ledger WHERE account_id = $1 AND ($2::timestamptz IS NULL OR created_at < $2)
         ORDER BY created_at DESC LIMIT $3",
    )
    .bind(account_id)
    .bind(before)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, kind, amount, model, provider, input, output, cr, cw, node, at)| {
                json!({
                    "id": id, "kind": kind, "amount_micro": amount,
                    "amount": amount as f64 / 1_000_000.0,
                    "model": model, "provider": provider,
                    "input_tokens": input, "output_tokens": output,
                    "cache_read_tokens": cr, "cache_write_tokens": cw,
                    "node_id": node, "created_at": at,
                })
            },
        )
        .collect())
}

/// Aggregate usage per model for the dashboard.
pub async fn summary(state: &AppState, account_id: Uuid) -> ApiResult<Value> {
    let rows: Vec<(String, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT provider, model, SUM(input_tokens)::bigint, SUM(output_tokens)::bigint,
                SUM(amount_micro)::bigint
         FROM ledger WHERE account_id = $1 AND kind = 'usage'
         GROUP BY provider, model ORDER BY 5 ASC",
    )
    .bind(account_id)
    .fetch_all(&state.pool)
    .await?;
    let models: Vec<Value> = rows
        .into_iter()
        .map(|(provider, model, input, output, amount)| {
            json!({
                "provider": provider, "model": model,
                "input_tokens": input, "output_tokens": output,
                "amount_micro": amount, "amount": amount as f64 / 1_000_000.0,
            })
        })
        .collect();
    Ok(json!({ "models": models }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_rounds_up_and_applies_markup() {
        let p = Price {
            input: 3_000_000,
            output: 15_000_000,
            cache_read: 300_000,
            cache_write: 3_750_000,
        };
        let u = Usage {
            input: 1000,
            output: 500,
            cache_read: 0,
            cache_write: 0,
        };
        // 1000 * 3 + 500 * 15 = 10500 micro-credits
        assert_eq!(cost_micro(&p, &u, 0), 10_500);
        // 1 token at 1 micro/million rounds up to 1
        let tiny = Usage {
            input: 1,
            output: 0,
            cache_read: 0,
            cache_write: 0,
        };
        assert_eq!(
            cost_micro(
                &Price {
                    input: 1,
                    output: 0,
                    cache_read: 0,
                    cache_write: 0
                },
                &tiny,
                0
            ),
            1
        );
        // markup is per million tokens
        assert_eq!(cost_micro(&p, &u, 1_000_000), 12_000);
    }
}

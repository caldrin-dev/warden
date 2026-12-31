//! Reclaim abandoned credentials without trusting a Cloudflare display name.
use super::send::{forget, remove};
use crate::policy::SecretBackend;
use sqlx::PgPool;

/// Claim a bounded batch. A dropped future leaves the rows for a later pass.
pub(crate) async fn sweep(
    pool: &PgPool,
    backend: &dyn SecretBackend,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM cloudflare_tokens WHERE expires_at <= $1 AND token_id IS NULL")
        .bind(now)
        .execute(pool)
        .await?;
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "UPDATE cloudflare_tokens SET retry_at=$1::bigint+60 WHERE operation IN
        (SELECT operation FROM cloudflare_tokens WHERE retry_at <= $1 AND token_id IS NOT NULL
        ORDER BY retry_at LIMIT 8 FOR UPDATE SKIP LOCKED)
        RETURNING operation,target,account,token_id",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;
    for (op, name, account, id) in rows {
        let Ok(name) = name.parse() else { continue };
        if let Ok(target) = backend.cloudflare(&name).await
            && target.binding.account == account
            && remove(&target, &id).await
        {
            forget(pool, &op).await;
        }
    }
    Ok(())
}

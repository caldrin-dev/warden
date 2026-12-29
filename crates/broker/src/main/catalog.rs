//! `warden-server stage-catalog`.

use std::path::PathBuf;

use anyhow::Result;
use sqlx::PgPool;
use warden_broker::config::CatalogConfig;
use warden_broker::policy::OnePasswordConnect;
use warden_broker::{server_cli, store};
use warden_broker_proto::output::println;

use crate::deployment;

#[derive(clap::Args)]
pub(crate) struct StageCatalog {
    /// Verify a staged revision using only its bound credential IDs.
    #[arg(long, conflicts_with_all = ["commit", "from"])]
    verify: Option<String>,
    /// Export the verified metadata only to a new private JSON file.
    #[arg(long, requires = "verify")]
    export: Option<PathBuf>,
    /// Read a complete versioned catalog instead of discovering legacy tags.
    #[arg(long)]
    from: Option<PathBuf>,
    /// Replace an existing deployment's policy only at this approved digest.
    #[arg(long, requires = "from")]
    replace: Option<String>,
    /// Add Nomad management targets, the issuer or Tailscale targets to the catalog approved
    /// at this digest. Grants and rules stay.
    #[arg(long, requires = "from", conflicts_with = "replace")]
    extend: Option<String>,
    /// Remove API secrets from the catalog approved at this digest. The rules and grants that
    /// name one end. All others stay.
    #[arg(
        long,
        value_name = "OLD_DIGEST",
        requires = "items",
        conflicts_with_all = ["from", "replace", "extend", "verify", "export"]
    )]
    remove: Option<String>,
    /// The 1Password item ID of an API secret to remove. Repeat it for more.
    #[arg(long = "item", value_name = "ITEM_ID", requires = "remove")]
    items: Vec<String>,
    /// Commit the verified catalog. The default rolls the change back.
    #[arg(long)]
    commit: bool,
}

/// The database of the deployment whose catalog is changed: a change is of the catalog that a
/// deployment is approved for.
async fn changed(beside: Option<PgPool>) -> Result<PgPool> {
    Ok(match beside {
        Some(pool) => pool,
        None => store::open_existing(&deployment()?).await?,
    })
}

/// How many entries there are, and their digest.
fn summed_up(commit: bool, count: usize, digest: &str) {
    let action = if commit {
        "staged"
    } else {
        "verified and rolled back"
    };
    println!("{action} {count} catalog entries");
    println!("revision {digest}");
}

pub(crate) async fn run(args: StageCatalog) -> Result<u8> {
    let StageCatalog {
        verify,
        export,
        from,
        replace,
        extend,
        remove,
        items,
        commit,
    } = args;
    let config = CatalogConfig::from_env()?;
    // First: nothing is written to or said of a catalog beside another deployment.
    let beside = match &config.deployment {
        Some(deployment) => server_cli::open_if_there(deployment).await?,
        None => None,
    };
    let settings = config.connect;
    let client = OnePasswordConnect::new(settings.url, settings.token, settings.vault)?;
    if let Some(revision) = verify {
        let checked = client.with_catalog(&revision).await?;
        if let Some(path) = export {
            checked.export_catalog(path).await?;
        }
        println!("verified catalog and credential bindings");
        return Ok(0);
    }
    if let Some(pin) = remove {
        anyhow::ensure!(
            settings.revision.as_ref() == Some(&pin),
            "removal requires the configured catalog revision"
        );
        let pool = changed(beside).await?;
        let removal = client
            .remove_from_catalog(&items, &pool, &pin, commit)
            .await?;
        for removed in &removal.said {
            println!("{removed}");
        }
        println!("Every other entry, grant and rule stays as it is.");
        // Before the log: the operator needs the new revision even if it takes nothing.
        summed_up(commit, removal.count, &removal.digest);
        if !removal.entries.is_empty() {
            let subject = "what named a removed catalog entry";
            server_cli::record_revocation(&pool, &removal.entries, subject).await;
        }
        return Ok(0);
    }
    let (count, digest) = if let Some(file) = from {
        if let Some(pin) = replace.as_ref().or(extend.as_ref()) {
            let pool = changed(beside).await?;
            if extend.is_some() {
                anyhow::ensure!(
                    settings.revision.as_ref() == Some(pin),
                    "extension requires the configured catalog revision"
                );
                let (count, digest, added) =
                    client.extend_catalog(file, &pool, pin, commit).await?;
                for addition in added {
                    println!("{addition}");
                }
                println!("Every other entry, grant, rule and pending request stays as it is.");
                (count, digest)
            } else {
                client
                    .import_catalog(file, Some((pool, pin.clone())), commit)
                    .await?
            }
        } else {
            client.import_catalog(file, None, commit).await?
        }
    } else {
        client.stage_catalog(commit).await?
    };
    summed_up(commit, count, &digest);
    Ok(0)
}

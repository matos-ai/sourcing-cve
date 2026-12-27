mod follower;
mod settings;

use std::io::{self, IsTerminal};

use anyhow::{Context, bail};
use chrono::TimeDelta;
use clap::Parser;
use sourcing_cve_core::{
    application::ReadSource,
    domain::watch::Watch,
    infrastructure::{
        advisory::{AdvisoryClient, Endpoints},
        postgres::{PgAdvisoryRepository, migrate},
    },
};
use sqlx::postgres::PgPoolOptions;
use tokio::{
    select,
    signal::{
        ctrl_c,
        unix::{SignalKind, signal},
    },
    task::JoinSet,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::{follower::follow, settings::Settings};

const LOG_FILTER: &str = "info,sqlx=warn";
const MAX_CONNECTIONS: u32 = 5;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let settings = Settings::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(LOG_FILTER));
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if io::stdout().is_terminal() {
        logs.init();
    } else {
        logs.json().init();
    }

    select! {
        result = run(settings) => result,
        result = stop_requested() => {
            info!("stopping");
            result.context("cannot listen for the stop signal")
        }
    }
}

async fn run(settings: Settings) -> anyhow::Result<()> {
    let watch = Watch::new(settings.keywords.0, settings.exclude.0)?;
    let mut sources = settings.sources.0;
    sources.sort_unstable();
    sources.dedup();
    if sources.is_empty() {
        bail!("SOURCES names no source");
    }
    let client = AdvisoryClient::new(Endpoints::default())?;

    let pool = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect(&settings.database_url)
        .await
        .context("cannot connect to the database")?;
    migrate(&pool)
        .await
        .context("cannot migrate the database")?;

    let read_source = ReadSource::new(
        client,
        PgAdvisoryRepository::new(pool),
        watch,
        TimeDelta::days(settings.lookback_days.into()),
    );
    let mut tasks = JoinSet::new();
    for source in sources {
        info!(%source, "source followed");
        tasks.spawn(follow(read_source.clone(), source));
    }
    tasks.join_next().await;
    bail!("a source reader crashed")
}

async fn stop_requested() -> io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    select! {
        result = ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

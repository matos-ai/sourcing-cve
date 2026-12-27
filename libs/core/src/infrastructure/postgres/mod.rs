mod advisory;
mod signal;

use sqlx::{PgPool, migrate::MigrateError};

use crate::domain::advisory::ports::RepositoryError;

pub use advisory::PgAdvisoryRepository;
pub use signal::PgSignalRepository;

pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    sqlx::migrate!("../../migrations").run(pool).await
}

fn unavailable(error: sqlx::Error) -> RepositoryError {
    RepositoryError::Unavailable(error.to_string())
}

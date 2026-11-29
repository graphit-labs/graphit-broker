//! SQLite file configuration and its startup failures.
mod config;
mod error;

pub use config::SqliteControlConfig;
pub use error::SqliteControlError;

type Result<T> = std::result::Result<T, SqliteControlError>;

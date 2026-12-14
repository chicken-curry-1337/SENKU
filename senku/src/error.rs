use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("invalid op: {0}")]
    InvalidOp(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("noise error: {0}")]
    Noise(#[from] snow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

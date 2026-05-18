use thiserror::Error;

#[derive(Debug, Error)]
pub enum RansomError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid state: {0}")]
    InvalidState(String),

    #[error("Crypto error: {0}")]
    Crypto(String),
}

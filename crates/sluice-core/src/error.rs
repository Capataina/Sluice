use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Separates origin-level rate-limiting/tarpit faults from proxy-layer or caller faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    None,
    OriginRateLimit,
    OriginServerBusy,
    OriginTarpit,
    ProxyError,
    Timeout,
    Aborted,
    TransportError,
}

#[derive(Debug, Error)]
pub enum SluiceError {
    #[error("invalid sluice configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("invalid HTTP method or header: {0}")]
    InvalidRequest(String),

    #[error("request aborted by caller signal")]
    Aborted,

    #[error("request timed out after {0} ms")]
    Timeout(u64),

    #[error("failed to initialise TLS/HTTP substrate for shard: {0}")]
    SubstrateInit(String),

    #[error("proxy error ({proxy}): {message}")]
    ProxyError { proxy: String, message: String },

    #[error("transport error: {0}")]
    Transport(String),
}

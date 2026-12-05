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

    #[error(
        "lane ({origin}, {proxy}) cooling down for {retry_after_ms} ms (exceeds max_queue_wait_ms)"
    )]
    LaneCooldown {
        origin: String,
        proxy: String,
        retry_after_ms: u64,
    },

    #[error(
        "proxy circuit open for {proxy} ({retry_after_ms} ms remaining, exceeds max_queue_wait_ms)"
    )]
    ProxyCircuitOpen { proxy: String, retry_after_ms: u64 },

    #[error("proxy authentication failed for {proxy}")]
    ProxyAuthFailed { proxy: String },

    #[error("proxy error ({proxy}): {message}")]
    ProxyError { proxy: String, message: String },

    #[error("transport error: {0}")]
    Transport(String),
}

impl SluiceError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::InvalidUrl { .. } => "INVALID_URL",
            Self::InvalidRequest(_) => "INVALID_REQUEST",
            Self::Aborted => "ABORTED",
            Self::Timeout(_) => "TIMEOUT",
            Self::SubstrateInit(_) => "SUBSTRATE_INIT",
            Self::LaneCooldown { .. } => "LANE_COOLDOWN",
            Self::ProxyCircuitOpen { .. } => "PROXY_CIRCUIT_OPEN",
            Self::ProxyAuthFailed { .. } => "PROXY_AUTH_FAILED",
            Self::ProxyError { .. } => "PROXY_ERROR",
            Self::Transport(_) => "TRANSPORT_ERROR",
        }
    }

    /// Encodes a structured envelope (`SLUICE_ERR:<CODE>|<json_meta>|<human_message>`)
    /// so the TypeScript N-API layer decodes typed `SluiceTransportError` fields without
    /// fragile string parsing.
    pub fn encode_structured(&self) -> String {
        let code = self.error_code();
        let meta = match self {
            Self::LaneCooldown {
                origin,
                proxy,
                retry_after_ms,
            } => serde_json::json!({
                "origin": origin,
                "proxy": proxy,
                "retryAfterMs": retry_after_ms,
            }),
            Self::ProxyCircuitOpen {
                proxy,
                retry_after_ms,
            } => serde_json::json!({
                "proxy": proxy,
                "retryAfterMs": retry_after_ms,
            }),
            Self::ProxyAuthFailed { proxy } | Self::ProxyError { proxy, .. } => {
                serde_json::json!({ "proxy": proxy })
            }
            Self::Timeout(ms) => serde_json::json!({ "timeoutMs": ms }),
            _ => serde_json::json!({}),
        };
        format!("SLUICE_ERR:{code}|{meta}|{self}")
    }
}

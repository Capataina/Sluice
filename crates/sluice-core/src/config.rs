use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use wreq_util::Profile;

use crate::coherence::CoherenceMode;
use crate::error::SluiceError;
use crate::soft_block::SoftBlockConfig;

/// Concrete browser TLS + HTTP/2 impersonation profiles supported by Sluice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfile {
    #[serde(alias = "chrome_131")]
    Chrome131,
    #[serde(alias = "chrome_136")]
    Chrome136,
    #[serde(alias = "chrome_142")]
    Chrome142,
    #[serde(alias = "firefox_133")]
    Firefox133,
    #[serde(alias = "firefox_136")]
    Firefox136,
    #[serde(alias = "firefox_144")]
    Firefox144,
    #[serde(alias = "safari_18")]
    Safari18,
    #[serde(alias = "edge_136")]
    Edge136,
}

impl TlsProfile {
    pub const CHROME_VERSIONS: &'static [TlsProfile] = &[
        TlsProfile::Chrome131,
        TlsProfile::Chrome136,
        TlsProfile::Chrome142,
    ];

    pub const FIREFOX_VERSIONS: &'static [TlsProfile] = &[
        TlsProfile::Firefox133,
        TlsProfile::Firefox136,
        TlsProfile::Firefox144,
    ];

    /// Realistic 20-slot weighted desktop browser distribution for `TlsProfileSelection::Auto`:
    /// Chrome 136 (35%), Chrome 142 (25%), Safari 18 (15%), Firefox 136 (10%), Edge 136 (10%), Firefox 144 (5%).
    pub const AUTO_WEIGHTED_PROFILES: &'static [TlsProfile] = &[
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome136,
        TlsProfile::Chrome142,
        TlsProfile::Chrome142,
        TlsProfile::Chrome142,
        TlsProfile::Chrome142,
        TlsProfile::Chrome142,
        TlsProfile::Safari18,
        TlsProfile::Safari18,
        TlsProfile::Safari18,
        TlsProfile::Firefox136,
        TlsProfile::Firefox136,
        TlsProfile::Edge136,
        TlsProfile::Edge136,
        TlsProfile::Firefox144,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TlsProfile::Chrome131 => "chrome_131",
            TlsProfile::Chrome136 => "chrome_136",
            TlsProfile::Chrome142 => "chrome_142",
            TlsProfile::Firefox133 => "firefox_133",
            TlsProfile::Firefox136 => "firefox_136",
            TlsProfile::Firefox144 => "firefox_144",
            TlsProfile::Safari18 => "safari_18",
            TlsProfile::Edge136 => "edge_136",
        }
    }

    pub fn to_wreq_emulation(self) -> Profile {
        match self {
            TlsProfile::Chrome131 => Profile::Chrome131,
            TlsProfile::Chrome136 => Profile::Chrome136,
            TlsProfile::Chrome142 => Profile::Chrome142,
            TlsProfile::Firefox133 => Profile::Firefox133,
            TlsProfile::Firefox136 => Profile::Firefox136,
            TlsProfile::Firefox144 => Profile::Firefox144,
            TlsProfile::Safari18 => Profile::Safari18,
            TlsProfile::Edge136 => Profile::Edge136,
        }
    }

    /// Deterministically resolves either a concrete profile name (`chrome_136`, `firefox136`)
    /// or a browser family hint (`chrome`, `firefox`, `safari`, `edge`) seeded by `session_id`
    /// so a session always locks onto one concrete browser version for its entire lifetime.
    pub fn resolve_deterministic(
        hint: Option<&str>,
        session_id: &str,
        default: TlsProfile,
    ) -> Self {
        let Some(raw) = hint.map(|s| s.trim().to_ascii_lowercase()) else {
            return default;
        };
        if raw.is_empty() {
            return default;
        }
        match raw.as_str() {
            "chrome_131" | "chrome131" => TlsProfile::Chrome131,
            "chrome_136" | "chrome136" => TlsProfile::Chrome136,
            "chrome_142" | "chrome142" => TlsProfile::Chrome142,
            "firefox_133" | "firefox133" => TlsProfile::Firefox133,
            "firefox_136" | "firefox136" => TlsProfile::Firefox136,
            "firefox_144" | "firefox144" => TlsProfile::Firefox144,
            "safari" | "safari_18" | "safari18" => TlsProfile::Safari18,
            "edge" | "edge_136" | "edge136" => TlsProfile::Edge136,
            "chrome" => pick_seeded(Self::CHROME_VERSIONS, session_id),
            "firefox" => pick_seeded(Self::FIREFOX_VERSIONS, session_id),
            _ => default,
        }
    }
}

fn pick_seeded(slice: &[TlsProfile], key: &str) -> TlsProfile {
    // Deterministic FNV-1a 64-bit hash (stable across Rust versions and platforms).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    slice[(hash as usize) % slice.len()]
}

/// Strategy for selecting a session's birth TLS profile when no per-request hint is provided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfileSelection {
    Single(TlsProfile),
    /// Deterministic weighted desktop browser mix (Chrome 136/142, Safari 18, Firefox 136/144, Edge 136).
    Auto,
    /// Deterministic selection restricted to an explicit caller-supplied subset of profiles.
    List(Vec<TlsProfile>),
}

impl TlsProfileSelection {
    pub fn select_for_key(&self, key: &str, fallback: TlsProfile) -> TlsProfile {
        match self {
            Self::Single(p) => *p,
            Self::Auto => pick_seeded(TlsProfile::AUTO_WEIGHTED_PROFILES, key),
            Self::List(list) if !list.is_empty() => pick_seeded(list, key),
            Self::List(_) => fallback,
        }
    }
}

/// Connection pooling behaviour for proxy endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// Keep HTTP/2 & TLS tunnels warm across requests (default; ideal for sticky/ISP/DC proxies).
    #[default]
    Sticky,
    /// Disable cross-request idle socket reuse on sessionless calls so rotating residential
    /// gateways assign a fresh exit IP on each request while explicit `sessionId`s stay sticky.
    Rotating,
}

impl ProxyMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sticky" => Some(Self::Sticky),
            "rotating" => Some(Self::Rotating),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AimdConfig {
    pub initial_concurrency_per_lane: usize,
    pub min_concurrency_per_lane: usize,
    pub max_concurrency_per_lane: usize,
    pub decrease_factor: f64,
    pub ttfb_spike_multiplier: f64,
    pub ewma_alpha: f64,
    pub min_ewma_samples: u64,
    pub min_spike_floor_ms: f64,
    pub default_retry_after_ms: u64,
    pub max_retry_after_secs: u64,
    /// Optional fail-fast queue wait cap in ms. When a lane cooldown or slot wait exceeds
    /// this ceiling, Sluice fails immediately with `SluiceError::LaneCooldown` instead of
    /// holding caller worker slots asleep (recommended for flat Crawlee worker pools).
    #[serde(default)]
    pub max_queue_wait_ms: Option<u64>,
}

impl Default for AimdConfig {
    fn default() -> Self {
        Self {
            initial_concurrency_per_lane: 4,
            min_concurrency_per_lane: 1,
            max_concurrency_per_lane: 32,
            decrease_factor: 0.5,
            ttfb_spike_multiplier: 2.5,
            ewma_alpha: 0.2,
            min_ewma_samples: 3,
            min_spike_floor_ms: 150.0,
            default_retry_after_ms: 500,
            max_retry_after_secs: 300,
            max_queue_wait_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub max_pool_memory_mb: usize,
    pub estimated_shard_memory_kb: usize,
    pub pool_idle_timeout_secs: u64,
    pub default_tls_profile: TlsProfile,
    /// Optional multi-profile selection strategy (`Auto` weighted desktop mix or explicit list).
    #[serde(default)]
    pub tls_profiles: Option<TlsProfileSelection>,
    pub use_http2: bool,
    pub ignore_tls_errors: bool,
    pub extra_ca_pem: Option<String>,
    /// Optional proxy pool for origin-aware health-weighted P2C selection
    /// at session birth (or for sessionless requests) when no explicit `proxy_url` is set.
    #[serde(default)]
    pub proxy_pool: Vec<String>,
    /// Connection reuse mode for proxies (`Sticky` default vs `Rotating` for rotating gateways).
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    /// L4–L7 `User-Agent` / `Sec-CH-UA*` coherence policy against the pinned `TlsProfile`.
    #[serde(default)]
    pub header_coherence: CoherenceMode,
    /// Transport-layer WAF challenge header classifier feeding straight into `(origin, proxy)` AIMD.
    #[serde(default)]
    pub soft_block: SoftBlockConfig,
    pub aimd: AimdConfig,
    pub trace_file: Option<PathBuf>,
    pub trace_interval_ms: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_pool_memory_mb: 256,
            estimated_shard_memory_kb: 512,
            pool_idle_timeout_secs: 90,
            default_tls_profile: TlsProfile::Chrome136,
            tls_profiles: None,
            use_http2: true,
            ignore_tls_errors: false,
            extra_ca_pem: None,
            proxy_pool: Vec::new(),
            proxy_mode: ProxyMode::Sticky,
            header_coherence: CoherenceMode::Warn,
            soft_block: SoftBlockConfig::default(),
            aimd: AimdConfig::default(),
            trace_file: None,
            trace_interval_ms: 250,
        }
    }
}

impl EngineConfig {
    pub fn validate(&self) -> Result<(), SluiceError> {
        if self.max_pool_memory_mb == 0 {
            return Err(SluiceError::InvalidConfig(
                "max_pool_memory_mb must be > 0".into(),
            ));
        }
        if self.estimated_shard_memory_kb == 0 {
            return Err(SluiceError::InvalidConfig(
                "estimated_shard_memory_kb must be > 0".into(),
            ));
        }
        let a = &self.aimd;
        if a.min_concurrency_per_lane == 0 {
            return Err(SluiceError::InvalidConfig(
                "aimd.min_concurrency_per_lane must be >= 1".into(),
            ));
        }
        if a.initial_concurrency_per_lane < a.min_concurrency_per_lane
            || a.initial_concurrency_per_lane > a.max_concurrency_per_lane
        {
            return Err(SluiceError::InvalidConfig(format!(
                "aimd.initial_concurrency_per_lane ({}) must be within [{}..={}]",
                a.initial_concurrency_per_lane,
                a.min_concurrency_per_lane,
                a.max_concurrency_per_lane
            )));
        }
        if !(0.0..1.0).contains(&a.decrease_factor) || a.decrease_factor == 0.0 {
            return Err(SluiceError::InvalidConfig(
                "aimd.decrease_factor must be strictly between 0.0 and 1.0".into(),
            ));
        }
        if !a.ttfb_spike_multiplier.is_finite() || a.ttfb_spike_multiplier <= 1.0 {
            return Err(SluiceError::InvalidConfig(
                "aimd.ttfb_spike_multiplier must be > 1.0".into(),
            ));
        }
        if !(0.0..=1.0).contains(&a.ewma_alpha) || a.ewma_alpha == 0.0 {
            return Err(SluiceError::InvalidConfig(
                "aimd.ewma_alpha must be in (0.0, 1.0]".into(),
            ));
        }
        if self.trace_interval_ms == 0 {
            return Err(SluiceError::InvalidConfig(
                "trace_interval_ms must be > 0".into(),
            ));
        }
        for (idx, raw_proxy) in self.proxy_pool.iter().enumerate() {
            let trimmed = raw_proxy.trim();
            if trimmed.is_empty() {
                return Err(SluiceError::InvalidConfig(format!(
                    "proxy_pool[{idx}] must not be empty or whitespace"
                )));
            }
            let parsed = url::Url::parse(trimmed).map_err(|e| {
                SluiceError::InvalidConfig(format!(
                    "proxy_pool[{idx}] is not a valid proxy URL: {e}"
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h")
                || parsed.host_str().is_none()
            {
                return Err(SluiceError::InvalidConfig(format!(
                    "proxy_pool[{idx}] must use http/https/socks5/socks5h with a host"
                )));
            }
            wreq::Proxy::all(trimmed).map_err(|e| {
                SluiceError::InvalidConfig(format!("proxy_pool[{idx}] rejected by transport: {e}"))
            })?;
        }
        if let Some(TlsProfileSelection::List(list)) = &self.tls_profiles
            && list.is_empty()
        {
            return Err(SluiceError::InvalidConfig(
                "tls_profiles list must not be empty".into(),
            ));
        }
        Ok(())
    }

    pub fn resolve_default_profile(&self, seed_key: &str) -> TlsProfile {
        match &self.tls_profiles {
            Some(sel) => sel.select_for_key(seed_key, self.default_tls_profile),
            None => self.default_tls_profile,
        }
    }

    pub fn max_pool_memory_bytes(&self) -> usize {
        self.max_pool_memory_mb.saturating_mul(1024 * 1024)
    }

    pub fn estimated_shard_memory_bytes(&self) -> usize {
        self.estimated_shard_memory_kb.saturating_mul(1024)
    }
}

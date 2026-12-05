use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::AimdConfig;
use crate::error::SluiceError;

const MAX_TRACKED_LANES: usize = 4096;
const IDLE_LANE_EXPIRY: Duration = Duration::from_secs(300);

/// Strips `username:password@` credentials from proxy URLs before storing them in
/// telemetry snapshots, lane keys, or error logs.
pub fn redact_proxy_url(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        return parsed.to_string().trim_end_matches('/').to_string();
    }
    if let Some((_, after_at)) = raw.rsplit_once('@') {
        return format!("redacted://{after_at}");
    }
    raw.to_string()
}

fn fnv1a_proxy_id(raw: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in raw.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Canonical per-(origin, proxy_endpoint) congestion control key.
///
/// `proxy` stores the credential-redacted display string for telemetry/errors, while
/// `proxy_id` hashes the full raw proxy URL so credential-distinguished rotating/sticky
/// gateway sessions (`user-s1@gate` vs `user-s2@gate`) keep independent AIMD lanes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct LaneKey {
    pub origin: String,
    pub proxy: String,
    #[serde(skip_serializing)]
    proxy_id: u64,
}

impl LaneKey {
    pub fn new(origin: impl Into<String>, proxy: Option<&str>) -> Self {
        match proxy.filter(|s| !s.is_empty()) {
            Some(raw) => Self {
                origin: origin.into(),
                proxy: redact_proxy_url(raw),
                proxy_id: fnv1a_proxy_id(raw),
            },
            None => Self {
                origin: origin.into(),
                proxy: "direct".to_string(),
                proxy_id: 0,
            },
        }
    }
}

/// Pure, deterministic state machine for one `(origin, proxy)` AIMD lane.
///
/// Law #2 (Truthful telemetry): `on_success` must receive ONLY `origin_ttfb_ms`
/// (`Stopwatch C`), never cold TCP/CONNECT/TLS handshake setup latency.
#[derive(Debug, Clone)]
pub struct AimdLaneState {
    pub cwnd: usize,
    pub clean_streak: usize,
    pub consecutive_429_streak: u32,
    pub ewma_ttfb_ms: Option<f64>,
    pub ewma_samples: u64,
    pub cooldown_until: Option<Instant>,
    pub count_2xx: u64,
    pub count_429: u64,
    pub count_503: u64,
    pub tarpit_backoffs: u64,
    pub soft_blocks: u64,
}

impl AimdLaneState {
    pub fn new(cfg: &AimdConfig) -> Self {
        Self {
            cwnd: cfg.initial_concurrency_per_lane,
            clean_streak: 0,
            consecutive_429_streak: 0,
            ewma_ttfb_ms: None,
            ewma_samples: 0,
            cooldown_until: None,
            count_2xx: 0,
            count_429: 0,
            count_503: 0,
            tarpit_backoffs: 0,
            soft_blocks: 0,
        }
    }

    /// Records a clean `2xx`/`3xx` origin response using `origin_ttfb_ms` ONLY.
    /// Returns `true` if a tarpit latency spike triggered multiplicative decrease.
    pub fn on_success(&mut self, status: u16, origin_ttfb_ms: f64, cfg: &AimdConfig) -> bool {
        if (200..300).contains(&status) {
            self.count_2xx += 1;
        }
        self.consecutive_429_streak = 0;
        let ttfb = origin_ttfb_ms.max(0.0);

        let mut tripped_tarpit = false;
        if let Some(ewma) = self.ewma_ttfb_ms {
            let threshold = (ewma * cfg.ttfb_spike_multiplier).max(cfg.min_spike_floor_ms);
            if self.ewma_samples >= cfg.min_ewma_samples && ttfb > threshold {
                self.multiplicative_decrease(cfg);
                self.tarpit_backoffs += 1;
                tripped_tarpit = true;
                self.ewma_ttfb_ms = Some(ewma + (ttfb - ewma) * (cfg.ewma_alpha * 0.25));
            } else {
                self.ewma_ttfb_ms = Some(ewma + (ttfb - ewma) * cfg.ewma_alpha);
            }
        } else {
            self.ewma_ttfb_ms = Some(ttfb);
        }
        self.ewma_samples += 1;

        if !tripped_tarpit {
            self.clean_streak += 1;
            if self.clean_streak >= self.cwnd {
                self.cwnd = (self.cwnd + 1).min(cfg.max_concurrency_per_lane);
                self.clean_streak = 0;
            }
        }

        tripped_tarpit
    }

    /// Records a `429` or `503` origin response, applying multiplicative decrease and
    /// honouring `Retry-After` with bounded exponential escalation on consecutive 429s.
    pub fn on_rate_limit(
        &mut self,
        status: u16,
        retry_after: Option<Duration>,
        now: Instant,
        cfg: &AimdConfig,
    ) -> Duration {
        self.on_rate_limit_with_soft_block(status, retry_after, false, now, cfg)
    }

    pub fn on_rate_limit_with_soft_block(
        &mut self,
        status: u16,
        retry_after: Option<Duration>,
        also_soft_block: bool,
        now: Instant,
        cfg: &AimdConfig,
    ) -> Duration {
        if status == 429 {
            self.count_429 += 1;
            self.consecutive_429_streak = self.consecutive_429_streak.saturating_add(1);
        } else if status == 503 {
            self.count_503 += 1;
        }
        if also_soft_block {
            self.soft_blocks += 1;
        }
        self.multiplicative_decrease(cfg);

        let max_cd = Duration::from_secs(cfg.max_retry_after_secs);
        let base_cd = retry_after
            .unwrap_or_else(|| Duration::from_millis(cfg.default_retry_after_ms))
            .min(max_cd);

        // Escalate politely only when consecutive 429s arrive with no intervening 2xx.
        let shift = self.consecutive_429_streak.saturating_sub(1).min(3);
        let mult = 1u32 << shift;
        let cd = base_cd.saturating_mul(mult).min(max_cd);

        let until = now + cd;
        self.cooldown_until = Some(match self.cooldown_until {
            Some(existing) if existing > until => existing,
            _ => until,
        });
        cd
    }

    /// Records a transport-level WAF soft-block (e.g. `cf-mitigated: challenge` on `200`/`403`),
    /// applying multiplicative decrease + bounded cooldown strictly to this `(origin, proxy)` lane
    /// while keeping observed HTTP status counters in algebraic parity with global metrics.
    pub fn on_soft_block(
        &mut self,
        status: u16,
        cooldown_override: Option<Duration>,
        now: Instant,
        cfg: &AimdConfig,
    ) -> Duration {
        if (200..300).contains(&status) {
            self.count_2xx += 1;
        }
        self.soft_blocks += 1;
        self.consecutive_429_streak = self.consecutive_429_streak.saturating_add(1);
        self.multiplicative_decrease(cfg);

        let max_cd = Duration::from_secs(cfg.max_retry_after_secs);
        let base_cd = cooldown_override
            .unwrap_or_else(|| Duration::from_millis(cfg.default_retry_after_ms))
            .min(max_cd);
        let shift = self.consecutive_429_streak.saturating_sub(1).min(3);
        let cd = base_cd.saturating_mul(1u32 << shift).min(max_cd);

        let until = now + cd;
        self.cooldown_until = Some(match self.cooldown_until {
            Some(existing) if existing > until => existing,
            _ => until,
        });
        cd
    }

    fn multiplicative_decrease(&mut self, cfg: &AimdConfig) {
        let reduced = ((self.cwnd as f64) * cfg.decrease_factor).floor() as usize;
        self.cwnd = reduced
            .max(cfg.min_concurrency_per_lane)
            .min(cfg.max_concurrency_per_lane);
        self.clean_streak = 0;
    }

    pub fn cooldown_remaining(&self, now: Instant) -> Duration {
        self.cooldown_until
            .and_then(|u| u.checked_duration_since(now))
            .unwrap_or(Duration::ZERO)
    }
}

/// Parses RFC 9110 `Retry-After` headers supporting both delta-seconds (`"3"`) and HTTP-date.
pub fn parse_retry_after(
    header_value: &str,
    now_sys: SystemTime,
    max_secs: u64,
) -> Option<Duration> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cap = Duration::from_secs(max_secs);
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs).min(cap));
    }
    if let Ok(target) = httpdate::parse_http_date(trimmed) {
        let delta = target.duration_since(now_sys).unwrap_or(Duration::ZERO);
        return Some(delta.min(cap));
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct LaneSnapshot {
    pub origin: String,
    pub proxy: String,
    pub cwnd: usize,
    pub inflight: usize,
    pub queued: usize,
    pub ewma_ttfb_ms: f64,
    pub cooldown_remaining_ms: u64,
    pub count_2xx: u64,
    pub count_429: u64,
    pub count_503: u64,
    pub tarpit_backoffs: u64,
    pub soft_blocks: u64,
}

struct LaneInner {
    state: AimdLaneState,
    inflight: usize,
    queued: usize,
    last_touched: Instant,
}

struct AimdLane {
    inner: Mutex<LaneInner>,
    notify: Notify,
}

/// RAII concurrency permit for a single `(origin, proxy)` lane.
/// Dropping the permit always releases the slot and wakes queued waiters.
pub struct LanePermit {
    lane: Arc<AimdLane>,
    pub key: LaneKey,
}

impl Drop for LanePermit {
    fn drop(&mut self) {
        {
            let mut inner = self.lane.inner.lock();
            inner.inflight = inner.inflight.saturating_sub(1);
            inner.last_touched = Instant::now();
        }
        self.lane.notify.notify_waiters();
    }
}

struct QueueGuard<'a> {
    lane: &'a AimdLane,
}

impl Drop for QueueGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.lane.inner.lock();
        inner.queued = inner.queued.saturating_sub(1);
    }
}

pub struct AimdController {
    config: AimdConfig,
    lanes: DashMap<LaneKey, Arc<AimdLane>>,
}

impl AimdController {
    pub fn new(config: AimdConfig) -> Self {
        Self {
            config,
            lanes: DashMap::new(),
        }
    }

    fn prune_idle_lanes_if_needed(&self) {
        if self.lanes.len() < MAX_TRACKED_LANES {
            return;
        }
        let now = Instant::now();
        let mut candidates: Vec<(LaneKey, Instant)> = Vec::new();
        for entry in self.lanes.iter() {
            let inner = entry.value().inner.lock();
            if inner.inflight == 0
                && inner.queued == 0
                && inner.state.cooldown_remaining(now).is_zero()
                && now.duration_since(inner.last_touched) >= IDLE_LANE_EXPIRY
            {
                candidates.push((entry.key().clone(), inner.last_touched));
            }
        }
        for (k, _) in candidates {
            self.lanes.remove(&k);
        }
    }

    fn get_or_create_lane(&self, key: &LaneKey) -> Arc<AimdLane> {
        if let Some(lane) = self.lanes.get(key) {
            return Arc::clone(lane.value());
        }
        self.prune_idle_lanes_if_needed();
        let cfg = self.config.clone();
        Arc::clone(
            self.lanes
                .entry(key.clone())
                .or_insert_with(|| {
                    Arc::new(AimdLane {
                        inner: Mutex::new(LaneInner {
                            state: AimdLaneState::new(&cfg),
                            inflight: 0,
                            queued: 0,
                            last_touched: Instant::now(),
                        }),
                        notify: Notify::new(),
                    })
                })
                .value(),
        )
    }

    /// Acquires a concurrency permit for `key`, respecting `cwnd`, any active `Retry-After`
    /// cooldown, and optional `max_queue_wait_ms` fail-fast cap while aborting promptly on `cancel`.
    ///
    /// INVARIANT: `notified` is registered and enabled BEFORE inspecting `lane.inner` so a
    /// concurrent permit release (`notify_waiters()`) between lock release and await can
    /// never cause a lost wake-up.
    pub async fn acquire(
        &self,
        key: LaneKey,
        cancel: &CancellationToken,
    ) -> Result<LanePermit, SluiceError> {
        let lane = self.get_or_create_lane(&key);
        let started = Instant::now();
        let max_wait = self.config.max_queue_wait_ms.map(Duration::from_millis);

        loop {
            if cancel.is_cancelled() {
                return Err(SluiceError::Aborted);
            }

            let notified = lane.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let wait_action = {
                let mut inner = lane.inner.lock();
                let now = Instant::now();
                inner.last_touched = now;
                let cd = inner.state.cooldown_remaining(now);
                if !cd.is_zero() {
                    if let Some(cap) = max_wait
                        && (cd > cap || started.elapsed().saturating_add(cd) > cap)
                    {
                        return Err(SluiceError::LaneCooldown {
                            origin: key.origin.clone(),
                            proxy: key.proxy.clone(),
                            retry_after_ms: cd.as_millis() as u64,
                        });
                    }
                    inner.queued += 1;
                    WaitAction::Cooldown(cd)
                } else if inner.inflight < inner.state.cwnd {
                    inner.inflight += 1;
                    WaitAction::Granted
                } else {
                    if let Some(cap) = max_wait
                        && started.elapsed() >= cap
                    {
                        return Err(SluiceError::LaneCooldown {
                            origin: key.origin.clone(),
                            proxy: key.proxy.clone(),
                            retry_after_ms: cap.as_millis() as u64,
                        });
                    }
                    inner.queued += 1;
                    WaitAction::WaitSlot
                }
            };

            match wait_action {
                WaitAction::Granted => {
                    return Ok(LanePermit {
                        lane: Arc::clone(&lane),
                        key,
                    });
                }
                WaitAction::Cooldown(cd) => {
                    let _guard = QueueGuard { lane: &lane };
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(SluiceError::Aborted),
                        _ = tokio::time::sleep(cd) => {}
                    }
                }
                WaitAction::WaitSlot => {
                    let _guard = QueueGuard { lane: &lane };
                    if let Some(cap) = max_wait {
                        let remaining = cap.saturating_sub(started.elapsed());
                        if remaining.is_zero() {
                            return Err(SluiceError::LaneCooldown {
                                origin: key.origin.clone(),
                                proxy: key.proxy.clone(),
                                retry_after_ms: cap.as_millis() as u64,
                            });
                        }
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(SluiceError::Aborted),
                            _ = tokio::time::sleep(remaining) => {
                                return Err(SluiceError::LaneCooldown {
                                    origin: key.origin.clone(),
                                    proxy: key.proxy.clone(),
                                    retry_after_ms: cap.as_millis() as u64,
                                });
                            }
                            _ = notified => {}
                        }
                    } else {
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(SluiceError::Aborted),
                            _ = notified => {}
                        }
                    }
                }
            }
        }
    }

    /// Returns `(origin_ready, origin_penalty)` for Origin-Aware P2C proxy selection.
    ///
    /// A proxy cooling down on `origin` (due to `429`, `503`, or WAF soft-block) returns
    /// `origin_ready = false` with a steep penalty so new sessions / sessionless requests
    /// automatically route around per-site blocks without avoiding that proxy on healthy sites.
    pub fn lane_routing_penalty(&self, origin: &str, proxy_url: &str, now: Instant) -> (bool, f64) {
        let key = LaneKey::new(origin, Some(proxy_url));
        let Some(lane) = self.lanes.get(&key) else {
            return (true, 0.0);
        };
        let inner = lane.value().inner.lock();
        let cd = inner.state.cooldown_remaining(now);
        if !cd.is_zero() {
            return (false, 500_000.0 + cd.as_millis() as f64);
        }
        let cwnd_deficit = self
            .config
            .initial_concurrency_per_lane
            .saturating_sub(inner.state.cwnd) as f64;
        let streak_pen = (inner.state.consecutive_429_streak as f64) * 200.0;
        let ttfb_pen = inner.state.ewma_ttfb_ms.unwrap_or(0.0) * 0.25;
        let soft_pen = (inner.state.soft_blocks.min(10) as f64) * 100.0;
        (
            true,
            cwnd_deficit * 150.0 + streak_pen + soft_pen + ttfb_pen,
        )
    }

    pub fn record_success(&self, key: &LaneKey, status: u16, origin_ttfb_ms: f64) -> (bool, usize) {
        let lane = self.get_or_create_lane(key);
        let (tripped, new_cwnd) = {
            let mut inner = lane.inner.lock();
            inner.last_touched = Instant::now();
            let tripped = inner.state.on_success(status, origin_ttfb_ms, &self.config);
            (tripped, inner.state.cwnd)
        };
        lane.notify.notify_waiters();
        (tripped, new_cwnd)
    }

    pub fn record_rate_limit(
        &self,
        key: &LaneKey,
        status: u16,
        retry_after_header: Option<&str>,
        also_soft_block: bool,
    ) -> (Duration, usize) {
        let lane = self.get_or_create_lane(key);
        let retry_after = retry_after_header.and_then(|h| {
            parse_retry_after(h, SystemTime::now(), self.config.max_retry_after_secs)
        });
        let (cd, new_cwnd) = {
            let mut inner = lane.inner.lock();
            inner.last_touched = Instant::now();
            let cd = inner.state.on_rate_limit_with_soft_block(
                status,
                retry_after,
                also_soft_block,
                Instant::now(),
                &self.config,
            );
            (cd, inner.state.cwnd)
        };
        (cd, new_cwnd)
    }

    pub fn record_soft_block(
        &self,
        key: &LaneKey,
        status: u16,
        cooldown_override: Option<Duration>,
    ) -> (Duration, usize) {
        let lane = self.get_or_create_lane(key);
        let (cd, new_cwnd) = {
            let mut inner = lane.inner.lock();
            inner.last_touched = Instant::now();
            let cd =
                inner
                    .state
                    .on_soft_block(status, cooldown_override, Instant::now(), &self.config);
            (cd, inner.state.cwnd)
        };
        (cd, new_cwnd)
    }

    pub fn snapshots(&self) -> Vec<LaneSnapshot> {
        let now = Instant::now();
        let mut out: Vec<LaneSnapshot> = self
            .lanes
            .iter()
            .map(|entry| {
                let inner = entry.value().inner.lock();
                LaneSnapshot {
                    origin: entry.key().origin.clone(),
                    proxy: entry.key().proxy.clone(),
                    cwnd: inner.state.cwnd,
                    inflight: inner.inflight,
                    queued: inner.queued,
                    ewma_ttfb_ms: inner.state.ewma_ttfb_ms.unwrap_or(0.0),
                    cooldown_remaining_ms: inner.state.cooldown_remaining(now).as_millis() as u64,
                    count_2xx: inner.state.count_2xx,
                    count_429: inner.state.count_429,
                    count_503: inner.state.count_503,
                    tarpit_backoffs: inner.state.tarpit_backoffs,
                    soft_blocks: inner.state.soft_blocks,
                }
            })
            .collect();
        out.sort_by(|a, b| a.origin.cmp(&b.origin).then(a.proxy.cmp(&b.proxy)));
        out
    }

    pub fn config(&self) -> &AimdConfig {
        &self.config
    }
}

enum WaitAction {
    Granted,
    Cooldown(Duration),
    WaitSlot,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn additive_increase_and_429_halving_with_consecutive_backoff() {
        let cfg = AimdConfig::default();
        let mut state = AimdLaneState::new(&cfg);
        assert_eq!(state.cwnd, 4);

        for _ in 0..4 {
            assert!(!state.on_success(200, 25.0, &cfg));
        }
        assert_eq!(state.cwnd, 5);
        assert_eq!(state.count_2xx, 4);

        // Redirects (302) count for AIMD health without inflating count_2xx.
        assert!(!state.on_success(302, 20.0, &cfg));
        assert_eq!(state.count_2xx, 4);

        let now = Instant::now();
        let cd1 = state.on_rate_limit(429, Some(Duration::from_secs(2)), now, &cfg);
        assert_eq!(cd1, Duration::from_secs(2));
        assert_eq!(state.cwnd, 2);

        // Consecutive 429 without intervening 2xx escalates cooldown 2s -> 4s.
        let cd2 = state.on_rate_limit(429, Some(Duration::from_secs(2)), now, &cfg);
        assert_eq!(cd2, Duration::from_secs(4));
        assert_eq!(state.cwnd, 1);

        // Clean 200 resets consecutive 429 streak.
        state.on_success(200, 25.0, &cfg);
        let cd3 = state.on_rate_limit(429, Some(Duration::from_secs(2)), now, &cfg);
        assert_eq!(cd3, Duration::from_secs(2));
    }

    #[test]
    fn origin_tarpit_triggers_backoff_while_steady_baseline_ramps() {
        let cfg = AimdConfig::default();
        let mut state = AimdLaneState::new(&cfg);
        for _ in 0..4 {
            assert!(!state.on_success(200, 25.0, &cfg));
        }
        assert_eq!(state.cwnd, 5);

        assert!(state.on_success(200, 2500.0, &cfg));
        assert_eq!(state.cwnd, 2);
        assert_eq!(state.tarpit_backoffs, 1);
    }

    #[test]
    fn redacts_proxy_credentials_from_lane_key() {
        let (user, pass) = ("demo_user", "demo_token");
        let raw = format!("http://{user}:{pass}@proxy.example.com:8080");
        let key = LaneKey::new("https://shop-a.test", Some(&raw));
        assert!(!key.proxy.contains(user));
        assert!(!key.proxy.contains(pass));
        assert!(key.proxy.contains("proxy.example.com:8080"));
    }

    #[test]
    fn parses_retry_after_delta_and_http_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_764_950_400);
        assert_eq!(
            parse_retry_after("7", now, 300),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after("9999", now, 300),
            Some(Duration::from_secs(300))
        );

        let future = now + Duration::from_secs(12);
        let http_date = httpdate::fmt_http_date(future);
        assert_eq!(
            parse_retry_after(&http_date, now, 300),
            Some(Duration::from_secs(12))
        );
    }

    #[tokio::test]
    async fn concurrent_permit_release_never_loses_wakeup() {
        let cfg = AimdConfig {
            initial_concurrency_per_lane: 1,
            max_concurrency_per_lane: 1,
            ..AimdConfig::default()
        };
        let ctrl = Arc::new(AimdController::new(cfg));
        let key = LaneKey::new("https://race.test", None);

        // Stress 200 tight permit handoffs under concurrency=1 with a hard timeout.
        let mut handles = Vec::new();
        for _ in 0..200 {
            let c = Arc::clone(&ctrl);
            let k = key.clone();
            handles.push(tokio::spawn(async move {
                let permit = c
                    .acquire(k, &CancellationToken::new())
                    .await
                    .expect("acquire");
                tokio::task::yield_now().await;
                drop(permit);
            }));
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            for h in handles {
                h.await.expect("task ok");
            }
        })
        .await
        .expect("all 200 concurrent handoffs must complete with zero lost wakeups");
    }

    #[tokio::test]
    async fn abort_cancels_queued_cooldown_waiter_promptly() {
        let ctrl = AimdController::new(AimdConfig::default());
        let key = LaneKey::new("https://shop-a.test", Some("http://proxy-1"));
        ctrl.record_rate_limit(&key, 429, Some("30"), false);

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            cancel_clone.cancel();
        });

        let t0 = Instant::now();
        let res = ctrl.acquire(key.clone(), &cancel).await;
        assert!(matches!(res, Err(SluiceError::Aborted)));
        assert!(t0.elapsed() < Duration::from_millis(200));

        let snap = ctrl.snapshots();
        assert_eq!(snap[0].queued, 0);
        assert_eq!(snap[0].inflight, 0);
    }

    #[tokio::test]
    async fn sibling_lane_is_completely_isolated_during_429_cooldown() {
        let ctrl = AimdController::new(AimdConfig::default());
        let hot = LaneKey::new("https://shop-a.test", Some("http://proxy-1"));
        let healthy = LaneKey::new("https://shop-b.test", Some("http://proxy-1"));

        ctrl.record_rate_limit(&hot, 429, Some("10"), false);

        let cancel = CancellationToken::new();
        let t0 = Instant::now();
        let permit = ctrl
            .acquire(healthy, &cancel)
            .await
            .expect("healthy lane immediate");
        assert!(t0.elapsed() < Duration::from_millis(20));
        drop(permit);
    }

    proptest! {
        #[test]
        fn cwnd_always_stays_within_bounds_for_arbitrary_event_streams(
            events in prop::collection::vec((0u8..3u8, 1u32..5000u32), 1..200)
        ) {
            let cfg = AimdConfig::default();
            let mut state = AimdLaneState::new(&cfg);
            let now = Instant::now();
            for (kind, val) in events {
                match kind {
                    0 => { state.on_success(200, val as f64, &cfg); }
                    1 => { state.on_rate_limit(429, Some(Duration::from_millis(val as u64)), now, &cfg); }
                    _ => { state.on_rate_limit(503, None, now, &cfg); }
                }
                prop_assert!(state.cwnd >= cfg.min_concurrency_per_lane);
                prop_assert!(state.cwnd <= cfg.max_concurrency_per_lane);
            }
        }
    }
}

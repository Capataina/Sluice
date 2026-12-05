use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::aimd::LaneSnapshot;
use crate::error::SluiceError;
use crate::pool::PoolStatsSnapshot;
use crate::proxy_health::ProxyHealthSnapshot;
use crate::stopwatch::RequestTimings;

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub timestamp_ms: u64,
    pub elapsed_ms: u64,
    pub requests_total: u64,
    pub warm_hits: u64,
    pub cold_handshakes: u64,
    pub reuse_ratio: f64,
    pub status_2xx: u64,
    pub status_429: u64,
    pub status_503: u64,
    pub tarpit_backoffs: u64,
    pub soft_blocks: u64,
    pub coherence_warnings: u64,
    pub proxy_errors: u64,
    pub aborted_total: u64,
    pub active_sessions: usize,
    pub active_shards: usize,
    pub pinned_shards: usize,
    pub evicted_shards: u64,
    pub retired_shards: u64,
    pub est_pool_memory_bytes: usize,
    pub origin_ttfb_p50_ms: f64,
    pub origin_ttfb_p95_ms: f64,
    pub origin_ttfb_p99_ms: f64,
    pub cold_setup_p95_ms: f64,
    pub dropped_trace_events: u64,
    pub trace_write_errors: u64,
    pub lanes: Vec<LaneSnapshot>,
    pub proxies: Vec<ProxyHealthSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TraceRecord {
    Tick {
        timestamp_ms: u64,
        elapsed_ms: u64,
        requests_total: u64,
        warm_hits: u64,
        cold_handshakes: u64,
        reuse_ratio: f64,
        status_2xx: u64,
        status_429: u64,
        tarpit_backoffs: u64,
        active_shards: usize,
        est_pool_memory_bytes: usize,
        origin_ttfb_p50_ms: f64,
        origin_ttfb_p95_ms: f64,
        cold_setup_p95_ms: f64,
        lanes: Vec<LaneSnapshot>,
    },
    Event {
        timestamp_ms: u64,
        elapsed_ms: u64,
        event_type: String,
        origin: String,
        proxy: String,
        detail: String,
    },
}

pub struct TelemetryHub {
    started_at: Instant,
    requests_total: AtomicU64,
    warm_hits: AtomicU64,
    cold_handshakes: AtomicU64,
    status_2xx: AtomicU64,
    status_429: AtomicU64,
    status_503: AtomicU64,
    tarpit_backoffs: AtomicU64,
    soft_blocks: AtomicU64,
    coherence_warnings: AtomicU64,
    proxy_errors: AtomicU64,
    aborted_total: AtomicU64,
    dropped_trace_events: AtomicU64,
    trace_write_errors: Arc<AtomicU64>,
    origin_ttfb_us: Mutex<Histogram<u64>>,
    cold_setup_us: Mutex<Histogram<u64>>,
    trace_tx: Mutex<Option<SyncSender<TraceRecord>>>,
    trace_shutdown: CancellationToken,
    trace_thread: Mutex<Option<JoinHandle<()>>>,
}

impl TelemetryHub {
    pub fn new(trace_file: Option<PathBuf>) -> Result<Self, SluiceError> {
        let origin_ttfb_us = Histogram::<u64>::new_with_bounds(1, 120_000_000, 2)
            .expect("valid origin histogram bounds");
        let cold_setup_us = Histogram::<u64>::new_with_bounds(1, 120_000_000, 2)
            .expect("valid cold histogram bounds");

        let trace_shutdown = CancellationToken::new();
        let trace_write_errors = Arc::new(AtomicU64::new(0));
        let (trace_tx, trace_thread) = if let Some(path) = trace_file {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SluiceError::InvalidConfig(format!(
                        "cannot create trace directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)
                .map_err(|e| {
                    SluiceError::InvalidConfig(format!(
                        "cannot open trace file '{}': {e}",
                        path.display()
                    ))
                })?;
            // Dedicated OS thread for buffered JSONL writes: keeps blocking disk I/O off
            // Tokio worker threads and works safely from synchronous N-API constructors.
            let (tx, rx) = mpsc::sync_channel::<TraceRecord>(4096);
            let handle = spawn_jsonl_writer_thread(file, rx, Arc::clone(&trace_write_errors));
            (Some(tx), handle)
        } else {
            (None, None)
        };

        Ok(Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            warm_hits: AtomicU64::new(0),
            cold_handshakes: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_429: AtomicU64::new(0),
            status_503: AtomicU64::new(0),
            tarpit_backoffs: AtomicU64::new(0),
            soft_blocks: AtomicU64::new(0),
            coherence_warnings: AtomicU64::new(0),
            proxy_errors: AtomicU64::new(0),
            aborted_total: AtomicU64::new(0),
            dropped_trace_events: AtomicU64::new(0),
            trace_write_errors,
            origin_ttfb_us: Mutex::new(origin_ttfb_us),
            cold_setup_us: Mutex::new(cold_setup_us),
            trace_tx: Mutex::new(trace_tx),
            trace_shutdown,
            trace_thread: Mutex::new(trace_thread),
        })
    }

    pub fn record_request(&self, status: u16, timings: &RequestTimings, tripped_tarpit: bool) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        if timings.reused {
            self.warm_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cold_handshakes.fetch_add(1, Ordering::Relaxed);
            let setup_us = ((timings.connect_ms + timings.tls_ms) * 1000.0)
                .round()
                .clamp(1.0, 120_000_000.0) as u64;
            let _ = self.cold_setup_us.lock().record(setup_us);
        }

        if (200..300).contains(&status) {
            self.status_2xx.fetch_add(1, Ordering::Relaxed);
        } else if status == 429 {
            self.status_429.fetch_add(1, Ordering::Relaxed);
        } else if status == 503 {
            self.status_503.fetch_add(1, Ordering::Relaxed);
        }

        if tripped_tarpit {
            self.tarpit_backoffs.fetch_add(1, Ordering::Relaxed);
        }

        let origin_us = (timings.origin_ttfb_ms * 1000.0)
            .round()
            .clamp(1.0, 120_000_000.0) as u64;
        let _ = self.origin_ttfb_us.lock().record(origin_us);
    }

    pub fn record_proxy_error(&self) {
        self.proxy_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_soft_block(&self) {
        self.soft_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_coherence_warning(&self) {
        self.coherence_warnings.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_aborted(&self) {
        self.aborted_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn emit_event(&self, event_type: &str, origin: &str, proxy: &str, detail: String) {
        let tx_guard = self.trace_tx.lock();
        let Some(tx) = tx_guard.as_ref() else {
            return;
        };
        let rec = TraceRecord::Event {
            timestamp_ms: unix_now_ms(),
            elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            event_type: event_type.to_string(),
            origin: origin.to_string(),
            proxy: proxy.to_string(),
            detail,
        };
        if tx.try_send(rec).is_err() {
            self.dropped_trace_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn emit_tick(&self, snap: &MetricsSnapshot) {
        let tx_guard = self.trace_tx.lock();
        let Some(tx) = tx_guard.as_ref() else {
            return;
        };
        let rec = TraceRecord::Tick {
            timestamp_ms: snap.timestamp_ms,
            elapsed_ms: snap.elapsed_ms,
            requests_total: snap.requests_total,
            warm_hits: snap.warm_hits,
            cold_handshakes: snap.cold_handshakes,
            reuse_ratio: snap.reuse_ratio,
            status_2xx: snap.status_2xx,
            status_429: snap.status_429,
            tarpit_backoffs: snap.tarpit_backoffs,
            active_shards: snap.active_shards,
            est_pool_memory_bytes: snap.est_pool_memory_bytes,
            origin_ttfb_p50_ms: snap.origin_ttfb_p50_ms,
            origin_ttfb_p95_ms: snap.origin_ttfb_p95_ms,
            cold_setup_p95_ms: snap.cold_setup_p95_ms,
            lanes: snap.lanes.clone(),
        };
        if tx.try_send(rec).is_err() {
            self.dropped_trace_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(
        &self,
        active_sessions: usize,
        pool: PoolStatsSnapshot,
        lanes: Vec<LaneSnapshot>,
        proxies: Vec<ProxyHealthSnapshot>,
    ) -> MetricsSnapshot {
        // Derive `total` from the sampled `warm + cold` counts so concurrent mid-flight
        // snapshots never violate the `warm_hits + cold_handshakes == requests_total` invariant.
        let warm = self.warm_hits.load(Ordering::Relaxed);
        let cold = self.cold_handshakes.load(Ordering::Relaxed);
        let total = warm + cold;
        let reuse_ratio = if total == 0 {
            0.0
        } else {
            warm as f64 / total as f64
        };

        let (p50, p95, p99) = {
            let h = self.origin_ttfb_us.lock();
            if h.is_empty() {
                (0.0, 0.0, 0.0)
            } else {
                (
                    h.value_at_quantile(0.50) as f64 / 1000.0,
                    h.value_at_quantile(0.95) as f64 / 1000.0,
                    h.value_at_quantile(0.99) as f64 / 1000.0,
                )
            }
        };

        let cold_p95 = {
            let h = self.cold_setup_us.lock();
            if h.is_empty() {
                0.0
            } else {
                h.value_at_quantile(0.95) as f64 / 1000.0
            }
        };

        MetricsSnapshot {
            timestamp_ms: unix_now_ms(),
            elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            requests_total: total,
            warm_hits: warm,
            cold_handshakes: cold,
            reuse_ratio,
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_429: self.status_429.load(Ordering::Relaxed),
            status_503: self.status_503.load(Ordering::Relaxed),
            tarpit_backoffs: self.tarpit_backoffs.load(Ordering::Relaxed),
            soft_blocks: self.soft_blocks.load(Ordering::Relaxed),
            coherence_warnings: self.coherence_warnings.load(Ordering::Relaxed),
            proxy_errors: self.proxy_errors.load(Ordering::Relaxed),
            aborted_total: self.aborted_total.load(Ordering::Relaxed),
            active_sessions,
            active_shards: pool.active_shards,
            pinned_shards: pool.pinned_shards,
            evicted_shards: pool.evicted_shards,
            retired_shards: pool.retired_shards,
            est_pool_memory_bytes: pool.est_pool_memory_bytes,
            origin_ttfb_p50_ms: p50,
            origin_ttfb_p95_ms: p95,
            origin_ttfb_p99_ms: p99,
            cold_setup_p95_ms: cold_p95,
            dropped_trace_events: self.dropped_trace_events.load(Ordering::Relaxed),
            trace_write_errors: self.trace_write_errors.load(Ordering::Relaxed),
            lanes,
            proxies,
        }
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.trace_shutdown.clone()
    }

    pub fn has_trace_writer(&self) -> bool {
        self.trace_tx.lock().is_some()
    }

    pub fn stop_ticker(&self) {
        self.trace_shutdown.cancel();
    }

    pub async fn flush_and_close(self: &Arc<Self>) {
        self.trace_shutdown.cancel();
        // Drop the sender so the writer thread drains remaining queued records and exits cleanly.
        let _ = self.trace_tx.lock().take();
        let handle = self.trace_thread.lock().take();
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = h.join();
            })
            .await;
        }
    }
}

fn spawn_jsonl_writer_thread(
    file: File,
    rx: mpsc::Receiver<TraceRecord>,
    write_errors: Arc<AtomicU64>,
) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("sluice-trace-io".into())
        .spawn(move || {
            let mut writer = BufWriter::new(file);
            while let Ok(rec) = rx.recv() {
                write_record(&mut writer, &rec, &write_errors);
                while let Ok(more) = rx.try_recv() {
                    write_record(&mut writer, &more, &write_errors);
                }
                if writer.flush().is_err() {
                    write_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            if writer.flush().is_err() {
                write_errors.fetch_add(1, Ordering::Relaxed);
            }
        })
        .ok()
}

fn write_record(writer: &mut BufWriter<File>, rec: &TraceRecord, write_errors: &AtomicU64) {
    match serde_json::to_string(rec) {
        Ok(line) => {
            if writer.write_all(line.as_bytes()).is_err() || writer.write_all(b"\n").is_err() {
                write_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        Err(_) => {
            write_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

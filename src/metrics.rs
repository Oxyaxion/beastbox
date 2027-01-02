//! Private Prometheus text exposition.

use crate::fs::SafePath;
use crate::http::{App, blocking};
use axum::Router;
use axum::http::{Method, StatusCode, header};
use axum::routing::get;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const OPERATIONS: [&str; 9] = [
    "get",
    "put",
    "propfind",
    "search",
    "dav_other",
    "ocs",
    "mcp",
    "web",
    "other",
];
const STATUSES: [&str; 6] = ["other", "1xx", "2xx", "3xx", "4xx", "5xx"];
const REFUSALS: [&str; 6] = [
    "read_only",
    "space_reserve",
    "space_check_failed",
    "insufficient_storage",
    "heavy_io_busy",
    "ip_request_limit",
];
const CONNECTION_REFUSALS: [&str; 3] = ["peer_not_allowed", "connection_limit", "header_timeout"];
const MAX_STORAGE_USERS: usize = 1024;
const STORAGE_CACHE_TTL: Duration = Duration::from_secs(10);
const BUCKET_US: [u64; 11] = [
    1_000, 5_000, 10_000, 20_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 5_000_000, 30_000_000,
];

#[derive(Clone, Copy)]
#[repr(usize)]
enum Operation {
    Get,
    Put,
    Propfind,
    Search,
    DavOther,
    Ocs,
    Mcp,
    Web,
    Other,
}

#[repr(usize)]
pub(crate) enum Refusal {
    ReadOnly,
    SpaceReserve,
    SpaceCheckFailed,
    InsufficientStorage,
    HeavyIoBusy,
    IpRequestLimit,
}

#[repr(usize)]
pub(crate) enum ConnectionRefusal {
    PeerNotAllowed,
    ConnectionLimit,
    HeaderTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StorageSnapshot {
    pub(crate) used_bytes: u64,
    pub(crate) min_available_bytes: u64,
}

struct StorageCache {
    updated: Instant,
    snapshot: Option<StorageSnapshot>,
}

#[derive(Default)]
struct Snapshot {
    index_entries: u64,
    index_users_loaded: u64,
    storage: Option<StorageSnapshot>,
}

fn collect_index(app: &App) -> (u64, u64) {
    let (mut users, mut entries) = (0u64, 0u64);
    for tenant in app.registry.all() {
        let (u, e) = tenant.index().stats();
        users = users.saturating_add(u as u64);
        entries = entries.saturating_add(e as u64);
    }
    (users, entries)
}

/// Fail-closed aggregate storage totals across all tenants and users, bounded by `max_users` globally.
/// Returns `None` if any dataset/DB read fails or if the global user cap is exceeded.
pub(crate) fn collect_storage(app: &App, max_users: usize) -> Option<StorageSnapshot> {
    let mut remaining = max_users;
    let mut seen_devs = BTreeSet::new();
    let mut used_total: u64 = 0;
    let mut min_available: Option<u64> = None;
    for tenant in app.registry.all() {
        let space = tenant.data_root().space().ok()?;
        let dev = tenant.data_root().dev().ok()?;
        min_available = Some(min_available.map_or(space.available, |cur| cur.min(space.available)));
        if seen_devs.insert(dev) {
            used_total = used_total.saturating_add(space.used);
        }
        let limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
        let users = app.db.user_list(tenant, limit).ok()?;
        if users.len() > remaining {
            return None;
        }
        remaining = remaining.saturating_sub(users.len());
        for row in users {
            let path = SafePath::new(&row.user_id).ok()?;
            let root = tenant.data_root().open_subdir(&path).ok()?;
            let dev = root.dev().ok()?;
            if seen_devs.insert(dev) {
                let space = root.space().ok()?;
                used_total = used_total.saturating_add(space.used);
            }
        }
    }
    Some(StorageSnapshot {
        used_bytes: used_total,
        min_available_bytes: min_available?,
    })
}

impl Operation {
    fn classify(method: &Method, path: &str) -> Self {
        if path.starts_with("/remote.php/") {
            match method.as_str() {
                "GET" => Self::Get,
                "PUT" => Self::Put,
                "PROPFIND" => Self::Propfind,
                "SEARCH" => Self::Search,
                _ => Self::DavOther,
            }
        } else if path.starts_with("/ocs/v1.php/") || path.starts_with("/ocs/v2.php/") {
            Self::Ocs
        } else if path == "/mcp" {
            Self::Mcp
        } else if path.starts_with("/web/") || path.starts_with("/s/") {
            Self::Web
        } else {
            Self::Other
        }
    }
}

#[derive(Default)]
struct Requests {
    statuses: [AtomicU64; STATUSES.len()],
    // Each observation increments one bucket. The cumulative buckets and count are derived at scrape time.
    buckets: [AtomicU64; BUCKET_US.len() + 1],
    duration_us: AtomicU64,
}

impl Requests {
    fn record(&self, status: StatusCode, elapsed: Duration) {
        let class = usize::from(status.as_u16() / 100);
        if let Some(counter) = self.statuses.get(class).or_else(|| self.statuses.first()) {
            counter.fetch_add(1, Relaxed);
        }
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let bucket = BUCKET_US.partition_point(|bound| *bound < elapsed_us);
        if let Some(counter) = self.buckets.get(bucket) {
            counter.fetch_add(1, Relaxed);
        }
        self.duration_us.fetch_add(elapsed_us, Relaxed);
    }
}

pub struct Metrics {
    started: Instant,
    requests: [Requests; OPERATIONS.len()],
    in_flight: AtomicU64,
    credential_refusals: AtomicU64,
    refusals: [AtomicU64; REFUSALS.len()],
    connection_refusals: [AtomicU64; CONNECTION_REFUSALS.len()],
    storage_cache: Mutex<Option<StorageCache>>,
}

impl Metrics {
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            requests: Default::default(),
            in_flight: AtomicU64::new(0),
            credential_refusals: AtomicU64::new(0),
            refusals: Default::default(),
            connection_refusals: Default::default(),
            storage_cache: Mutex::new(None),
        }
    }

    fn cached_storage(&self) -> Option<Option<StorageSnapshot>> {
        self.cached_storage_at(Instant::now())
    }

    fn cached_storage_at(&self, now: Instant) -> Option<Option<StorageSnapshot>> {
        let guard = self.storage_cache.lock().ok()?;
        let entry = guard.as_ref()?;
        (now.saturating_duration_since(entry.updated) < STORAGE_CACHE_TTL).then_some(entry.snapshot)
    }

    fn store_storage(&self, snapshot: Option<StorageSnapshot>) {
        if let Ok(mut guard) = self.storage_cache.lock() {
            *guard = Some(StorageCache {
                updated: Instant::now(),
                snapshot,
            });
        }
    }

    pub(crate) fn begin(&self, method: &Method, path: &str) -> RequestGuard<'_> {
        self.in_flight.fetch_add(1, Relaxed);
        RequestGuard {
            metrics: self,
            operation: Operation::classify(method, path),
            started: Instant::now(),
        }
    }

    pub(crate) fn refused_credentials(&self) {
        self.credential_refusals.fetch_add(1, Relaxed);
    }

    pub(crate) fn refused_operation(&self, reason: Refusal) {
        if let Some(counter) = self.refusals.get(reason as usize) {
            counter.fetch_add(1, Relaxed);
        }
    }

    pub(crate) fn refused_connection(&self, reason: ConnectionRefusal) {
        if let Some(counter) = self.connection_refusals.get(reason as usize) {
            counter.fetch_add(1, Relaxed);
        }
    }

    fn render(&self, snapshot: Option<&Snapshot>) -> String {
        let uptime = self.started.elapsed().as_secs_f64();
        let in_flight = self.in_flight.load(Relaxed);
        let credential_refusals = self.credential_refusals.load(Relaxed);
        let mut out = format!(
            "# HELP beastbox_process_uptime_seconds Time since the Beastbox listener started.\n\
             # TYPE beastbox_process_uptime_seconds gauge\n\
             beastbox_process_uptime_seconds {uptime}\n\
             # HELP beastbox_http_requests_in_flight Public requests awaiting response headers.\n\
             # TYPE beastbox_http_requests_in_flight gauge\n\
             beastbox_http_requests_in_flight {in_flight}\n\
             # HELP beastbox_app_auth_refusals_total Rejected app credential checks.\n\
             # TYPE beastbox_app_auth_refusals_total counter\n\
             beastbox_app_auth_refusals_total {credential_refusals}\n\
             # HELP beastbox_http_requests_total Public HTTP responses by operation and status class.\n\
             # TYPE beastbox_http_requests_total counter\n"
        );
        for (operation, requests) in OPERATIONS.iter().zip(&self.requests) {
            for (status, counter) in STATUSES.iter().zip(&requests.statuses) {
                let value = counter.load(Relaxed);
                let _ = writeln!(
                    out,
                    "beastbox_http_requests_total{{operation=\"{operation}\",status_class=\"{status}\"}} {value}"
                );
            }
        }
        out.push_str(
            "# HELP beastbox_http_request_duration_seconds Public HTTP request latency until response headers.\n\
             # TYPE beastbox_http_request_duration_seconds histogram\n",
        );
        for (operation, requests) in OPERATIONS.iter().zip(&self.requests) {
            let mut count = 0;
            let mut counts = requests.buckets.iter().map(|counter| counter.load(Relaxed));
            for (bound, observations) in BUCKET_US.iter().zip(counts.by_ref()) {
                count += observations;
                let bound = *bound as f64 / 1_000_000.0;
                let _ = writeln!(
                    out,
                    "beastbox_http_request_duration_seconds_bucket{{operation=\"{operation}\",le=\"{bound}\"}} {count}"
                );
            }
            count += counts.next().unwrap_or_default();
            let sum = requests.duration_us.load(Relaxed) as f64 / 1_000_000.0;
            let _ = writeln!(
                out,
                "beastbox_http_request_duration_seconds_bucket{{operation=\"{operation}\",le=\"+Inf\"}} {count}\n\
                                   beastbox_http_request_duration_seconds_count{{operation=\"{operation}\"}} {count}\n\
                                   beastbox_http_request_duration_seconds_sum{{operation=\"{operation}\"}} {sum}"
            );
        }
        out.push_str(
            "# HELP beastbox_operation_refusals_total Refusals at storage and concurrency limits.\n\
             # TYPE beastbox_operation_refusals_total counter\n",
        );
        for (reason, counter) in REFUSALS.iter().zip(&self.refusals) {
            let value = counter.load(Relaxed);
            let _ = writeln!(out, "beastbox_operation_refusals_total{{reason=\"{reason}\"}} {value}");
        }
        out.push_str(
            "# HELP beastbox_connection_refusals_total TCP connection refusals and header timeouts.\n\
             # TYPE beastbox_connection_refusals_total counter\n",
        );
        for (reason, counter) in CONNECTION_REFUSALS.iter().zip(&self.connection_refusals) {
            let value = counter.load(Relaxed);
            let _ = writeln!(out, "beastbox_connection_refusals_total{{reason=\"{reason}\"}} {value}");
        }
        if let Some(snap) = snapshot {
            let _ = writeln!(
                out,
                "# HELP beastbox_index_entries Entries currently loaded in in-memory search indexes.\n\
                 # TYPE beastbox_index_entries gauge\n\
                 beastbox_index_entries {}\n\
                 # HELP beastbox_index_users_loaded Users with a search index currently loaded in memory.\n\
                 # TYPE beastbox_index_users_loaded gauge\n\
                 beastbox_index_users_loaded {}",
                snap.index_entries, snap.index_users_loaded
            );
            if let Some(storage) = snap.storage {
                let _ = writeln!(
                    out,
                    "# HELP beastbox_storage_used_bytes Total bytes used across Beastbox datasets.\n\
                     # TYPE beastbox_storage_used_bytes gauge\n\
                     beastbox_storage_used_bytes {}\n\
                     # HELP beastbox_storage_min_available_bytes Minimum available bytes across tenant data roots.\n\
                     # TYPE beastbox_storage_min_available_bytes gauge\n\
                     beastbox_storage_min_available_bytes {}",
                    storage.used_bytes, storage.min_available_bytes
                );
            }
        }
        if let Ok((rss, cpu)) = crate::fs::process_usage() {
            let _ = writeln!(
                out,
                "# HELP beastbox_process_peak_resident_memory_bytes Peak resident memory of the Beastbox process.\n\
                 # TYPE beastbox_process_peak_resident_memory_bytes gauge\n\
                 beastbox_process_peak_resident_memory_bytes {rss}\n\
                 # HELP beastbox_process_cpu_seconds_total Total user and system CPU time of the Beastbox process.\n\
                 # TYPE beastbox_process_cpu_seconds_total counter\n\
                 beastbox_process_cpu_seconds_total {cpu}"
            );
        }
        out
    }
}

pub(crate) struct RequestGuard<'a> {
    metrics: &'a Metrics,
    operation: Operation,
    started: Instant,
}

impl RequestGuard<'_> {
    pub(crate) fn finish(self, status: StatusCode) {
        if status == StatusCode::INSUFFICIENT_STORAGE {
            self.metrics.refused_operation(Refusal::InsufficientStorage);
        }
        if let Some(requests) = self.metrics.requests.get(self.operation as usize) {
            requests.record(status, self.started.elapsed());
        }
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        self.metrics.in_flight.fetch_sub(1, Relaxed);
    }
}

pub fn router(metrics: Arc<Metrics>, app: Option<Arc<App>>) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let metrics = metrics.clone();
            let app = app.clone();
            async move {
                let snapshot = match app {
                    Some(app) => {
                        let (index_users_loaded, index_entries) = collect_index(&app);
                        let storage = match metrics.cached_storage() {
                            Some(cached) => cached,
                            None => {
                                let fresh = blocking(move || collect_storage(&app, MAX_STORAGE_USERS))
                                    .await
                                    .ok()
                                    .flatten();
                                metrics.store_storage(fresh);
                                fresh
                            }
                        };
                        Some(Snapshot {
                            index_entries,
                            index_users_loaded,
                            storage,
                        })
                    }
                    None => None,
                };
                (
                    [
                        (header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-store"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    metrics.render(snapshot.as_ref()),
                )
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_classification_and_status_classes() {
        let cases = [
            ("GET", "/remote.php/dav/files/alice/a.txt", Operation::Get, "get"),
            ("PUT", "/remote.php/webdav/a.txt", Operation::Put, "put"),
            (
                "PROPFIND",
                "/remote.php/dav/files/alice/",
                Operation::Propfind,
                "propfind",
            ),
            ("SEARCH", "/remote.php/dav", Operation::Search, "search"),
            (
                "MKCOL",
                "/remote.php/dav/files/alice/dir",
                Operation::DavOther,
                "dav_other",
            ),
            ("GET", "/ocs/v1.php/cloud/user", Operation::Ocs, "ocs"),
            (
                "POST",
                "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                Operation::Ocs,
                "ocs",
            ),
            ("POST", "/mcp", Operation::Mcp, "mcp"),
            ("GET", "/web/files/", Operation::Web, "web"),
            ("GET", "/s/token", Operation::Web, "web"),
            ("GET", "/status.php", Operation::Other, "other"),
            ("POST", "/mcp/extra", Operation::Other, "other"),
            ("GET", "/login", Operation::Other, "other"),
        ];
        let metrics = Metrics::new(Instant::now());
        for (method, path, expected, _) in cases {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let guard = metrics.begin(&method, path);
            assert_eq!(guard.operation as usize, expected as usize, "{method} {path}");
            guard.finish(StatusCode::OK);
        }
        let samples = &metrics.requests[Operation::Other as usize];
        for status in [
            StatusCode::CONTINUE,
            StatusCode::OK,
            StatusCode::SEE_OTHER,
            StatusCode::NOT_FOUND,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::from_u16(600).unwrap(),
        ] {
            samples.record(status, Duration::from_micros(500));
        }
        let out = metrics.render(None);
        for (_, _, _, label) in cases {
            assert!(
                out.contains(&format!(
                    "beastbox_http_requests_total{{operation=\"{label}\",status_class=\"2xx\"}}"
                )),
                "{label}"
            );
        }
        for (class, want) in [("other", 1), ("1xx", 1), ("2xx", 4), ("3xx", 1), ("4xx", 1), ("5xx", 1)] {
            assert!(
                out.contains(&format!(
                    "beastbox_http_requests_total{{operation=\"other\",status_class=\"{class}\"}} {want}\n"
                )),
                "{class}"
            );
        }
    }

    #[test]
    fn histogram_includes_observations_at_a_boundary() {
        let metrics = Metrics::new(Instant::now());
        let samples = &metrics.requests[Operation::Put as usize];
        for elapsed_us in [999, 1000, 1001, 31_000_000] {
            samples.record(StatusCode::MULTI_STATUS, Duration::from_micros(elapsed_us));
        }
        let out = metrics.render(None);
        assert!(out.contains("beastbox_http_requests_total{operation=\"put\",status_class=\"2xx\"} 4\n"));
        for (bound, count) in [("0.001", 2), ("0.005", 3), ("30", 3), ("+Inf", 4)] {
            assert!(out.contains(&format!(
                "beastbox_http_request_duration_seconds_bucket{{operation=\"put\",le=\"{bound}\"}} {count}\n"
            )));
        }
        assert!(out.contains("beastbox_http_request_duration_seconds_count{operation=\"put\"} 4\n"));
        assert!(out.contains("beastbox_http_request_duration_seconds_sum{operation=\"put\"} 31.003\n"));
    }

    #[test]
    fn refusal_reasons_are_exposed_individually() {
        let metrics = Metrics::new(Instant::now());
        for (reason, label) in [
            (Refusal::ReadOnly, "read_only"),
            (Refusal::SpaceReserve, "space_reserve"),
            (Refusal::SpaceCheckFailed, "space_check_failed"),
            (Refusal::InsufficientStorage, "insufficient_storage"),
            (Refusal::HeavyIoBusy, "heavy_io_busy"),
            (Refusal::IpRequestLimit, "ip_request_limit"),
        ] {
            metrics.refused_operation(reason);
            let out = metrics.render(None);
            assert!(
                out.contains(&format!("beastbox_operation_refusals_total{{reason=\"{label}\"}} 1\n")),
                "{label}"
            );
        }
        for (reason, label) in [
            (ConnectionRefusal::PeerNotAllowed, "peer_not_allowed"),
            (ConnectionRefusal::ConnectionLimit, "connection_limit"),
            (ConnectionRefusal::HeaderTimeout, "header_timeout"),
        ] {
            metrics.refused_connection(reason);
            let out = metrics.render(None);
            assert!(
                out.contains(&format!("beastbox_connection_refusals_total{{reason=\"{label}\"}} 1\n")),
                "{label}"
            );
        }
        let snap = Snapshot {
            index_entries: 42,
            index_users_loaded: 2,
            storage: Some(StorageSnapshot {
                used_bytes: 123_456,
                min_available_bytes: 987_654,
            }),
        };
        let out = metrics.render(Some(&snap));
        for sample in [
            "beastbox_index_entries 42",
            "beastbox_index_users_loaded 2",
            "beastbox_storage_used_bytes 123456",
            "beastbox_storage_min_available_bytes 987654",
        ] {
            assert!(out.lines().any(|line| line == sample), "{sample}");
        }
        // Fail-closed: incomplete storage collection omits storage gauges.
        let partial = Snapshot {
            index_entries: 1,
            index_users_loaded: 1,
            storage: None,
        };
        let out = metrics.render(Some(&partial));
        assert!(!out.contains("beastbox_storage_used_bytes"));
        assert!(!out.contains("beastbox_storage_min_available_bytes"));
    }

    #[test]
    fn storage_cache_and_request_guard_refusal_boundaries() {
        let metrics = Metrics::new(Instant::now());
        assert_eq!(metrics.cached_storage(), None);
        let snap = StorageSnapshot {
            used_bytes: 42,
            min_available_bytes: 99,
        };
        metrics.store_storage(Some(snap));
        assert_eq!(metrics.cached_storage(), Some(Some(snap)));
        let updated = metrics.storage_cache.lock().unwrap().as_ref().unwrap().updated;
        assert_eq!(
            metrics.cached_storage_at(updated + STORAGE_CACHE_TTL - Duration::from_nanos(1)),
            Some(Some(snap))
        );
        assert_eq!(metrics.cached_storage_at(updated + STORAGE_CACHE_TTL), None);
        assert_eq!(
            metrics.cached_storage_at(updated + STORAGE_CACHE_TTL + Duration::from_secs(1)),
            None
        );

        metrics
            .begin(&Method::PUT, "/remote.php/dav/files/alice/a.txt")
            .finish(StatusCode::OK);
        assert_eq!(metrics.refusals[Refusal::InsufficientStorage as usize].load(Relaxed), 0);
        metrics
            .begin(&Method::PUT, "/remote.php/dav/files/alice/a.txt")
            .finish(StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(metrics.refusals[Refusal::InsufficientStorage as usize].load(Relaxed), 1);
    }

    proptest::proptest! {
        #[test]
        fn histogram_and_in_flight_match_requests(events in proptest::collection::vec((0u64..60_000_000, proptest::bool::ANY), 0..64)) {
            let metrics = Metrics::new(Instant::now());
            let requests = &metrics.requests[Operation::Propfind as usize];
            let mut active = Vec::new();
            for &(elapsed, complete) in &events {
                let guard = metrics.begin(&Method::from_bytes(b"PROPFIND").unwrap(), "/remote.php/dav/files/alice/path");
                proptest::prop_assert_eq!(guard.operation as usize, Operation::Propfind as usize);
                active.push(guard);
                proptest::prop_assert_eq!(metrics.in_flight.load(Relaxed) as usize, active.len());
                if complete {
                    requests.record(StatusCode::MULTI_STATUS, Duration::from_micros(elapsed));
                    active.pop();
                    proptest::prop_assert_eq!(metrics.in_flight.load(Relaxed) as usize, active.len());
                }
            }
            drop(active);
            proptest::prop_assert_eq!(metrics.in_flight.load(Relaxed), 0);
            let model = events.iter().filter_map(|(elapsed, complete)| complete.then_some(*elapsed)).collect::<Vec<_>>();
            let mut count = 0;
            for (bound, counter) in BUCKET_US.iter().zip(&requests.buckets) {
                count += counter.load(Relaxed);
                proptest::prop_assert_eq!(count as usize, model.iter().filter(|elapsed| *elapsed <= bound).count());
            }
            count += requests.buckets.last().unwrap().load(Relaxed);
            proptest::prop_assert_eq!(count as usize, model.len());
            proptest::prop_assert_eq!(requests.duration_us.load(Relaxed), model.into_iter().sum::<u64>());
        }
    }
}

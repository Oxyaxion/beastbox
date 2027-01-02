//! HTTP listener and deny-by-default route table (§0.3).
//!
//! Processing order: connection refused if the peer is not in `trusted_proxies` → security
//! headers → tenant resolution (400 / 421) → explicit route, otherwise 404 (405 if the method is not listed).

use crate::auth::{self, UserCtx};
use crate::db::Db;
use crate::metrics::{ConnectionRefusal, Metrics, Refusal};
use crate::tenant::{HostError, Registry, TenantCtx};
use crate::{dav, nc};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Concurrent argon2id hashes (§0.4): ~19 MiB each.
const ARGON_CONCURRENCY: usize = 2;
/// Thumbnails decoded at the same time (CPU and memory bounded, `nc::thumb`).
const THUMB_CONCURRENCY: usize = 2;
/// Heavy blocking disk jobs at the same time (recursive copy, chunk assembly, streamed ZIP).
const HEAVY_IO_CONCURRENCY: usize = 2;
/// Large MCP JSON-RPC bodies buffered at the same time (> `mcp::SMALL_BODY`, up to `mcp::MAX_BODY`).
const MCP_LARGE_CONCURRENCY: usize = 2;
/// Concurrent MCP `files_grep` content scans (disk I/O bounded).
const MCP_GREP_CONCURRENCY: usize = 2;
/// Concurrent in-flight requests allowed per client IP (IPv6 grouped by /64).
/// Prevents a single source from exhausting `max_connections` (256) with slow requests.
pub const MAX_INFLIGHT_PER_IP: usize = 32;
/// Buffered bodies (PROPFIND, forms): small by construction. File transfers are streamed.
const BODY_LIMIT: usize = 64 * 1024;

/// Active in-flight requests per client IP (`auth::ip_key`), bounded by `limit`.
/// Entries are removed on drop, so the map size never exceeds `max_connections`.
#[derive(Debug)]
pub struct IpSlots {
    limit: usize,
    active: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
}

/// Guard for one in-flight request; decrements and cleans up its IP slot on drop.
struct IpSlot<'a> {
    slots: &'a IpSlots,
    key: IpAddr,
}

impl IpSlots {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            active: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<IpAddr, usize>> {
        self.active.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<IpSlot<'_>> {
        let key = auth::ip_key(ip);
        let mut m = self.map();
        let n = m.get(&key).copied().unwrap_or(0);
        if n >= self.limit {
            return None;
        }
        m.insert(key, n + 1);
        Some(IpSlot { slots: self, key })
    }
}

impl Default for IpSlots {
    fn default() -> Self {
        Self::new(MAX_INFLIGHT_PER_IP)
    }
}

impl Drop for IpSlot<'_> {
    fn drop(&mut self) {
        let mut m = self.slots.map();
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// Shared server state.
pub struct App {
    pub registry: Registry,
    pub db: Db,
    pub argon: Semaphore,
    pub thumbs: Semaphore,
    pub heavy_io: Arc<Semaphore>,
    pub mcp_large: Arc<Semaphore>,
    pub mcp_grep: Arc<Semaphore>,
    pub drop_slots: crate::web::share::DropSlots,
    pub ip_slots: IpSlots,
    pub dummy_hash: String,
    pub settings: Settings,
    pub metrics: Option<Arc<Metrics>>,
    /// Outgoing channel of the OIDC back channel: direct in tests, Casper in production (`serve` sets it
    /// from the registry before Capsicum).
    pub net: crate::auth::oidc_net::Net,
}

/// Configuration settings needed by requests.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Announced Nextcloud version (status.php, capabilities).
    pub nc_version: [u16; 3],
    pub read_only: bool,
    pub min_free_bytes: u64,
    pub insecure_cookies: bool,
    pub drop_max_file_bytes: u64,
    pub drop_max_total_bytes: u64,
    pub drop_max_files: u32,
    pub trash_days: u32,
    pub share_history_days: u32,
    /// Minimum length of a chosen human password (≥ `admin::MIN_PASSWORD`).
    pub min_password: usize,
    /// Two-step verification per tenant name (absent: `optional`).
    pub two_factor: Vec<(String, crate::config::TwoFactor)>,
    /// MCP exposure per tenant name (absent: disabled).
    pub mcp: Vec<(String, bool)>,
}

impl Settings {
    pub fn two_factor(&self, tenant: &str) -> crate::config::TwoFactor {
        self.two_factor
            .iter()
            .find(|(n, _)| n == tenant)
            .map_or(crate::config::TwoFactor::Optional, |x| x.1)
    }

    pub fn mcp_enabled(&self, tenant: &str) -> bool {
        self.mcp
            .iter()
            .find(|(n, _)| n == tenant)
            .is_some_and(|(_, enabled)| *enabled)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            nc_version: [35, 0, 0],
            read_only: false,
            min_free_bytes: 0,
            insecure_cookies: false,
            drop_max_file_bytes: 1 << 20,
            drop_max_total_bytes: 4 << 20,
            drop_max_files: 500,
            trash_days: 30,
            share_history_days: 365,
            min_password: 12,
            two_factor: Vec::new(),
            mcp: Vec::new(),
        }
    }
}

impl App {
    pub fn new(registry: Registry, db: Db, settings: Settings) -> crate::Result<Self> {
        Ok(Self {
            registry,
            db,
            argon: Semaphore::new(ARGON_CONCURRENCY),
            thumbs: Semaphore::new(THUMB_CONCURRENCY),
            heavy_io: Arc::new(Semaphore::new(HEAVY_IO_CONCURRENCY)),
            mcp_large: Arc::new(Semaphore::new(MCP_LARGE_CONCURRENCY)),
            mcp_grep: Arc::new(Semaphore::new(MCP_GREP_CONCURRENCY)),
            drop_slots: Default::default(),
            ip_slots: IpSlots::default(),
            dummy_hash: auth::dummy_hash()?,
            settings,
            metrics: None,
            net: crate::auth::oidc_net::Net::Direct,
        })
    }

    pub(crate) fn refuse_operation(&self, reason: Refusal) {
        if let Some(metrics) = &self.metrics {
            metrics.refused_operation(reason);
        }
    }

    pub(crate) fn heavy_io_busy(&self) -> Response {
        self.refuse_operation(Refusal::HeavyIoBusy);
        (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "5")]).into_response()
    }
}

/// Address of the TCP peer (the proxy), set by the accept loop.
#[derive(Clone, Copy, Debug)]
struct Peer(IpAddr);

/// IP of the end client: `X-Real-IP` set by the trusted proxy, otherwise the peer. Used by the failure limits.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

/// `scheme://host[:port]` of the request, for every generated URL (§4): never another domain.
#[derive(Clone, Debug)]
pub struct Base(pub String);

/// Route table, by group (§0.3). Every entry is covered by the test audit (requires a tenant).
/// (a) public: status, 204, login flow, capabilities. (b) authenticated: OCS cloud/user, WebDAV.
pub const ROUTES: &[(&str, &str)] = &[
    ("POST", "/mcp"),
    ("GET", "/status.php"),
    ("GET", "/index.php/204"),
    ("POST", "/index.php/login/v2"),
    ("POST", "/index.php/login/v2/poll"),
    ("GET", "/index.php/login/v2/flow/x"),
    ("POST", "/index.php/login/v2/flow/x"),
    ("GET", "/index.php/core/preview"),
    ("GET", "/index.php/f/1"),
    ("GET", "/index.php/apps/notes/api/v1/notes"),
    ("POST", "/index.php/apps/notes/api/v1/notes"),
    ("GET", "/index.php/apps/notes/api/v1/notes/1"),
    ("PUT", "/index.php/apps/notes/api/v1/notes/1"),
    ("DELETE", "/index.php/apps/notes/api/v1/notes/1"),
    ("GET", "/index.php/apps/notes/api/v1/settings"),
    ("PUT", "/index.php/apps/notes/api/v1/settings"),
    ("GET", "/ocs/v1.php/cloud/capabilities"),
    ("GET", "/ocs/v2.php/cloud/capabilities"),
    ("GET", "/ocs/v1.php/cloud/user"),
    ("GET", "/ocs/v2.php/cloud/user"),
    ("GET", "/ocs/v2.php/apps/notifications/api/v2/notifications"),
    ("GET", "/ocs/v2.php/apps/files_sharing/api/v1/shares"),
    ("POST", "/ocs/v1.php/apps/files_sharing/api/v1/shares"),
    ("PUT", "/ocs/v2.php/apps/files_sharing/api/v1/shares/1"),
    ("DELETE", "/ocs/v1.php/apps/files_sharing/api/v1/shares/1"),
    ("PROPFIND", "/remote.php/dav/files/alice"),
    ("PROPFIND", "/remote.php/dav/files/alice/"),
    ("GET", "/remote.php/dav/files/alice/x"),
    ("PROPFIND", "/remote.php/webdav"),
    ("PROPFIND", "/remote.php/webdav/"),
    ("GET", "/remote.php/webdav/x"),
    ("GET", "/remote.php/dav/avatars/alice/128.png"),
    ("MKCOL", "/remote.php/dav/uploads/alice/123"),
    ("PROPFIND", "/remote.php/dav/uploads/alice/123"),
    ("PROPFIND", "/remote.php/dav/trashbin/alice/trash"),
    ("SEARCH", "/remote.php/dav"),
    ("OPTIONS", "/remote.php/dav/"),
    // Web interface (J3): public (login, static files, links) and authenticated by session.
    ("GET", "/"),
    ("GET", "/login"),
    ("POST", "/login"),
    ("GET", "/login/code"),
    ("POST", "/login/code"),
    ("GET", "/login/oidc"),
    ("GET", "/login/oidc/callback"),
    (
        "GET",
        "/activate/0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "POST",
        "/activate/0000000000000000000000000000000000000000000000000000000000000000",
    ),
    ("POST", "/logout"),
    ("GET", "/web/welcome"),
    ("POST", "/web/welcome"),
    ("GET", "/web/2fa-setup"),
    ("POST", "/web/2fa-setup"),
    ("GET", "/static/app.css"),
    ("GET", "/static/app.js"),
    ("GET", "/static/theme.js"),
    ("GET", "/static/text.js"),
    ("GET", "/static/icons/folder.svg"),
    ("POST", "/web/bulk"),
    ("GET", "/web/files/"),
    ("GET", "/web/files/x/"),
    ("GET", "/web/search"),
    ("GET", "/web/favorites"),
    ("GET", "/web/favs"),
    ("GET", "/web/activity"),
    ("GET", "/web/trash"),
    ("POST", "/web/trash/restore"),
    ("POST", "/web/trash/purge"),
    ("POST", "/web/trash/empty"),
    ("GET", "/web/tree/"),
    ("GET", "/web/tree/x/"),
    ("GET", "/web/view/x"),
    ("GET", "/web/version/daily-1/x"),
    ("POST", "/web/version/restore"),
    ("GET", "/web/edit/x"),
    ("POST", "/web/edit/x"),
    ("GET", "/web/raw/x"),
    ("GET", "/web/zip/"),
    ("PROPFIND", "/web/dav/"),
    ("POST", "/web/tags"),
    ("POST", "/web/favorite"),
    ("GET", "/web/shares"),
    ("POST", "/web/shares"),
    ("POST", "/web/shares/revoke"),
    ("GET", "/web/account"),
    ("POST", "/web/account/notes"),
    ("POST", "/web/account/password"),
    ("POST", "/web/account/tokens"),
    ("POST", "/web/account/tokens/revoke"),
    ("POST", "/web/account/qr"),
    ("POST", "/web/account/language"),
    ("POST", "/web/account/2fa"),
    ("POST", "/web/account/2fa/start"),
    ("POST", "/web/account/2fa/confirm"),
    ("GET", "/s/00000000000000000000000000000000"),
    ("POST", "/s/00000000000000000000000000000000"),
    ("GET", "/s/00000000000000000000000000000000/dl"),
    ("PUT", "/s/00000000000000000000000000000000/drop/x"),
];

pub fn router(app: Arc<App>) -> Router {
    let metrics = app.metrics.clone();
    let router = Router::new()
        .route("/mcp", post(crate::mcp::endpoint))
        .route("/status.php", get(nc::status))
        .route("/index.php/204", get(nc::no_content))
        .route("/index.php/login/v2", post(nc::flow_start))
        .route("/index.php/login/v2/poll", post(nc::flow_poll))
        .route(
            "/index.php/login/v2/flow/{token}",
            get(nc::flow_page).post(nc::flow_submit),
        )
        .route("/index.php/core/preview", get(nc::preview))
        .route("/index.php/f/{id}", get(crate::web::private_link))
        .route(
            "/index.php/apps/notes/api/v1/notes",
            get(nc::notes::list).post(nc::notes::create),
        )
        .route(
            "/index.php/apps/notes/api/v1/notes/{id}",
            get(nc::notes::get).put(nc::notes::update).delete(nc::notes::delete),
        )
        .route(
            "/index.php/apps/notes/api/v1/settings",
            get(nc::notes::get_settings).put(nc::notes::put_settings),
        )
        .route("/ocs/v1.php/cloud/capabilities", get(nc::capabilities))
        .route("/ocs/v2.php/cloud/capabilities", get(nc::capabilities))
        .route("/ocs/v1.php/cloud/user", get(nc::cloud_user))
        .route("/ocs/v2.php/cloud/user", get(nc::cloud_user))
        .route(
            "/ocs/v1.php/apps/files_sharing/api/v1/shares",
            get(nc::share::shares).post(nc::share::shares),
        )
        .route(
            "/ocs/v2.php/apps/files_sharing/api/v1/shares",
            get(nc::share::shares).post(nc::share::shares),
        )
        .route(
            "/ocs/v1.php/apps/files_sharing/api/v1/shares/{id}",
            get(nc::share::share).put(nc::share::share).delete(nc::share::share),
        )
        .route(
            "/ocs/v2.php/apps/files_sharing/api/v1/shares/{id}",
            get(nc::share::share).put(nc::share::share).delete(nc::share::share),
        )
        .route("/ocs/v1.php/{*rest}", any(nc::ocs_unknown))
        .route("/ocs/v2.php/{*rest}", any(nc::ocs_unknown))
        .route("/remote.php/dav/files/{user}", any(dav::files))
        .route("/remote.php/dav/files/{user}/", any(dav::files))
        .route("/remote.php/dav/files/{user}/{*path}", any(dav::files))
        .route("/remote.php/webdav", any(dav::webdav_root))
        .route("/remote.php/webdav/", any(dav::webdav_root))
        .route("/remote.php/webdav/{*path}", any(dav::webdav))
        .route("/remote.php/dav/uploads/{user}/{*path}", any(dav::uploads))
        .route("/remote.php/dav", any(dav::dav_root))
        .route("/remote.php/dav/", any(dav::dav_root))
        .route("/remote.php/dav/trashbin/{user}", any(dav::trashbin))
        .route("/remote.php/dav/trashbin/{user}/", any(dav::trashbin))
        .route("/remote.php/dav/trashbin/{user}/{*path}", any(dav::trashbin))
        .route("/remote.php/{*rest}", any(dav::remote_other))
        .merge(crate::web::routes())
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn(body_idle))
        .layer(middleware::from_fn_with_state(app.clone(), resolve_tenant))
        .layer(middleware::from_fn(security_headers))
        .with_state(app);
    if let Some(metrics) = metrics {
        router.layer(middleware::from_fn_with_state(metrics, observe_request))
    } else {
        router
    }
}

async fn observe_request(State(metrics): State<Arc<Metrics>>, req: Request, next: Next) -> Response {
    let observation = metrics.begin(req.method(), req.uri().path());
    let response = next.run(req).await;
    observation.finish(response.status());
    response
}

/// Runs a blocking call (disk, SQLite, argon2) off the async executor (§0.4).
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// App password required (§2). Database unavailable → 503 (fail closed, §0.3).
/// Repeated failures from an IP: 429 before any check (§2, §4).
pub fn too_many() -> Response {
    (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "300")]).into_response()
}

async fn require_auth<F>(
    app: &Arc<App>,
    t: &TenantCtx,
    ip: ClientIp,
    h: &HeaderMap,
    www_auth: &'static str,
    verify: F,
) -> Result<UserCtx, Response>
where
    F: FnOnce(&Db, &TenantCtx, &str) -> crate::Result<Option<UserCtx>> + Send + 'static,
{
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, www_auth)],
            "App password required: connect the client through the Login Flow.",
        )
            .into_response()
    };
    let Some(v) = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(unauthorized());
    };
    // Only failures are limited (§2): a valid app password goes through even from a blocked IP, otherwise
    // an old device with a revoked token, or typos, would cut off every device behind the same IP.
    // Safe: an app password is a 256-bit random secret (HMAC checked in microseconds,
    // never argon2), which no number of attempts can guess.
    let (state, t2, v) = (app.clone(), t.clone(), v.to_owned());
    let result = blocking(move || verify(&state.db, &t2, &v)).await?;
    if matches!(result, Ok(None))
        && let Some(metrics) = &app.metrics
    {
        metrics.refused_credentials();
    }
    match result {
        Ok(Some(u)) => Ok(u),
        Ok(None) if t.failures().ip_blocked(ip.0) => Err(too_many()),
        Ok(None) => {
            tracing::warn!(tenant = t.name(), ip = %ip.0, "authentication refused");
            t.failures().record_ip(ip.0);
            Err(unauthorized())
        }
        Err(e) => {
            tracing::error!(tenant = t.name(), "authentication failed: {e}");
            Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
    }
}

pub async fn require_user(app: &Arc<App>, t: &TenantCtx, ip: ClientIp, h: &HeaderMap) -> Result<UserCtx, Response> {
    require_auth(
        app,
        t,
        ip,
        h,
        "Basic realm=\"Beastbox\", charset=\"UTF-8\"",
        auth::verify_basic,
    )
    .await
}

pub async fn require_mcp_user(app: &Arc<App>, t: &TenantCtx, ip: ClientIp, h: &HeaderMap) -> Result<UserCtx, Response> {
    require_auth(app, t, ip, h, "Bearer realm=\"Beastbox\"", auth::verify_bearer).await
}

/// All the values of a repeated field (checkboxes of a selection), at most `max`.
pub fn form_values(body: &[u8], key: &str, max: usize) -> Vec<String> {
    let Ok(s) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    s.split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k != key {
                return None;
            }
            percent_encoding::percent_decode_str(&v.replace('+', " "))
                .decode_utf8()
                .ok()
                .map(|c| c.into_owned())
        })
        .take(max)
        .collect()
}

/// Field of an `application/x-www-form-urlencoded` body.
pub fn form_field(body: &[u8], key: &str) -> Option<String> {
    std::str::from_utf8(body).ok()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k != key {
            return None;
        }
        percent_encoding::percent_decode_str(&v.replace('+', " "))
            .decode_utf8()
            .ok()
            .map(|c| c.into_owned())
    })
}

/// No byte of a request body for this long: the body ends in error, the reader stops (the write in progress is
/// thrown away, §0.2) and the connection is freed. Against slow uploads that hold connections (`max_connections`).
pub const BODY_IDLE: Duration = Duration::from_secs(60);
/// Grace period before enforcing `BODY_MIN_BYTES_PER_SEC` on a request body.
pub const BODY_RATE_GRACE: Duration = Duration::from_secs(30);
/// Minimum average request-body transfer rate after `BODY_RATE_GRACE` (bytes per second).
/// Cuts 1-byte-per-minute trickle attacks while staying far below legitimate slow uploads.
pub const BODY_MIN_BYTES_PER_SEC: u64 = 4 * 1024;

/// Returns `true` when a request body has been trickling below `BODY_MIN_BYTES_PER_SEC` past `BODY_RATE_GRACE`.
fn body_too_slow(elapsed: Duration, received: u64) -> bool {
    if elapsed < BODY_RATE_GRACE {
        return false;
    }
    u128::from(received).saturating_mul(1000) < u128::from(BODY_MIN_BYTES_PER_SEC).saturating_mul(elapsed.as_millis())
}

/// Every non-empty request body goes through `BODY_IDLE` and `body_too_slow`, whatever reads it (uploads, chunks,
/// forms, XML bodies). Bodyless requests (GET, HEAD, OPTIONS, static assets) bypass stream boxing entirely.
async fn body_idle(req: Request, next: Next) -> Response {
    use axum::body::HttpBody;
    use futures_util::StreamExt;
    let (parts, body) = req.into_parts();
    if body.is_end_stream() {
        return next.run(Request::from_parts(parts, body)).await;
    }
    let started = tokio::time::Instant::now();
    let s = futures_util::stream::unfold(Some((body.into_data_stream(), 0u64)), move |state| async move {
        let (mut s, received) = state?;
        match tokio::time::timeout(BODY_IDLE, s.next()).await {
            Ok(Some(Ok(bytes))) => {
                let received = received.saturating_add(bytes.len() as u64);
                if body_too_slow(started.elapsed(), received) {
                    return Some((
                        Err(axum::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut))),
                        None,
                    ));
                }
                Some((Ok(bytes), Some((s, received))))
            }
            Ok(Some(Err(e))) => Some((Err(e), None)),
            Ok(None) => None,
            Err(_) => Some((
                Err(axum::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut))),
                None,
            )),
        }
    });
    next.run(Request::from_parts(parts, axum::body::Body::from_stream(s)))
        .await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(header::VARY, HeaderValue::from_static("Host"));
    res
}

/// At most exactly one value for the header, in ASCII.
fn single<'a>(h: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, HostError> {
    let mut it = h.get_all(name).iter();
    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(|_| HostError::Invalid),
        _ => Err(HostError::Invalid),
    }
}

/// §4.1: the connection necessarily comes from a trusted proxy (filtered at accept time), so
/// `X-Forwarded-Host` is read; if it contradicts `Host`, the request is refused.
fn host_of(h: &HeaderMap) -> Result<&str, HostError> {
    let host = single(h, "host")?;
    let fwd = single(h, "x-forwarded-host")?;
    match (host, fwd) {
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => Err(HostError::Invalid),
        (_, Some(v)) | (Some(v), None) => Ok(v),
        (None, None) => Err(HostError::Invalid),
    }
}

async fn resolve_tenant(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let h = req.headers();
    let resolved = host_of(h).and_then(|host| Ok((app.registry.resolve(host)?, host.to_ascii_lowercase())));
    match resolved {
        Ok((t, host)) => {
            // The host passed normalization: only [a-z0-9.-] and a port, safe in a URL, JSON or HTML.
            let scheme = match single(h, "x-forwarded-proto") {
                Ok(Some("http")) => "http",
                _ => "https",
            };
            let base = Base(format!("{scheme}://{host}"));
            let peer = req.extensions().get::<Peer>().map(|p| p.0);
            let real = match single(h, "x-real-ip") {
                Ok(None) => None,
                Ok(Some(v)) => match v.trim().parse::<IpAddr>() {
                    Ok(ip) => Some(ip),
                    Err(_) => return StatusCode::BAD_REQUEST.into_response(),
                },
                Err(_) => return StatusCode::BAD_REQUEST.into_response(),
            };
            let ip = ClientIp(real.or(peer).unwrap_or(IpAddr::from([0, 0, 0, 0])));
            let Some(_ip_slot) = app.ip_slots.try_acquire(ip.0) else {
                app.refuse_operation(Refusal::IpRequestLimit);
                tracing::warn!(
                    tenant = t.name(),
                    ip = %ip.0,
                    limit = app.ip_slots.limit(),
                    "too many concurrent requests from IP"
                );
                return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "5")]).into_response();
            };
            req.extensions_mut().insert(base);
            req.extensions_mut().insert(ip);
            req.extensions_mut().insert(t);
            next.run(req).await
        }
        Err(HostError::Invalid) => StatusCode::BAD_REQUEST.into_response(),
        Err(HostError::Unknown) => StatusCode::MISDIRECTED_REQUEST.into_response(),
    }
}

/// Maximum time to receive a request's headers (anti-slowloris, §9).
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(20);
/// On shutdown: time left to in-flight requests before exiting anyway (Nextcloud clients keep
/// requests open). Safe: atomic write (§0.2), temporaries cleaned up at startup.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Accept loop: only the `trusted_proxies` (application check, doubled by pf), at most
/// `max_connections` concurrent connections (beyond that: closed right away), header read timeout.
pub async fn serve(
    listener: TcpListener,
    trusted: Vec<IpAddr>,
    max_connections: usize,
    header_timeout: Duration,
    router: Router,
    shutdown: impl std::future::Future<Output = ()>,
    metrics: Option<Arc<Metrics>>,
) {
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let slots = Arc::new(Semaphore::new(max_connections));
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (io, addr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // EMFILE/ENFILE: do not spin.
                    tracing::error!("accept : {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        if !trusted.contains(&addr.ip().to_canonical()) {
            if let Some(m) = &metrics {
                m.refused_connection(ConnectionRefusal::PeerNotAllowed);
            }
            tracing::warn!(peer = %addr.ip(), "connection refused: peer outside listener allowlist");
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            if let Some(m) = &metrics {
                m.refused_connection(ConnectionRefusal::ConnectionLimit);
            }
            tracing::warn!(max_connections, "connection refused: limit reached");
            continue;
        };
        // Streamed chunked responses: without NODELAY, Nagle + delayed ACK add ~40 ms to the last chunk.
        if let Err(e) = io.set_nodelay(true) {
            tracing::warn!("TCP_NODELAY : {e}");
        }
        let (router, peer) = (router.clone(), Peer(addr.ip().to_canonical()));
        let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(peer);
            // Router is always ready (immediate poll_ready): direct call.
            tower_service::Service::call(&mut router.clone(), req)
        });
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(header_timeout)
            .serve_connection(hyper_util::rt::TokioIo::new(io), svc);
        let conn = graceful.watch(conn);
        let conn_metrics = metrics.clone();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                if e.is_timeout()
                    && let Some(m) = &conn_metrics
                {
                    m.refused_connection(ConnectionRefusal::HeaderTimeout);
                }
                tracing::debug!("connection: {e}");
            }
            drop(slot);
        });
    }
    drop(listener);
    tokio::select! {
        () = graceful.shutdown() => tracing::info!("clean shutdown"),
        () = tokio::time::sleep(SHUTDOWN_GRACE) => {
            tracing::warn!("forced shutdown: connections still open after {SHUTDOWN_GRACE:?}");
        }
    }
}

/// HTTP fuzzing (`fuzz/fuzz_targets/http.rs`, `fuzzing` feature, never in the shipped binary): arbitrary requests on
/// the real router, over a bench built once by the target (two tenants, alice with an app password and a web session,
/// a drop link and a read link). Checked: no panic, never a 500, and nothing appears outside the data roots. The bench
/// is kept by the fuzz target (`fuzz/`), not here: no global state in the server (§4.1).
/// shortcut: the bench keeps its state between inputs (files written, links used): a crash may need the
/// preceding inputs to replay; libFuzzer keeps them in its corpus.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
pub mod fuzz {
    use super::*;
    use crate::fs::{Root, SafePath};
    use axum::body::Body;
    use std::path::PathBuf;

    /// One request on the router (`tower-service`, already a dependency: no `tower` in the fuzzing build).
    async fn send(app: &Router, req: Request) -> Response {
        use tower_service::Service;
        let mut s = app.clone();
        std::future::poll_fn(|cx| <Router as Service<Request>>::poll_ready(&mut s, cx))
            .await
            .unwrap();
        s.call(req).await.unwrap()
    }

    pub struct Bench {
        rt: tokio::runtime::Runtime,
        app: Router,
        metrics: Router,
        base: PathBuf,
        top: Vec<std::ffi::OsString>,
        auth: String,
        bearer: String,
        cookie: String,
        csrf: String,
        /// Session of carol, whose password was set by the administrator: opens nothing but `/web/welcome`.
        forced: (String, String),
        /// Session of dave, whose password is right but who has not given his code yet: opens no `/web/` page.
        waiting: (String, String),
        drop: String,
        read: String,
    }

    const HOST: &str = "files.alpha.example";
    const METHODS: [&str; 13] = [
        "GET",
        "HEAD",
        "PUT",
        "POST",
        "DELETE",
        "MKCOL",
        "MOVE",
        "COPY",
        "PROPFIND",
        "PROPPATCH",
        "SEARCH",
        "OPTIONS",
        "PATCH",
    ];

    fn top(base: &std::path::Path) -> Vec<std::ffi::OsString> {
        let mut v: Vec<_> = std::fs::read_dir(base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    }

    impl Default for Bench {
        fn default() -> Self {
            let mut r = [0u8; 8];
            getrandom::fill(&mut r).unwrap();
            let base = std::env::temp_dir().join(format!("beastbox-fuzz-{}", u64::from_le_bytes(r)));
            for d in ["a/alice", "b/alice", "db"] {
                std::fs::create_dir_all(base.join(d)).unwrap();
            }
            for d in ["a/alice", "b/alice"] {
                Root::open_dir(&base.join(d)).unwrap().ensure_layout().unwrap();
            }
            let reg = crate::tenant::Registry::from_parts(vec![
                (
                    "alpha".into(),
                    vec![HOST.into()],
                    Root::open_dir(&base.join("a")).unwrap(),
                    [1; 32],
                    [11; 32],
                    None,
                    false,
                ),
                (
                    "beta".into(),
                    vec!["files.beta.example".into()],
                    Root::open_dir(&base.join("b")).unwrap(),
                    [2; 32],
                    [12; 32],
                    None,
                    false,
                ),
            ])
            .unwrap();
            let db = Db::open(&base.join("db/app.db")).unwrap();
            db.sync_tenants(reg.all()).unwrap();
            let h = auth::hash_password("pw-alice").unwrap();
            for t in reg.all() {
                db.user_add(t, "alice", &h, false).unwrap();
                db.user_set_password_hash(t, "alice", &h, false).unwrap(); // alice chose it
                t.journal().open(&base.join(format!("db/{}.log", t.name()))).unwrap();
            }
            let alpha = reg.by_name("alpha").unwrap();
            db.user_add(&alpha, "carol", &auth::hash_password("pw-de-carol").unwrap(), false)
                .unwrap();
            let h = auth::hash_password("pw-de-dave").unwrap();
            db.user_add(&alpha, "dave", &h, false).unwrap();
            db.user_set_password_hash(&alpha, "dave", &h, false).unwrap();
            let s = [7u8; auth::totp::SECRET_LEN];
            let now = auth::totp::now();
            let code = format!("{:06}", auth::totp::hotp(&s, auth::totp::step(now)));
            auth::totp_enable(&db, &alpha, "dave", &s, &code, now, None)
                .unwrap()
                .unwrap();
            let t = reg.by_name("alpha").unwrap();
            let root = Root::open_dir(&base.join("a/alice")).unwrap();
            let sp = |s: &str| SafePath::new(s).unwrap();
            root.mkdir(&sp("Boite")).unwrap();
            root.mkdir(&sp("Docs")).unwrap();
            root.atomic_write(&sp("Docs/a.txt"), &mut &b"hello"[..]).unwrap();
            let link = |path: &str, perms: &str| {
                let id = auth::random_hex::<16>().unwrap();
                let token = auth::share_token(&t, &id);
                let fileid = root.file_id(&sp(path)).unwrap().unwrap();
                db.share_add(
                    &t,
                    &crate::db::NewShare {
                        share_id: &id,
                        user: "alice",
                        mac: &t.mac(token.as_bytes()),
                        fileid: &fileid.0,
                        path_hint: path,
                        perms,
                        password_hash: None,
                        expires_at: None,
                        max_downloads: None,
                        opts: &Default::default(),
                    },
                )
                .unwrap();
                token
            };
            let (drop, read) = (link("Boite", "drop"), link("Docs", "read"));
            let app_key = auth::new_app_password(&db, &t, "alice", "fuzz").unwrap();
            let auth = format!(
                "Basic {}",
                base64ct::Base64::encode_string(format!("alice:{app_key}").as_bytes())
            );
            let bearer = format!("Bearer {app_key}");
            let mut state = App::new(
                reg,
                db,
                Settings {
                    mcp: vec![("alpha".into(), true), ("beta".into(), true)],
                    ..Settings::default()
                },
            )
            .unwrap();
            let metrics = Arc::new(Metrics::new(std::time::Instant::now()));
            state.metrics = Some(metrics.clone());
            let state = Arc::new(state);
            let app = router(state.clone());
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let login = axum::http::Request::post("/login")
                .header("host", HOST)
                .body(Body::from("user=alice&password=pw-alice"))
                .unwrap();
            let res = rt.block_on(send(&app, login));
            let set = res.headers()["set-cookie"].to_str().unwrap();
            let cookie = set.split(';').next().unwrap().to_owned();
            let csrf = auth::csrf_token(&t, cookie.split_once('=').unwrap().1);
            let login = axum::http::Request::post("/login")
                .header("host", HOST)
                .body(Body::from("user=carol&password=pw-de-carol"))
                .unwrap();
            let res = rt.block_on(send(&app, login));
            let set = res.headers()["set-cookie"].to_str().unwrap();
            let forced = set.split(';').next().unwrap().to_owned();
            let forced = (forced.clone(), auth::csrf_token(&t, forced.split_once('=').unwrap().1));
            let login = axum::http::Request::post("/login")
                .header("host", HOST)
                .body(Body::from("user=dave&password=pw-de-dave"))
                .unwrap();
            let res = rt.block_on(send(&app, login));
            let set = res.headers()["set-cookie"].to_str().unwrap();
            let waiting = set.split(';').next().unwrap().to_owned();
            let waiting = (
                waiting.clone(),
                auth::csrf_token(&t, waiting.split_once('=').unwrap().1),
            );
            let top = top(&base);
            Bench {
                rt,
                app,
                metrics: crate::metrics::router(metrics, Some(state)),
                base,
                top,
                auth,
                bearer,
                cookie,
                csrf,
                forced,
                waiting,
                drop,
                read,
            }
        }
    }

    use base64ct::Encoding;

    /// `data`: method, route, flags, then up to three parts separated by 0: path suffix, header value, body.
    pub fn request(b: &Bench, data: &[u8]) {
        let [m, route, flags, rest @ ..] = data else { return };
        let mut parts = rest.splitn(3, |&c| c == 0);
        let (suffix, value, body) = (
            String::from_utf8_lossy(parts.next().unwrap_or_default()),
            String::from_utf8_lossy(parts.next().unwrap_or_default()).into_owned(),
            parts.next().unwrap_or_default().to_vec(),
        );
        let prefixes = [
            "/remote.php/dav/files/alice/".to_owned(),
            "/remote.php/webdav/".to_owned(),
            "/remote.php/dav/uploads/alice/".to_owned(),
            "/remote.php/dav/trashbin/alice/".to_owned(),
            "/remote.php/dav".to_owned(),
            "/mcp".to_owned(),
            format!("/s/{}/drop/", b.drop),
            format!("/s/{}", b.drop),
            format!("/s/{}/", b.read),
            "/s/".to_owned(),
            "/index.php/core/preview?fileId=".to_owned(),
            "/index.php/f/".to_owned(),
            "/index.php/login/v2".to_owned(),
            "/ocs/v2.php/".to_owned(),
            "/ocs/v2.php/apps/files_sharing/api/v1/shares".to_owned(),
            "/ocs/v1.php/apps/files_sharing/api/v1/shares/".to_owned(),
            "/index.php/apps/notes/api/v1/notes".to_owned(),
            "/index.php/apps/notes/api/v1/notes/".to_owned(),
            "/index.php/apps/notes/api/v1/settings".to_owned(),
            "/web/".to_owned(),
            "/web/account/notes".to_owned(),
            "/web/welcome".to_owned(),
            "/web/account/password".to_owned(),
            "/web/account/2fa".to_owned(),
            "/web/2fa-setup".to_owned(),
            "/login/code".to_owned(),
            "/login".to_owned(),
            "/metrics".to_owned(),
            "/".to_owned(),
        ];
        let prefix = &prefixes[usize::from(*route) % prefixes.len()];
        // Keep `%`, `/`, `?`, `&`, `=` (the fuzzer forges its own encodings); encode what a URI cannot hold.
        const KEEP: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
            .add(b' ')
            .add(b'"')
            .add(b'#')
            .add(b'<')
            .add(b'>')
            .add(b'`')
            .add(b'{')
            .add(b'}')
            .add(b'|')
            .add(b'\\')
            .add(b'^')
            .add(b'[')
            .add(b']');
        let uri = format!("{prefix}{}", percent_encoding::utf8_percent_encode(&suffix, KEEP));
        let mut req = axum::http::Request::builder()
            .method(METHODS[usize::from(*m) % METHODS.len()])
            .uri(uri)
            .header("host", if flags & 0x80 != 0 { "files.beta.example" } else { HOST });
        if flags & 1 != 0 {
            let hdr = if prefix == "/mcp" {
                b.bearer.as_str()
            } else {
                b.auth.as_str()
            };
            req = req.header("authorization", hdr);
        }
        // Method byte, high bits: carol's session (0x80) or dave's (0x40) and form token, instead of alice's.
        let forced = flags & 2 != 0 && m & 0x80 != 0;
        let waiting = flags & 2 != 0 && m & 0xc0 == 0x40;
        let (cookie, csrf) = match (forced, waiting) {
            (true, _) => (&b.forced.0, &b.forced.1),
            (_, true) => (&b.waiting.0, &b.waiting.1),
            _ => (&b.cookie, &b.csrf),
        };
        if flags & 2 != 0 {
            req = req.header("cookie", cookie.as_str());
        }
        let name = [
            "destination",
            "range",
            "if-match",
            "depth",
            "x-oc-mtime",
            "oc-checksum",
            "content-type",
        ][usize::from(flags >> 2 & 7) % 7];
        if !value.is_empty()
            && let Ok(v) = HeaderValue::from_str(&value)
        {
            req = req.header(name, v);
        }
        let mut body = body;
        if flags & 0x20 != 0 {
            body.extend_from_slice(format!("&csrf={csrf}").as_bytes());
        }
        if flags & 0x40 != 0 {
            req = req.header("content-length", body.len().to_string());
        }
        let Ok(req) = req.body(Body::from(body)) else { return };
        if req.uri().path() == "/metrics" {
            b.rt.block_on(async {
                let public = send(&b.app, req_without_body(&req)).await;
                assert_eq!(public.status(), StatusCode::NOT_FOUND);
                let expected = match *req.method() {
                    axum::http::Method::GET | axum::http::Method::HEAD => StatusCode::OK,
                    _ => StatusCode::METHOD_NOT_ALLOWED,
                };
                assert_eq!(send(&b.metrics, req).await.status(), expected);
            });
            return;
        }
        // Oracle "never access without credentials" (TESTING.md): the surface a path needs, and whether this request
        // carries valid credentials for it (the bench's app password and session are alpha's: worthless on beta).
        let path = req.uri().path().to_owned();
        let alpha = flags & 0x80 == 0;
        let ocs_public = ["/ocs/v1.php/cloud/capabilities", "/ocs/v2.php/cloud/capabilities"];
        let needs = if path == "/mcp"
            || path.starts_with("/remote.php/")
            || path.starts_with("/index.php/core/preview")
            || path.starts_with("/index.php/apps/notes/")
            || ((path.starts_with("/ocs/v1.php/") || path.starts_with("/ocs/v2.php/"))
                && !ocs_public.contains(&path.as_str()))
        {
            Some(("app password", alpha && flags & 1 != 0))
        } else if path.starts_with("/web/") || path.starts_with("/index.php/f/") {
            // carol's session is valid only for the welcome page until she chooses her password; dave's for no
            // `/web/` page until he gives his code.
            let valid = alpha && flags & 2 != 0 && !waiting && (!forced || path == "/web/welcome");
            Some(("session", valid))
        } else {
            None // public: links, login, status, Login Flow, capabilities, static files
        };
        let res = b.rt.block_on(async {
            let res = send(&b.app, req).await;
            let status = res.status();
            // Streamed bodies (files, archives, listings) are read to the end: their errors count too.
            let _ = axum::body::to_bytes(res.into_body(), 64 << 20).await;
            status
        });
        assert_ne!(res, StatusCode::INTERNAL_SERVER_ERROR, "500");
        assert_eq!(top(&b.base), b.top, "something written outside the data roots");
        if let Some((what, false)) = needs {
            assert!(!res.is_success(), "{res} on {path} without a valid {what}");
        }
    }

    fn req_without_body(req: &Request) -> Request {
        let mut public = Request::new(Body::empty());
        *public.method_mut() = req.method().clone();
        *public.uri_mut() = req.uri().clone();
        *public.headers_mut() = req.headers().clone();
        public
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::tests::db_with_users;
    use crate::fs::SafePath;
    use crate::tenant::tests::{two_tenants, two_tenants_with_snapshots};
    use axum::body::Body;
    use base64ct::Encoding;
    use tower::ServiceExt;

    pub(crate) struct Env {
        pub(crate) app: Router,
        pub(crate) state: Arc<App>,
        pub(crate) a_root: tempfile::TempDir,
        pub(crate) _b_root: tempfile::TempDir,
        pub(crate) _db: tempfile::TempDir,
    }

    pub(crate) fn env() -> Env {
        env_with(Settings::default())
    }

    pub(crate) fn env_with(settings: Settings) -> Env {
        env_from(two_tenants(), settings, None)
    }

    pub(crate) fn env_with_snapshots(settings: Settings) -> Env {
        env_from(two_tenants_with_snapshots(true, true), settings, None)
    }

    pub(crate) fn env_with_metrics(settings: Settings) -> (Env, Router) {
        let metrics = Arc::new(Metrics::new(std::time::Instant::now()));
        let e = env_from(two_tenants(), settings, Some(metrics.clone()));
        let private = crate::metrics::router(metrics, Some(e.state.clone()));
        (e, private)
    }

    fn env_from(
        (reg, a, b): (Registry, tempfile::TempDir, tempfile::TempDir),
        settings: Settings,
        metrics: Option<Arc<Metrics>>,
    ) -> Env {
        for d in [a.path(), b.path()] {
            std::fs::create_dir(d.join("alice")).unwrap();
            crate::fs::Root::open_dir(&d.join("alice"))
                .unwrap()
                .ensure_layout()
                .unwrap();
        }
        let dbd = tempfile::tempdir().unwrap();
        let db = db_with_users(&reg, dbd.path());
        for t in reg.all() {
            t.journal().open(&dbd.path().join(format!("{}.log", t.name()))).unwrap();
        }
        let mut state = App::new(reg, db, settings).unwrap();
        state.metrics = metrics;
        let state = Arc::new(state);
        Env {
            app: router(state.clone()),
            state,
            a_root: a,
            _b_root: b,
            _db: dbd,
        }
    }

    pub(crate) async fn call(
        app: &Router,
        method: &str,
        path: &str,
        hs: &[(&str, &str)],
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut b = axum::http::Request::builder().method(method).uri(path);
        for (k, v) in hs {
            b = b.header(*k, *v);
        }
        let res = app
            .clone()
            .oneshot(b.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let (parts, body) = res.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    pub(crate) async fn status(app: &Router, method: &str, path: &str, hs: &[(&str, &str)]) -> StatusCode {
        call(app, method, path, hs, "").await.0
    }

    #[tokio::test]
    async fn metrics_route_is_private() {
        let e = env();
        let private = crate::metrics::router(Arc::new(Metrics::new(std::time::Instant::now())), None);
        for (tenant, host) in [("alpha", "files.alpha.example"), ("beta", "files.beta.example")] {
            let auth = basic("alice", &token(&e, tenant));
            let headers = [("host", host), ("authorization", auth.as_str())];
            assert_eq!(status(&e.app, "GET", "/metrics", &headers).await, StatusCode::NOT_FOUND);
        }
        let (s, headers, body) = call(&private, "GET", "/metrics", &[], "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(headers["content-type"], "text/plain; version=0.0.4; charset=utf-8");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert!(body.contains("# TYPE beastbox_process_uptime_seconds gauge\n"));
        let uptime = body
            .lines()
            .find(|line| line.starts_with("beastbox_process_uptime_seconds "))
            .unwrap()
            .split_once(' ')
            .unwrap()
            .1
            .parse::<f64>()
            .unwrap();
        assert!(uptime.is_finite() && uptime >= 0.0);
        assert_eq!(
            status(&private, "POST", "/metrics", &[]).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            status(&private, "GET", "/status.php", &[A]).await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn private_metrics_aggregate_public_requests_and_refused_credentials() {
        let (e, private) = env_with_metrics(Settings::default());
        let alpha = basic("alice", &token(&e, "alpha"));
        let other_user = basic("bob", &token(&e, "alpha"));
        let b = ("host", "files.beta.example");
        let path = "/remote.php/dav/files/alice/metrics-fixture.txt";
        assert_eq!(
            status(&e.app, "PUT", path, &[A, ("authorization", alpha.as_str())]).await,
            StatusCode::CREATED
        );
        assert_eq!(status(&e.app, "GET", path, &[A]).await, StatusCode::UNAUTHORIZED);
        for headers in [
            [A, ("authorization", other_user.as_str())],
            [b, ("authorization", alpha.as_str())],
        ] {
            assert_eq!(status(&e.app, "GET", path, &headers).await, StatusCode::UNAUTHORIZED);
        }
        let (_, _, body) = call(&private, "GET", "/metrics", &[], "").await;
        for sample in [
            "beastbox_app_auth_refusals_total 2",
            "beastbox_http_requests_in_flight 0",
            "beastbox_http_requests_total{operation=\"put\",status_class=\"2xx\"} 1",
            "beastbox_http_requests_total{operation=\"get\",status_class=\"4xx\"} 3",
            "beastbox_http_request_duration_seconds_count{operation=\"get\"} 3",
        ] {
            assert!(body.lines().any(|line| line == sample), "{sample}");
        }
        for private_data in ["alice", "bob", "alpha", "beta", "metrics-fixture.txt", &alpha] {
            assert!(!body.contains(private_data));
        }
        // Snapshot exposes aggregate storage and in-memory index stats without leaking user/tenant names.
        assert!(body.contains("beastbox_index_entries 0\n"));
        assert!(body.contains("beastbox_index_users_loaded 0\n"));
        assert!(body.contains("beastbox_storage_used_bytes "));
        assert!(body.contains("beastbox_storage_min_available_bytes "));
        // Trigger an index load via WebDAV SEARCH and confirm the in-memory index gauges reflect it.
        let search_body = r#"<?xml version="1.0"?><d:searchrequest xmlns:d="DAV:"><d:basicsearch><d:select><d:prop><d:displayname/></d:prop></d:select><d:from><d:scope><d:href>/files/alice</d:href></d:scope></d:from><d:where><d:like><d:prop><d:displayname/></d:prop><d:literal>%metrics%</d:literal></d:like></d:where></d:basicsearch></d:searchrequest>"#;
        let (s, _, _) = call(
            &e.app,
            "SEARCH",
            "/remote.php/dav",
            &[A, ("authorization", alpha.as_str())],
            search_body,
        )
        .await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        let (_, _, body) = call(&private, "GET", "/metrics", &[], "").await;
        assert!(body.contains("beastbox_index_users_loaded 1\n"), "{body}");
        assert!(body.contains("beastbox_index_entries 1\n"), "{body}");
        // Global storage user cap fails closed instead of emitting partial totals.
        assert!(crate::metrics::collect_storage(&e.state, 1).is_none());
        assert!(crate::metrics::collect_storage(&e.state, 2).is_some());
    }

    #[tokio::test]
    async fn private_metrics_distinguish_storage_and_busy_refusals() {
        for (settings, reason, expected) in [
            (
                Settings {
                    read_only: true,
                    ..Settings::default()
                },
                "read_only",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Settings {
                    min_free_bytes: u64::MAX,
                    ..Settings::default()
                },
                "space_reserve",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Settings::default(),
                "insufficient_storage",
                StatusCode::INSUFFICIENT_STORAGE,
            ),
        ] {
            let (e, private) = env_with_metrics(settings);
            let alpha = basic("alice", &token(&e, "alpha"));
            let beta = basic("alice", &token(&e, "beta"));
            let file = "/remote.php/dav/files/alice/probe.txt";
            let announced = ("oc-total-length", "18446744073709551615");
            let denied = [
                ("host", "files.beta.example"),
                ("authorization", alpha.as_str()),
                announced,
            ];
            assert_eq!(status(&e.app, "PUT", file, &denied).await, StatusCode::UNAUTHORIZED);
            let valid = [
                ("host", "files.beta.example"),
                ("authorization", beta.as_str()),
                announced,
            ];
            assert_eq!(status(&e.app, "PUT", file, &valid).await, expected);
            let (_, _, body) = call(&private, "GET", "/metrics", &[], "").await;
            assert!(body.contains(&format!("beastbox_operation_refusals_total{{reason=\"{reason}\"}} 1\n")));
        }

        let (e, private) = env_with_metrics(Settings::default());
        e.state.heavy_io.close();
        let alpha = basic("alice", &token(&e, "alpha"));
        let headers = [
            A,
            ("authorization", alpha.as_str()),
            (
                "destination",
                "https://files.alpha.example/remote.php/dav/files/alice/copy.txt",
            ),
        ];
        let path = "/remote.php/dav/files/alice/probe.txt";
        assert_eq!(status(&e.app, "PUT", path, &headers).await, StatusCode::CREATED);
        assert_eq!(
            status(&e.app, "COPY", path, &headers).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (_, _, body) = call(&private, "GET", "/metrics", &[], "").await;
        assert!(body.contains("beastbox_operation_refusals_total{reason=\"heavy_io_busy\"} 1\n"));

        let limited_ip: IpAddr = "192.0.2.9".parse().unwrap();
        let _slots: Vec<_> = (0..e.state.ip_slots.limit())
            .map(|_| e.state.ip_slots.try_acquire(limited_ip).unwrap())
            .collect();
        assert_eq!(
            status(&e.app, "GET", "/status.php", &[A, ("x-real-ip", "192.0.2.9")]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        let (_, _, body) = call(&private, "GET", "/metrics", &[], "").await;
        assert!(body.contains("beastbox_operation_refusals_total{reason=\"ip_request_limit\"} 1\n"));
    }

    pub(crate) fn basic(u: &str, p: &str) -> String {
        format!(
            "Basic {}",
            base64ct::Base64::encode_string(format!("{u}:{p}").as_bytes())
        )
    }

    pub(crate) fn token(e: &Env, tenant: &str) -> String {
        let t = e.state.registry.by_name(tenant).unwrap();
        auth::new_app_password(&e.state.db, &t, "alice", "test").unwrap()
    }

    pub(crate) const A: (&str, &str) = ("host", "files.alpha.example");

    #[tokio::test]
    async fn tenant_resolution_and_default_deny() {
        let e = env();
        let app = &e.app;
        assert_eq!(status(app, "GET", "/status.php", &[A]).await, StatusCode::OK);
        assert_eq!(
            status(app, "GET", "/status.php", &[("host", "cloud.beta.example:443")]).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "GET", "/status.php", &[("host", "evil.org")]).await,
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(status(app, "GET", "/status.php", &[]).await, StatusCode::BAD_REQUEST);
        assert_eq!(status(app, "GET", "/nope", &[A]).await, StatusCode::NOT_FOUND);
        assert_eq!(status(app, "GET", "/", &[A]).await, StatusCode::SEE_OTHER); // to the web interface
        assert_eq!(
            status(app, "POST", "/status.php", &[A]).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(status(app, "GET", "/../status.php", &[A]).await, StatusCode::NOT_FOUND);
        assert_eq!(
            status(app, "GET", "/nope", &[("host", "evil.org")]).await,
            StatusCode::MISDIRECTED_REQUEST
        );
        let xfh = [A, ("x-forwarded-host", "cloud.beta.example")];
        assert_eq!(status(app, "GET", "/status.php", &xfh).await, StatusCode::BAD_REQUEST);
        // Duplicate or malformed X-Real-IP: refused (400), never silently falls back to the proxy's address.
        let dup_ip = [A, ("x-real-ip", "192.0.2.1"), ("x-real-ip", "192.0.2.2")];
        assert_eq!(
            status(app, "GET", "/status.php", &dup_ip).await,
            StatusCode::BAD_REQUEST
        );
        let bad_ip = [A, ("x-real-ip", "not-an-ip")];
        assert_eq!(
            status(app, "GET", "/status.php", &bad_ip).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(app, "GET", "/status.php", &[A, A]).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(app, "GET", "/status.php", &[("x-forwarded-host", "x.beta.example")]).await,
            StatusCode::OK
        );
    }

    /// Route audit (§10): every route of the table requires a tenant (421 on an unknown host), and none crashes.
    #[tokio::test]
    async fn every_route_requires_tenant() {
        let e = env();
        for (m, r) in ROUTES {
            let s = status(&e.app, m, r, &[A, ("depth", "0")]).await;
            assert!(
                s != StatusCode::MISDIRECTED_REQUEST && !s.is_server_error(),
                "{m} {r} : {s}"
            );
            assert_eq!(
                status(&e.app, m, r, &[("host", "unknown.example")]).await,
                StatusCode::MISDIRECTED_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn security_headers_present() {
        let e = env();
        let (_, h, body) = call(&e.app, "GET", "/status.php", &[A], "").await;
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["vary"], "Host");
        assert!(body.contains("\"installed\":true"));
        assert!(body.contains("\"versionstring\":\"35.0.0\""));
    }

    /// Login Flow: at most 4 pending flows per IP (otherwise 64 anonymous requests would block every new client
    /// login of the tenant); another IP is not affected; a confirmed flow frees its slot; tenant cap kept.
    #[tokio::test]
    async fn login_flows_limited_per_ip() {
        let e = env();
        let app = &e.app;
        let start = |ip: String| async move {
            let h = [A, ("x-forwarded-proto", "http"), ("x-real-ip", ip.as_str())];
            let (s, _, body) = call(app, "POST", "/index.php/login/v2", &h, "").await;
            let login = body
                .split("/index.php/login/v2/flow/")
                .nth(1)
                .map(|x| x.split('"').next().unwrap().to_owned());
            (s, login)
        };
        let ip7 = || "192.0.2.7".to_owned();
        let mut logins = Vec::new();
        for _ in 0..4 {
            let (s, l) = start(ip7()).await;
            assert_eq!(s, StatusCode::OK);
            logins.push(l.unwrap());
        }
        assert_eq!(start(ip7()).await.0, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(start("192.0.2.8".into()).await.0, StatusCode::OK);

        // A confirmed flow no longer counts: the IP can open another one.
        let (session, csrf) = alice_session(&e).await;
        let form = format!("/index.php/login/v2/flow/{}", logins[0]);
        assert_eq!(
            call(
                app,
                "POST",
                &form,
                &[A, ("cookie", session.as_str())],
                &format!("csrf={csrf}&password=pw-alice")
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(start(ip7()).await.0, StatusCode::OK);
        assert_eq!(start(ip7()).await.0, StatusCode::TOO_MANY_REQUESTS);

        // A full tenant table no longer refuses a new client (M5): `login_flows_full_drop_the_oldest_pending`.
    }

    /// A field of the Login Flow JSON (`"key":"value"`).
    fn grab(body: &str, k: &str) -> String {
        body.split(&format!("\"{k}\":\""))
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    }

    /// A full web session of `alice` (`(cookie, csrf)`), through the real login form.
    async fn alice_session(e: &Env) -> (String, String) {
        let (s, h, _) = call(&e.app, "POST", "/login", &[A], "user=alice&password=pw-alice").await;
        assert_eq!(s, StatusCode::SEE_OTHER, "login refused");
        let cookie = h["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned();
        let secret = cookie.split_once('=').unwrap().1;
        let csrf = auth::csrf_token(&e.state.registry.by_name("alpha").unwrap(), secret);
        (cookie, csrf)
    }

    /// The Login Flow page shows the client's label escaped (it comes from a User-Agent anyone can write); wrong
    /// passwords there count like a sign-in's: the 11th try from the IP is a 429, even with the right password.
    #[tokio::test]
    async fn login_flow_page_escapes_and_limits() {
        let e = env();
        let app = &e.app;
        let proto = ("x-forwarded-proto", "http");
        let ua = ("user-agent", "evil<script>\"x'&");
        let (_, _, body) = call(app, "POST", "/index.php/login/v2", &[A, proto, ua], "").await;
        let login = grab(&body, "login");
        let path = login.strip_prefix("http://files.alpha.example").unwrap().to_owned();
        let (session, csrf) = alice_session(&e).await;
        let c = [A, ("cookie", session.as_str())];
        let (_, _, page) = call(app, "GET", &path, &c, "").await;
        assert!(
            page.contains("<strong>evil&lt;script&gt;&quot;x&#39;&amp;</strong>") && !page.contains("<script>"),
            "{page}"
        );
        for _ in 0..10 {
            assert_eq!(
                call(app, "POST", &path, &c, &format!("csrf={csrf}&password=faux"))
                    .await
                    .0,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            call(app, "POST", &path, &c, &format!("csrf={csrf}&password=pw-alice"))
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        let alpha = e.state.registry.by_name("alpha").unwrap();
        assert!(e.state.db.token_list(&alpha, "alice").unwrap().is_empty());
    }

    /// M5: a full table of pending Login Flows (many addresses opening flows and leaving them) does not refuse the next
    /// client: the oldest pending flow is dropped. A flow already confirmed (waiting for its client's poll) is never the
    /// one dropped.
    #[tokio::test]
    async fn login_flows_full_drop_the_oldest_pending() {
        let e = env();
        let app = &e.app;
        let proto = ("x-forwarded-proto", "http");
        let start = |ip: String| async move {
            let (s, _, body) = call(
                app,
                "POST",
                "/index.php/login/v2",
                &[A, proto, ("x-real-ip", ip.as_str())],
                "",
            )
            .await;
            (s, body)
        };
        // A flow confirmed first: it must survive.
        let (_, body) = start("203.0.113.1".into()).await;
        let path = grab(&body, "login")
            .strip_prefix("http://files.alpha.example")
            .unwrap()
            .to_owned();
        let poll = format!("token={}", grab(&body, "token"));
        let (session, csrf) = alice_session(&e).await;
        let c = [A, ("cookie", session.as_str())];
        assert_eq!(
            call(app, "POST", &path, &c, &format!("csrf={csrf}&password=pw-alice"))
                .await
                .0,
            StatusCode::OK
        );
        // Then the table filled with pending flows, one address each.
        let (_, oldest) = start("198.51.100.1".into()).await;
        let oldest = grab(&oldest, "login")
            .strip_prefix("http://files.alpha.example")
            .unwrap()
            .to_owned();
        for i in 0..crate::nc::MAX_FLOWS as u32 {
            let (s, _) = start(format!("2001:db8:{i:x}::1")).await;
            assert_eq!(s, StatusCode::OK, "flow {i}: a new client is never refused");
        }
        assert_eq!(
            status(app, "GET", &oldest, &[A]).await,
            StatusCode::NOT_FOUND,
            "the oldest pending one dropped"
        );
        let (s, _, body) = call(app, "POST", "/index.php/login/v2/poll", &[A, proto], &poll).await;
        assert!(
            s == StatusCode::OK && body.contains("appPassword"),
            "the confirmed one kept"
        );
    }

    /// Two confirmations of one Login Flow at once (double click, two tabs): one app password, handed to the client;
    /// the other confirmation finds the flow taken and creates nothing.
    #[tokio::test]
    async fn login_flow_confirmed_twice_at_once_makes_one_password() {
        let e = env();
        let app = &e.app;
        let proto = ("x-forwarded-proto", "http");
        let (_, _, body) = call(app, "POST", "/index.php/login/v2", &[A, proto], "").await;
        let path = grab(&body, "login")
            .strip_prefix("http://files.alpha.example")
            .unwrap()
            .to_owned();
        let (session, csrf) = alice_session(&e).await;
        let c = [A, ("cookie", session.as_str())];
        let body = format!("csrf={csrf}&password=pw-alice");
        let (a, b) = tokio::join!(call(app, "POST", &path, &c, &body), call(app, "POST", &path, &c, &body));
        let alpha = e.state.registry.by_name("alpha").unwrap();
        assert_eq!(
            e.state.db.token_list(&alpha, "alice").unwrap().len(),
            1,
            "{} {}",
            a.0,
            b.0
        );
        assert_eq!(
            u8::from(a.0 == StatusCode::OK) + u8::from(b.0 == StatusCode::OK),
            1,
            "{} {}",
            a.0,
            b.0
        );
    }

    /// A flow being confirmed (claimed, its app password not made yet): a second confirmation finds it taken and makes
    /// nothing; a full table never drops it to make room; a flow lives 20 minutes.
    #[tokio::test]
    async fn login_flow_being_confirmed_is_neither_confirmed_again_nor_dropped() {
        let e = env();
        let app = &e.app;
        let proto = ("x-forwarded-proto", "http");
        let alpha = e.state.registry.by_name("alpha").unwrap();
        let (_, _, body) = call(app, "POST", "/index.php/login/v2", &[A, proto], "").await;
        let path = grab(&body, "login")
            .strip_prefix("http://files.alpha.example")
            .unwrap()
            .to_owned();
        let (n, life) = alpha.flows().claimed_and_shortest_life();
        let life = life.unwrap();
        assert!(
            n == 0
                && life > std::time::Duration::from_secs(20 * 60 - 5)
                && life <= std::time::Duration::from_secs(20 * 60),
            "{life:?}"
        );
        assert_eq!(alpha.flows().claim_pending(), 1);
        let (session, csrf) = alice_session(&e).await;
        let c = [A, ("cookie", session.as_str())];
        assert_eq!(
            call(app, "POST", &path, &c, &format!("csrf={csrf}&password=pw-alice"))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert!(e.state.db.token_list(&alpha, "alice").unwrap().is_empty());
        for i in 0..crate::nc::MAX_FLOWS as u32 {
            let ip = format!("2001:db8:{i:x}::1");
            let (s, _, _) = call(
                app,
                "POST",
                "/index.php/login/v2",
                &[A, proto, ("x-real-ip", ip.as_str())],
                "",
            )
            .await;
            assert_eq!(s, StatusCode::OK, "flow {i}");
        }
        assert_eq!(alpha.flows().claimed_and_shortest_life().0, 1, "the claimed flow kept");
    }

    #[tokio::test]
    async fn login_flow_v2() {
        let e = env();
        let app = &e.app;
        let proto = ("x-forwarded-proto", "http");
        let ua = ("user-agent", "Mozilla/5.0 (Android) Nextcloud-android/35.0.2");
        // A first flow stays pending: confirming the one below must mark that one, not this decoy (a wrong match
        // would leave the confirmed flow polling 404 for ever).
        let (_, _, decoy_body) = call(app, "POST", "/index.php/login/v2", &[A, proto, ua], "").await;
        let decoy = grab(&decoy_body, "token");
        let (s, _, body) = call(app, "POST", "/index.php/login/v2", &[A, proto, ua], "").await;
        assert_eq!(s, StatusCode::OK);
        let (poll, login) = (grab(&body, "token"), grab(&body, "login"));
        assert_eq!(
            grab(&body, "endpoint"),
            "http://files.alpha.example/index.php/login/v2/poll"
        );
        let login_path = login.strip_prefix("http://files.alpha.example").unwrap().to_owned();
        let poll_body = format!("token={poll}");
        let alpha = e.state.registry.by_name("alpha").unwrap();
        let tokens_before = e.state.db.token_list(&alpha, "alice").unwrap().len();
        // Before confirmation: 404.
        assert_eq!(
            call(app, "POST", "/index.php/login/v2/poll", &[A], &poll_body).await.0,
            StatusCode::NOT_FOUND
        );
        // No session: the page sends the browser to the login (which carries single sign-on too), and the POST
        // creates nothing; the login return address is allowed by the same allowlist.
        let (s, h, _) = call(app, "GET", &login_path, &[A], "").await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(
            h["location"].to_str().unwrap(),
            format!("/login?next={login_path}"),
            "the flow page must send an anonymous browser to the login"
        );
        assert_eq!(call(app, "POST", &login_path, &[A], "").await.0, StatusCode::SEE_OTHER);
        assert_eq!(e.state.db.token_list(&alpha, "alice").unwrap().len(), tokens_before);
        // Other tenant: the flow token does not exist there.
        let b = ("host", "x.beta.example");
        assert_eq!(status(app, "GET", &login_path, &[b]).await, StatusCode::NOT_FOUND);
        // Signed in: the page says who asks (client label, address) and warns; the password is asked again (a phished
        // click with a live session is not enough).
        let (session, csrf) = alice_session(&e).await;
        let c = [A, ("cookie", session.as_str())];
        let (s, h, page_body) = call(app, "GET", &login_path, &c, "").await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        assert!(
            page_body.contains("Authorize this client")
                && page_body.contains(&format!("name=\"csrf\" value=\"{csrf}\""))
                && page_body.contains("name=\"password\"")
                && page_body.contains("Software: <strong>Nextcloud Android 35.0.2</strong>")
                && page_body.contains("Requested from the address: <strong>")
                && page_body.contains("whoever sent you this link would get access to all your files"),
            "{page_body}"
        );
        // Missing/wrong CSRF or another site: 403, nothing created (AUTH-01).
        for body in ["password=pw-alice", "csrf=wrong&password=pw-alice"] {
            assert_eq!(
                call(app, "POST", &login_path, &c, body).await.0,
                StatusCode::FORBIDDEN,
                "{body}"
            );
        }
        for hdr in [
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://evil.example"),
        ] {
            let h = [A, proto, ("cookie", session.as_str()), hdr];
            assert_eq!(
                call(app, "POST", &login_path, &h, &format!("csrf={csrf}&password=pw-alice"))
                    .await
                    .0,
                StatusCode::FORBIDDEN,
                "{hdr:?}"
            );
        }
        // Without the password, or a wrong one: nothing created, the page again.
        for body in [
            format!("csrf={csrf}"),
            format!("csrf={csrf}&password="),
            format!("csrf={csrf}&password=faux"),
        ] {
            let (s, _, p) = call(app, "POST", &login_path, &c, &body).await;
            assert!(
                s == StatusCode::UNAUTHORIZED && p.contains("Wrong password or code"),
                "{body}"
            );
        }
        assert_eq!(e.state.db.token_list(&alpha, "alice").unwrap().len(), tokens_before);
        let good = call(app, "POST", &login_path, &c, &format!("csrf={csrf}&password=pw-alice"))
            .await
            .0;
        assert_eq!(good, StatusCode::OK);
        // Poll on the other tenant: 404; on the right one: 200 only once.
        assert_eq!(
            call(app, "POST", "/index.php/login/v2/poll", &[b], &poll_body).await.0,
            StatusCode::NOT_FOUND
        );
        let (s, _, body) = call(app, "POST", "/index.php/login/v2/poll", &[A, proto], &poll_body).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("\"server\":\"http://files.alpha.example\"") && body.contains("\"loginName\":\"alice\""));
        let pw = body
            .split("\"appPassword\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert_eq!(
            call(app, "POST", "/index.php/login/v2/poll", &[A], &poll_body).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(status(app, "GET", &login_path, &[A]).await, StatusCode::NOT_FOUND); // single use
        // The app password opens OCS and WebDAV; the human password does not (§2).
        let ok = basic("alice", pw);
        let user = "/ocs/v1.php/cloud/user?format=json";
        assert_eq!(
            status(app, "GET", user, &[A, ("authorization", &ok)]).await,
            StatusCode::OK
        );
        let human = basic("alice", "pw-alice");
        assert_eq!(
            status(app, "GET", user, &[A, ("authorization", &human)]).await,
            StatusCode::UNAUTHORIZED
        );
        // The decoy flow was not marked by that confirmation: it still polls 404.
        assert_eq!(
            call(
                app,
                "POST",
                "/index.php/login/v2/poll",
                &[A, proto],
                &format!("token={decoy}")
            )
            .await
            .0,
            StatusCode::NOT_FOUND,
            "the wrong flow was marked by the confirmation"
        );
        // Named after the client that opened the flow (not the browser), last use recorded.
        let tokens = e.state.db.token_list(&alpha, "alice").unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].label, "Nextcloud Android 35.0.2");
        assert!(tokens[0].last_used_at.is_some());
    }

    #[tokio::test]
    async fn webdav_read_only() {
        let e = env();
        let app = &e.app;
        let alpha = e.state.registry.by_name("alpha").unwrap();
        let root = alpha.data_root().open_subdir(&SafePath::new("alice").unwrap()).unwrap();
        std::fs::create_dir_all(e.a_root.path().join("alice/Docs/sous dossier")).unwrap();
        root.atomic_write(&SafePath::new("Docs/a b é.txt").unwrap(), &mut &b"0123456789"[..])
            .unwrap();
        let auth = basic("alice", &token(&e, "alpha"));
        let h = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let props = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getetag/><oc:fileid/><oc:size/><d:resourcetype/><x:nope xmlns:x="urn:x"/></d:prop></d:propfind>"#;
        let (s, _, body) = call(app, "PROPFIND", "/remote.php/dav/files/alice/", &h, props).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("<d:href>/remote.php/dav/files/alice/</d:href>"));
        assert!(body.contains("<d:href>/remote.php/dav/files/alice/Docs/</d:href>"));
        assert!(!body.contains(".beastbox-tmp") && !body.contains(".trash"));
        assert!(body.contains("<x:nope xmlns:x=\"urn:x\"/>") && body.contains("404 Not Found"));
        let (_, _, body) = call(app, "PROPFIND", "/remote.php/dav/files/alice/Docs", &h, "").await;
        assert!(
            body.contains("/remote.php/dav/files/alice/Docs/a%20b%20%C3%A9.txt</d:href>"),
            "{body}"
        );
        assert!(body.contains("/remote.php/dav/files/alice/Docs/sous%20dossier/</d:href>"));
        // Same tree through the old root.
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/webdav/Docs/", &h).await,
            StatusCode::MULTI_STATUS
        );
        // GET and Range.
        let f = "/remote.php/dav/files/alice/Docs/a%20b%20%C3%A9.txt";
        let (s, hd, body) = call(app, "GET", f, &h, "").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "0123456789"));
        assert_eq!(hd["content-security-policy"], "sandbox");
        let r = [A, ("authorization", auth.as_str()), ("range", "bytes=2-4")];
        let (s, hd, body) = call(app, "GET", f, &r, "").await;
        assert_eq!((s, body.as_str()), (StatusCode::PARTIAL_CONTENT, "234"));
        assert_eq!(hd["content-range"], "bytes 2-4/10");
        let r = [A, ("authorization", auth.as_str()), ("range", "bytes=50-")];
        assert_eq!(status(app, "GET", f, &r).await, StatusCode::RANGE_NOT_SATISFIABLE);
        let (s, hd, body) = call(app, "HEAD", f, &h, "").await;
        assert_eq!(
            (s, body.as_str(), hd["content-length"].to_str().unwrap()),
            (StatusCode::OK, "", "10")
        );
        // HEAD on a folder (root or not): 200 like Nextcloud; GET on a folder: 405.
        assert_eq!(
            status(app, "HEAD", "/remote.php/dav/files/alice/", &h).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "HEAD", "/remote.php/dav/files/alice/Docs/", &h).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/Docs/", &h).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            status(app, "HEAD", "/remote.php/dav/files/alice/missing/", &h).await,
            StatusCode::NOT_FOUND
        );
        // Refused: Depth infinity, write (J1), traversal, reserved names, other user, no auth.
        let inf = [A, ("authorization", auth.as_str()), ("depth", "infinity")];
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/dav/files/alice/", &inf).await,
            StatusCode::FORBIDDEN
        );
        for p in [
            "/remote.php/dav/files/alice/..%2f..%2fetc/passwd",
            "/remote.php/dav/files/alice/%2e%2e/bob",
            "/remote.php/dav/files/alice/.beastbox-tmp/",
            "/remote.php/dav/files/alice/.trash",
            "/remote.php/dav/files/bob/",
            "/remote.php/dav/files/alice/Docs/missing",
        ] {
            assert_eq!(status(app, "PROPFIND", p, &h).await, StatusCode::NOT_FOUND, "{p}");
        }
        let noauth = [A, ("depth", "1")];
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/dav/files/alice/", &noauth).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/dav/files/", &noauth).await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// Folder of 2,000 entries: response produced in several chunks, no entry lost or duplicated.
    #[tokio::test]
    async fn propfind_large_dir_streams() {
        let e = env();
        let dir = e.a_root.path().join("alice/big");
        std::fs::create_dir(&dir).unwrap();
        for i in 0..2000 {
            std::fs::write(dir.join(format!("fichier-{i:05}.txt")), b"x").unwrap();
        }
        let auth = basic("alice", &token(&e, "alpha"));
        let h = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let (s, _, body) = call(&e.app, "PROPFIND", "/remote.php/dav/files/alice/big/", &h, "").await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.len() > 2 * 64 * 1024);
        assert_eq!(body.matches("<d:response>").count(), 2001);
        assert!(body.contains("fichier-01999.txt") && body.ends_with("</d:multistatus>"));
    }

    /// §2: after 10 failures from an IP, its wrong passwords get 429; a valid password from the same IP
    /// goes through (a device with a revoked token does not cut off the others); another IP (X-Real-IP) is unaffected.
    #[tokio::test]
    async fn auth_failures_are_rate_limited() {
        let e = env();
        let bad = basic("alice", "mauvais");
        let good = basic("alice", &token(&e, "alpha"));
        let from = |ip: &'static str, auth: &str| {
            [A, ("authorization", auth), ("depth", "0"), ("x-real-ip", ip)].map(|(k, v)| (k, v.to_owned()))
        };
        let call_as = |hs: [(&'static str, String); 4]| {
            let app = e.app.clone();
            async move {
                let v: Vec<(&str, &str)> = hs.iter().map(|(k, v)| (*k, v.as_str())).collect();
                status(&app, "PROPFIND", "/remote.php/dav/files/alice/", &v).await
            }
        };
        for _ in 0..10 {
            assert_eq!(call_as(from("192.0.2.7", &bad)).await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(call_as(from("192.0.2.7", &bad)).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(call_as(from("192.0.2.7", &good)).await, StatusCode::MULTI_STATUS);
        assert_eq!(call_as(from("192.0.2.7", &bad)).await, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(call_as(from("192.0.2.8", &good)).await, StatusCode::MULTI_STATUS);
        assert_eq!(call_as(from("192.0.2.8", &bad)).await, StatusCode::UNAUTHORIZED);
        // The login form (human password, guessable) stays blocked for this IP, before argon2.
        let (s, _, body) = call(
            &e.app,
            "POST",
            "/index.php/login/v2",
            &[A, ("x-forwarded-proto", "http")],
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let login = body
            .split("/index.php/login/v2/flow/")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        // The Login Flow asks nothing itself: it sends the browser to the login, where the limit applies.
        let (s, h, _) = call(
            &e.app,
            "GET",
            &format!("/index.php/login/v2/flow/{login}"),
            &[A, ("x-real-ip", "192.0.2.7")],
            "",
        )
        .await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        assert_eq!(
            h["location"].to_str().unwrap(),
            format!("/login?next=/index.php/login/v2/flow/{login}")
        );
    }

    /// Isolation (§4.1): a token of one tenant is worthless on the other, even for a same-named user.
    #[tokio::test]
    async fn cross_tenant_token_refused() {
        let e = env();
        let auth = basic("alice", &token(&e, "alpha"));
        let b = [
            ("host", "x.beta.example"),
            ("authorization", auth.as_str()),
            ("depth", "0"),
        ];
        assert_eq!(
            status(&e.app, "PROPFIND", "/remote.php/dav/files/alice/", &b).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(&e.app, "GET", "/ocs/v2.php/cloud/user", &b).await,
            StatusCode::UNAUTHORIZED
        );
        let a = [A, ("authorization", auth.as_str()), ("depth", "0")];
        assert_eq!(
            status(&e.app, "PROPFIND", "/remote.php/dav/files/alice/", &a).await,
            StatusCode::MULTI_STATUS
        );
    }

    #[tokio::test]
    async fn ocs_endpoints() {
        let e = env();
        let (s, _, body) = call(&e.app, "GET", "/ocs/v1.php/cloud/capabilities?format=json", &[A], "").await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("\"statuscode\":100") && body.contains("\"chunking\":\"1.0\""));
        assert!(body.contains("\"major\":35") && body.contains("\"string\":\"35.0.0\""));
        let notif = "/ocs/v2.php/apps/notifications/api/v2/notifications";
        let (s, _, body) = call(&e.app, "GET", notif, &[A], "").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(body.contains("\"statuscode\":998"));
        assert_eq!(
            status(&e.app, "GET", "/index.php/204", &[A]).await,
            StatusCode::NO_CONTENT
        );
    }

    /// Real accept loop (TCP): unlisted peer closed, connection limit, too-slow headers cut.
    #[tokio::test]
    async fn accept_loop_limits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (e, private_with_app) = env_with_metrics(Settings::default());
        let metrics = e.state.metrics.clone();
        let start = |router: Router, trusted: Vec<IpAddr>, max: usize, m: Option<Arc<Metrics>>| async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let stop = std::future::pending::<()>();
            tokio::spawn(serve(l, trusted, max, Duration::from_millis(500), router, stop, m));
            addr
        };
        let req = b"GET /status.php HTTP/1.1\r\nHost: files.alpha.example\r\nConnection: close\r\n\r\n";
        let read_all = |mut c: tokio::net::TcpStream| async move {
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), c.read_to_end(&mut out)).await;
            String::from_utf8_lossy(&out).into_owned()
        };
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        // Trusted peer: normal response.
        let addr = start(e.app.clone(), vec![local], 4, metrics.clone()).await;
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(req).await.unwrap();
        assert!(read_all(c).await.starts_with("HTTP/1.1 200"));
        // Headers never finished: connection cut after the timeout (no 200 response).
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /status.php HTTP/1.1\r\nHost: files.alpha.example\r\n")
            .await
            .unwrap();
        let t = std::time::Instant::now();
        let got = read_all(slow).await;
        assert!(t.elapsed() < Duration::from_secs(2) && !got.contains("200"), "{got:?}");
        // Unlisted peer: closed without a response.
        let addr = start(e.app.clone(), vec!["192.0.2.2".parse().unwrap()], 4, metrics.clone()).await;
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = c.write_all(req).await;
        assert_eq!(read_all(c).await, "");
        // Connection limit: the second one, while the first is open, is closed without a response.
        let addr = start(e.app.clone(), vec![local], 1, metrics.clone()).await;
        let _first = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = second.write_all(req).await;
        assert_eq!(read_all(second).await, "");
        let (_, _, body) = call(&private_with_app, "GET", "/metrics", &[], "").await;
        for sample in [
            "beastbox_connection_refusals_total{reason=\"peer_not_allowed\"} 1",
            "beastbox_connection_refusals_total{reason=\"connection_limit\"} 1",
            "beastbox_connection_refusals_total{reason=\"header_timeout\"} 1",
        ] {
            assert!(body.lines().any(|line| line == sample), "{sample}\n{body}");
        }
        let private = crate::metrics::router(Arc::new(Metrics::new(std::time::Instant::now())), None);
        let request = b"GET /metrics HTTP/1.1\r\nHost: files.beta.example\r\nConnection: close\r\n\r\n";
        for (peers, allowed) in [(vec![local], true), (vec!["192.0.2.2".parse().unwrap()], false)] {
            let addr = start(private.clone(), peers, 4, None).await;
            let mut connection = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = connection.write_all(request).await;
            let response = read_all(connection).await;
            if allowed {
                assert!(response.starts_with("HTTP/1.1 200"));
                assert!(response.contains("beastbox_process_uptime_seconds "));
            } else {
                assert!(response.is_empty());
            }
        }
    }

    pub(crate) async fn send(
        app: &Router,
        method: &str,
        path: &str,
        hs: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap) {
        let mut b = axum::http::Request::builder().method(method).uri(path);
        for (k, v) in hs {
            b = b.header(*k, *v);
        }
        let res = app
            .clone()
            .oneshot(b.body(Body::from(body.to_vec())).unwrap())
            .await
            .unwrap();
        (res.status(), res.headers().clone())
    }

    fn root_etag(body: &str) -> String {
        body.split("<d:getetag>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_owned()
    }

    /// J2: PUT (creation, replacement, If-Match, OC-Checksum, X-OC-Mtime, quota), MKCOL, MOVE, COPY, DELETE,
    /// ETag propagation up to the root, trash.
    #[tokio::test]
    async fn webdav_writes() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let a = [A, ("authorization", auth.as_str())];
        let d0 = [A, ("authorization", auth.as_str()), ("depth", "0")];
        let disk = e.a_root.path().join("alice");
        let f = "/remote.php/dav/files/alice";
        let etag0 = root_etag(&call(app, "PROPFIND", &format!("{f}/"), &d0, "").await.2);

        assert_eq!(
            send(app, "MKCOL", &format!("{f}/Docs"), &a, b"").await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            send(app, "MKCOL", &format!("{f}/Docs"), &a, b"").await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            send(app, "MKCOL", &format!("{f}/nope/x"), &a, b"").await.0,
            StatusCode::CONFLICT
        );
        let etag1 = root_etag(&call(app, "PROPFIND", &format!("{f}/"), &d0, "").await.2);
        assert_ne!(etag0, etag1, "MKCOL must renew the root's ETag");

        // PUT: creation (201), identity, client time, sum checked.
        let sha = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"; // sha1("hello")
        let ck = format!("SHA1:{sha}");
        let put_h = [
            A,
            ("authorization", auth.as_str()),
            ("x-oc-mtime", "1600000000"),
            ("oc-checksum", ck.as_str()),
        ];
        let (s, h) = send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &put_h, b"hello").await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(h["x-oc-mtime"], "accepted");
        let fileid = h["oc-fileid"].to_str().unwrap().to_owned();
        let etag_a = h["etag"].to_str().unwrap().to_owned();
        assert_eq!(std::fs::read(disk.join("Docs/a b.txt")).unwrap(), b"hello");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(disk.join("Docs/a b.txt")).unwrap().mtime(),
            1_600_000_000
        );
        let (_, _, body) = call(app, "PROPFIND", &format!("{f}/Docs/a%20b.txt"), &d0,
            r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:checksums/><oc:permissions/></d:prop></d:propfind>"#).await;
        assert!(
            body.contains(&format!("SHA1:{sha}")) && body.contains("RGDNVW"),
            "{body}"
        );
        let etag2 = root_etag(&call(app, "PROPFIND", &format!("{f}/"), &d0, "").await.2);
        assert_ne!(etag1, etag2);
        // Wrong sum: 400, content intact.
        let bad = [A, ("authorization", auth.as_str()), ("oc-checksum", "SHA1:0000")];
        assert_eq!(
            send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &bad, b"corrupted")
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(std::fs::read(disk.join("Docs/a b.txt")).unwrap(), b"hello");
        // Stale If-Match: 412; correct: 204, same identity.
        let stale = [A, ("authorization", auth.as_str()), ("if-match", "\"perime\"")];
        assert_eq!(
            send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &stale, b"v2").await.0,
            StatusCode::PRECONDITION_FAILED
        );
        let fresh = [A, ("authorization", auth.as_str()), ("if-match", etag_a.as_str())];
        let (s, h) = send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &fresh, b"v2").await;
        assert_eq!(
            (s, h["oc-fileid"].to_str().unwrap()),
            (StatusCode::NO_CONTENT, fileid.as_str())
        );
        let none = [A, ("authorization", auth.as_str()), ("if-none-match", "*")];
        assert_eq!(
            send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &none, b"v3").await.0,
            StatusCode::PRECONDITION_FAILED
        );
        // Parent missing: 409; root: 405; reserved name: 404; announced quota too large: 507.
        assert_eq!(
            send(app, "PUT", &format!("{f}/nope/x"), &a, b"x").await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            send(app, "PUT", &format!("{f}/"), &a, b"x").await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            send(app, "PUT", &format!("{f}/.trash/x"), &a, b"x").await.0,
            StatusCode::NOT_FOUND
        );
        let huge = [
            A,
            ("authorization", auth.as_str()),
            ("oc-total-length", "999999999999999999"),
        ];
        assert_eq!(
            send(app, "PUT", &format!("{f}/big"), &huge, b"x").await.0,
            StatusCode::INSUFFICIENT_STORAGE
        );
        assert!(!disk.join("big").exists());

        // MOVE: identity kept; Overwrite: F → 412; into itself → 409; other host → 502.
        let dest = |p: &str| format!("http://files.alpha.example{f}/{p}");
        let mv = |m: &'static str, src: &str, to: String, extra: Option<(&'static str, &'static str)>| {
            let (app, auth, src) = (app.clone(), auth.clone(), format!("{f}/{src}"));
            async move {
                let mut h = vec![A, ("authorization", auth.as_str()), ("destination", to.as_str())];
                h.extend(extra);
                send(&app, m, &src, &h, b"").await.0
            }
        };
        assert_eq!(
            mv("MOVE", "Docs/a%20b.txt", dest("Docs/renomm%C3%A9.txt"), None).await,
            StatusCode::CREATED
        );
        // Destination in raw UTF-8 (not encoded): accepted.
        let raw = "http://files.alpha.example/remote.php/dav/files/alice/Docs/brut é.txt";
        let mut req = axum::http::Request::builder()
            .method("COPY")
            .uri(format!("{f}/Docs/renomm%C3%A9.txt"))
            .header("host", "files.alpha.example")
            .header("authorization", auth.as_str())
            .body(Body::empty())
            .unwrap();
        req.headers_mut()
            .insert("destination", HeaderValue::from_bytes(raw.as_bytes()).unwrap());
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::CREATED);
        assert!(disk.join("Docs/brut é.txt").exists());
        assert!(disk.join("Docs/renommé.txt").exists() && !disk.join("Docs/a b.txt").exists());
        let (_, h) = send(app, "PUT", &format!("{f}/Docs/renomm%C3%A9.txt"), &a, b"v4").await;
        assert_eq!(h["oc-fileid"].to_str().unwrap(), fileid);
        send(app, "PUT", &format!("{f}/Docs/other.txt"), &a, b"other").await;
        let no_overwrite = Some(("overwrite", "F"));
        assert_eq!(
            mv("MOVE", "Docs/renomm%C3%A9.txt", dest("Docs/other.txt"), no_overwrite).await,
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(mv("MOVE", "Docs", dest("Docs/sub"), None).await, StatusCode::CONFLICT);
        assert_eq!(
            mv("MOVE", "Docs/other.txt", "http://evil.example/x".into(), None).await,
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            mv("MOVE", "Docs/other.txt", dest(".trash/x"), None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(mv("MOVE", "ghost", dest("x"), None).await, StatusCode::NOT_FOUND);
        // Overwrite by MOVE: 204, the old destination goes to the trash.
        assert_eq!(
            mv("MOVE", "Docs/renomm%C3%A9.txt", dest("Docs/other.txt"), None).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(std::fs::read(disk.join("Docs/other.txt")).unwrap(), b"v4");
        // COPY: new identity.
        assert_eq!(mv("COPY", "Docs", dest("Copie"), None).await, StatusCode::CREATED);
        assert_eq!(std::fs::read(disk.join("Copie/other.txt")).unwrap(), b"v4");

        // DELETE: a stale If-Match refuses the deletion; without a precondition it goes to the trash.
        let stale = [A, ("authorization", auth.as_str()), ("if-match", "\"00\"")];
        assert_eq!(
            send(app, "DELETE", &format!("{f}/Docs"), &stale, b"").await.0,
            StatusCode::PRECONDITION_FAILED
        );
        assert!(disk.join("Docs").exists());
        assert_eq!(
            send(app, "DELETE", &format!("{f}/Docs"), &a, b"").await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(app, "DELETE", &format!("{f}/Docs"), &a, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(app, "DELETE", &format!("{f}/"), &a, b"").await.0,
            StatusCode::FORBIDDEN
        );
        assert!(!disk.join("Docs").exists());
        let in_trash = std::fs::read_dir(disk.join(".trash"))
            .unwrap()
            .any(|s| s.unwrap().path().join("Docs/other.txt").exists());
        assert!(in_trash);
        assert_eq!(std::fs::read_dir(disk.join(".beastbox-tmp")).unwrap().count(), 0);
    }

    /// SEARCH body as the Android app sends it (`NcSearchMethod`): wanted properties, scope, clause, limit.
    fn search_body(scope: &str, clause: &str, limit: usize) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><d:searchrequest xmlns:d="DAV:" xmlns:oc="http://nextcloud.com/ns"><d:basicsearch><d:select><d:prop><d:displayname/><d:getcontenttype/><d:resourcetype/><d:getetag/><oc:fileid xmlns:oc="http://owncloud.org/ns"/><oc:favorite xmlns:oc="http://owncloud.org/ns"/></d:prop></d:select><d:from><d:scope><d:href>{scope}</d:href><d:depth>infinity</d:depth></d:scope></d:from><d:where>{clause}</d:where><d:orderby/><d:limit><d:nresults>{limit}</d:nresults></d:limit></d:basicsearch></d:searchrequest>"#
        )
    }

    /// The clients' WebDAV search (Favorites, Recent, Photos tabs and the Android app's search): `OPTIONS` announces
    /// `SEARCH`, each query returns the right items, another user's or tenant's space is never read.
    #[tokio::test]
    async fn dav_search_for_clients() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let a = [A, ("authorization", auth.as_str())];
        let f = "/remote.php/dav/files/alice";

        // Unauthenticated: 401; OPTIONS announces SEARCH (otherwise the app gives up).
        assert_eq!(
            status(app, "OPTIONS", "/remote.php/dav", &[A]).await,
            StatusCode::UNAUTHORIZED
        );
        let (s, h, _) = call(app, "OPTIONS", "/remote.php/dav", &a, "").await;
        assert_eq!(s, StatusCode::OK);
        assert!(h["allow"].to_str().unwrap().split(", ").any(|m| m == "SEARCH"));
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/dav/", &a).await,
            StatusCode::NOT_FOUND
        );

        for p in ["Photos", "Docs"] {
            send(app, "MKCOL", &format!("{f}/{p}"), &a, b"").await;
        }
        for p in [
            "Photos/plage.jpg",
            "Photos/film.mp4",
            "Docs/facture-mars.pdf",
            "Docs/notes.txt",
        ] {
            assert_eq!(
                send(app, "PUT", &format!("{f}/{p}"), &a, b"x").await.0,
                StatusCode::CREATED
            );
        }
        let root = crate::fs::Root::open_dir(&e.a_root.path().join("alice")).unwrap();
        root.set_favorite(Some(&SafePath::new("Docs/notes.txt").unwrap()), true)
            .unwrap();
        let hrefs = |b: &str| -> Vec<String> {
            let mut v: Vec<String> = b
                .split("<d:href>")
                .skip(1)
                .map(|x| {
                    x.split('<')
                        .next()
                        .unwrap()
                        .trim_start_matches(&format!("{f}/"))
                        .to_owned()
                })
                .collect();
            v.sort();
            v
        };
        let search = |clause: &str, limit: usize| search_body("/files/alice", clause, limit);
        let run = |body: String| async move { call(app, "SEARCH", "/remote.php/dav", &a, &body).await };

        // Favorites.
        let fav = r#"<d:eq><d:prop><oc:favorite xmlns:oc="http://owncloud.org/ns"/></d:prop><d:literal>yes</d:literal></d:eq>"#;
        let (s, _, body) = run(search(fav, 100)).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert_eq!(hrefs(&body), ["Docs/notes.txt"]);
        assert!(
            body.contains("<oc:favorite>1</oc:favorite>")
                && body.contains("<d:getcontenttype>text/plain</d:getcontenttype>")
        );
        assert!(body.contains("<oc:fileid>") && body.contains("<d:getetag>"));

        // Recent (last 7 days), limit respected.
        let week = r#"<d:gt><d:prop><d:getlastmodified/></d:prop><d:literal>2000-01-01T00:00:00Z</d:literal></d:gt>"#;
        // Files only: a folder changes date as soon as something is written in it.
        let (_, _, body) = run(search(week, 100)).await;
        assert_eq!(
            hrefs(&body),
            [
                "Docs/facture-mars.pdf",
                "Docs/notes.txt",
                "Photos/film.mp4",
                "Photos/plage.jpg"
            ]
        );
        let (_, _, body) = run(search(week, 2)).await;
        assert_eq!(body.matches("<d:response>").count(), 2);
        let future = week.replace("2000-01-01", "2999-01-01");
        assert_eq!(run(search(&future, 100)).await.2.matches("<d:response>").count(), 0);

        // Photos (images and videos, never a folder), with their real type.
        let gallery = r#"<d:or><d:like><d:prop><d:getcontenttype/></d:prop><d:literal>image/%</d:literal></d:like><d:like><d:prop><d:getcontenttype/></d:prop><d:literal>video/%</d:literal></d:like></d:or>"#;
        let (_, _, body) = run(search(gallery, 100)).await;
        assert_eq!(hrefs(&body), ["Photos/film.mp4", "Photos/plage.jpg"]);
        assert!(body.contains("<d:getcontenttype>image/jpeg</d:getcontenttype>"));

        // By name.
        let name = r#"<d:like><d:prop><d:displayname/></d:prop><d:literal>%FACTURE%</d:literal></d:like>"#;
        assert_eq!(hrefs(&run(search(name, 100)).await.2), ["Docs/facture-mars.pdf"]);

        // Another user's scope, unknown criterion: empty list, never the whole space.
        let (s, _, body) = call(
            app,
            "SEARCH",
            "/remote.php/dav",
            &a,
            &search_body("/files/bob", fav, 100),
        )
        .await;
        assert_eq!((s, body.matches("<d:response>").count()), (StatusCode::MULTI_STATUS, 0));
        let other =
            r#"<d:eq><d:prop><oc:fileid xmlns:oc="http://owncloud.org/ns"/></d:prop><d:literal>1</d:literal></d:eq>"#;
        assert_eq!(run(search(other, 100)).await.2.matches("<d:response>").count(), 0);

        // Other tenant: its alice does not see this one's files.
        let b_auth = basic("alice", &token(&e, "beta"));
        let b = [("host", "x.beta.example"), ("authorization", b_auth.as_str())];
        let (s, _, body) = call(app, "SEARCH", "/remote.php/dav", &b, &search(week, 100)).await;
        assert_eq!((s, body.matches("<d:response>").count()), (StatusCode::MULTI_STATUS, 0));
        // A tenant's token is worthless in the other.
        let cross = [("host", "x.beta.example"), ("authorization", auth.as_str())];
        assert_eq!(
            status(app, "SEARCH", "/remote.php/dav", &cross).await,
            StatusCode::UNAUTHORIZED
        );

        // Images alone, videos alone (the app's two filters), each never the other nor a folder.
        let only =
            |t: &str| format!(r#"<d:like><d:prop><d:getcontenttype/></d:prop><d:literal>{t}/%</d:literal></d:like>"#);
        assert_eq!(hrefs(&run(search(&only("image"), 100)).await.2), ["Photos/plage.jpg"]);
        assert_eq!(hrefs(&run(search(&only("video"), 100)).await.2), ["Photos/film.mp4"]);
        // Before a date (lt, lte), as Unix seconds or a date; nothing before 2000.
        for (op, date) in [
            ("lt", "2999-01-01T00:00:00Z"),
            ("lte", "32503680000"),
            ("lt", "2000-01-01T00:00:00Z"),
        ] {
            let c = format!(r#"<d:{op}><d:prop><d:getlastmodified/></d:prop><d:literal>{date}</d:literal></d:{op}>"#);
            let n = run(search(&c, 100)).await.2.matches("<d:response>").count();
            assert_eq!(n, if date.starts_with("2000") { 0 } else { 4 }, "{op} {date}");
        }
        let bad_date = r#"<d:lt><d:prop><d:getlastmodified/></d:prop><d:literal>2999-13-01</d:literal></d:lt>"#;
        assert_eq!(run(search(bad_date, 100)).await.0, StatusCode::BAD_REQUEST);
        // Entities in a literal: named and numeric, resolved before matching.
        send(app, "PUT", &format!("{f}/Docs/r&d.txt"), &a, b"x").await;
        let ent = r#"<d:like><d:prop><d:displayname/></d:prop><d:literal>%r&amp;&#x64;%</d:literal></d:like>"#;
        assert_eq!(hrefs(&run(search(ent, 100)).await.2), ["Docs/r%26d.txt"]);
        // Folders only (is-collection), and every property when the select is empty.
        let dirs = r#"<d:is-collection/>"#;
        assert_eq!(hrefs(&run(search(dirs, 100)).await.2), ["Docs/", "Photos/"]);
        let all = search(fav, 100).replace(
            r#"<d:select><d:prop><d:displayname/><d:getcontenttype/><d:resourcetype/><d:getetag/><oc:fileid xmlns:oc="http://owncloud.org/ns"/><oc:favorite xmlns:oc="http://owncloud.org/ns"/></d:prop></d:select>"#,
            "<d:select><d:allprop/></d:select>",
        );
        let body = run(all).await.2;
        assert!(
            body.contains("<d:getcontentlength>") && body.contains("<d:getlastmodified>"), // DAV allprop set
            "{body}"
        );
        let preview = search(fav, 100).replace(
            "<d:displayname/>",
            r#"<nc:has-preview xmlns:nc="http://nextcloud.org/ns"/>"#,
        );
        assert!(run(preview).await.2.contains("has-preview>false<"));

        // Malformed: 400; oversized body: 413.
        assert_eq!(
            run("<d:searchrequest xmlns:d=\"DAV:\">".into()).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(run("x".repeat(70 * 1024)).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// `core/preview`: a thumbnail computed from a JPEG found by `fileId`, upright, announced by `nc:has-preview`;
    /// 404 otherwise, never another user's or tenant's file.
    /// Links from the clients (OCS `files_sharing`): create, list, change, revoke; the same links as the web page.
    #[tokio::test]
    async fn client_share_links() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        // JSON, as the desktop client asks; the Android app's XML is checked below.
        let json = ("accept", "application/json");
        let a = [A, ("authorization", auth.as_str()), json];
        let form = [
            A,
            ("authorization", auth.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
            json,
        ];
        let f = "/remote.php/dav/files/alice";
        let api = "/ocs/v2.php/apps/files_sharing/api/v1/shares";
        let field = |body: &str, k: &str| {
            let rest = body.split(&format!("\"{k}\":")).nth(1).unwrap();
            rest.split([',', '}']).next().unwrap().trim_matches('"').to_owned()
        };
        send(app, "MKCOL", &format!("{f}/Docs"), &a, b"").await;
        send(app, "PUT", &format!("{f}/Docs/a%20b.txt"), &a, b"hello").await;
        let (_, _, caps) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &a, "").await;
        assert!(caps.contains(r#""files_sharing":{"api_enabled":true"#));

        // Creation: read-only link on a file, usable at once.
        let (s, _, body) = call(
            app,
            "POST",
            api,
            &form,
            "path=%2FDocs%2Fa+b.txt&shareType=3&permissions=1",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        let (id, tok) = (field(&body, "id"), field(&body, "token"));
        assert_eq!(field(&body, "url"), format!("https://files.alpha.example/s/{tok}"));
        assert_eq!(field(&body, "path"), "/Docs/a b.txt");
        assert_eq!(
            (field(&body, "item_type").as_str(), field(&body, "share_with").as_str()),
            ("file", "null")
        );
        assert_eq!(status(app, "GET", &format!("/s/{tok}/dl"), &[A]).await, StatusCode::OK);

        // The Android app asks without a format: XML, as Nextcloud answers by default.
        // Android reads the identifier as a 32-bit integer: a larger one made it reject the whole list.
        assert!(id.parse::<i32>().is_ok_and(|n| n >= 0), "{id}");
        let android = [A, ("authorization", auth.as_str()), ("ocs-apirequest", "true")];
        let (s, h, x) = call(app, "GET", &format!("{api}?include_tags=true"), &android, "").await;
        assert!(s == StatusCode::OK && h[header::CONTENT_TYPE].to_str().unwrap().starts_with("application/xml"));
        assert!(
            x.starts_with("<?xml") && x.contains("<statuscode>200</statuscode>"),
            "{x}"
        );
        assert!(
            x.contains(&format!("<element><id>{id}</id><share_type>3</share_type>")),
            "{x}"
        );
        assert!(
            x.contains(&format!("<token>{tok}</token>"))
                && x.contains("<path>/Docs/a b.txt</path>")
                && x.contains("<expiration/>")
        );
        let (_, _, x) = call(app, "GET", &format!("{api}?path=/nope&format=xml"), &a, "").await;
        assert!(x.contains("<data/>"), "{x}");

        // Listing: by path, the folder's children, all; nothing elsewhere nor "shared with me".
        for q in [
            "?path=%2FDocs%2Fa%20b.txt&reshares=true&subfiles=false",
            "?path=/Docs/&subfiles=true",
            "?include_tags=true",
        ] {
            let (_, _, b) = call(app, "GET", &format!("{api}{q}"), &a, "").await;
            assert!(b.contains(&tok), "{q}: {b}");
        }
        for q in ["?path=/Docs", "?shared_with_me=true", "?path=/nope"] {
            let (_, _, b) = call(app, "GET", &format!("{api}{q}"), &a, "").await;
            assert!(!b.contains(&tok), "{q}: {b}");
        }

        // Refused: other kinds of share, other permissions, drop or upload on a file, short password; v1 envelope.
        for (b, why) in [
            ("path=/Docs&shareType=0&shareWith=bob", "user share"),
            ("path=/Docs&shareType=3&permissions=2", "neither read nor create"),
            ("path=/Docs/a+b.txt&shareType=3&permissions=4", "drop on a file"),
            ("path=/Docs&shareType=3&label=a%0Ab", "control character in the label"),
            ("path=/Docs&shareType=3&password=court", "short password"),
            ("path=/Docs&shareType=3&expireDate=2001-01-01", "past expiry"),
        ] {
            assert_eq!(
                call(app, "POST", api, &form, b).await.0,
                StatusCode::BAD_REQUEST,
                "{why}"
            );
        }
        // A file's "editing" (3) and "upload" on a file: read only, never refused (the desktop client would stay stuck).
        for b in [
            "path=/Docs/a+b.txt&shareType=3&permissions=3",
            "path=/Docs/a+b.txt&shareType=3&permissions=15",
        ] {
            let (s, _, r) = call(app, "POST", api, &form, b).await;
            assert!(s == StatusCode::OK && field(&r, "permissions") == "1", "{b}: {r}");
            assert_eq!(
                call(app, "DELETE", &format!("{api}/{}", field(&r, "id")), &a, "")
                    .await
                    .0,
                StatusCode::OK
            );
        }
        let v1 = "/ocs/v1.php/apps/files_sharing/api/v1/shares";
        let (s, _, b) = call(app, "POST", v1, &form, "path=/Docs&shareType=3&permissions=4").await;
        assert!(s == StatusCode::OK && b.contains(r#""statuscode":100"#), "{b}");
        assert_eq!(
            (field(&b, "item_type").as_str(), field(&b, "permissions").as_str()),
            ("folder", "4")
        );

        // Changes: password (the address stays, the guest is asked for it), expiry, then removed.
        let one = format!("{api}/{id}");
        assert_eq!(
            call(app, "PUT", &one, &form, "password=court").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(app, "PUT", &one, &form, "permissions=4").await.0,
            StatusCode::BAD_REQUEST
        );
        let (s, _, b) = call(app, "PUT", &one, &form, "password=secret-du-lien").await;
        assert!(s == StatusCode::OK && field(&b, "token") == tok && field(&b, "share_with") == "***redacted***");
        assert!(!b.contains("argon2"));
        assert_ne!(status(app, "GET", &format!("/s/{tok}/dl"), &[A]).await, StatusCode::OK);
        let (_, _, b) = call(app, "PUT", &one, &form, "expireDate=2099-01-31").await;
        assert_eq!(field(&b, "expiration"), "2099-01-31 00:00:00");
        let (_, _, b) = call(app, "PUT", &one, &form, "password=&expireDate=").await;
        assert_eq!(
            (field(&b, "share_with").as_str(), field(&b, "expiration").as_str()),
            ("null", "null")
        );
        assert_eq!(status(app, "GET", &format!("/s/{tok}/dl"), &[A]).await, StatusCode::OK);

        // Another tenant's alice does not see it, cannot change or revoke it.
        let other = basic("alice", &token(&e, "beta"));
        let b_h = [("host", "files.beta.example"), ("authorization", other.as_str())];
        for m in ["GET", "PUT", "DELETE"] {
            assert_eq!(call(app, m, &one, &b_h, "").await.0, StatusCode::NOT_FOUND, "{m}");
        }

        // Revocation: the link ends, the list forgets it.
        assert_eq!(call(app, "DELETE", &one, &a, "").await.0, StatusCode::OK);
        assert_eq!(
            status(app, "GET", &format!("/s/{tok}"), &[A]).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(call(app, "DELETE", &one, &a, "").await.0, StatusCode::NOT_FOUND);
        assert!(!call(app, "GET", api, &a, "").await.2.contains(&tok));

        // "Upload and editing" (15) = read and upload: the guest sees the folder and adds files, never replaces one.
        // Label (`name` from the desktop client) and note round-trip; the note is shown escaped to the guest.
        let (s, _, b) = call(
            app,
            "POST",
            api,
            &form,
            "path=/Docs&shareType=3&permissions=15&name=Pour+X&note=%3Cb%3Ebonjour",
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(
            (field(&b, "permissions").as_str(), field(&b, "label").as_str()),
            ("15", "Pour X")
        );
        let (up_id, up) = (field(&b, "id"), field(&b, "token"));
        let (_, _, page) = call(app, "GET", &format!("/s/{up}"), &[A], "").await;
        assert!(
            page.contains("&#60;b&#62;bonjour") && !page.contains("<b>bonjour") && page.contains("data-upload"),
            "{page}"
        );
        let drop = |name: &'static str| {
            let url = format!("/s/{up}/drop/{name}");
            async move { send(app, "PUT", &url, &[A, ("content-length", "3")], b"new").await.0 }
        };
        assert_eq!(drop("ajout.txt").await, StatusCode::CREATED);
        assert_eq!(drop("a%20b.txt").await, StatusCode::CREATED);
        assert_eq!(
            std::fs::read(e.a_root.path().join("alice/Docs/a b.txt")).unwrap(),
            b"hello"
        );
        // Download hidden: text opens in the browser, no archive; the flag round-trips as 0/1.
        let up_one = format!("{api}/{up_id}");
        let (_, _, b) = call(app, "PUT", &up_one, &form, "hideDownload=true&label=").await;
        assert_eq!(
            (field(&b, "hide_download").as_str(), field(&b, "label").as_str()),
            ("1", "")
        );
        let (s, h, _) = call(app, "GET", &format!("/s/{up}/dl/ajout.txt"), &[A], "").await;
        let disposition = h.get(header::CONTENT_DISPOSITION).and_then(|v| v.to_str().ok());
        assert!(s == StatusCode::OK && !disposition.is_some_and(|d| d.starts_with("attachment")));
        assert_eq!(
            status(app, "GET", &format!("/s/{up}/zip/"), &[A]).await,
            StatusCode::NOT_FOUND
        );
        let (_, _, b) = call(app, "PUT", &up_one, &form, "permissions=1&hideDownload=false").await;
        assert_eq!(
            (field(&b, "permissions").as_str(), field(&b, "hide_download").as_str()),
            ("1", "0")
        );
        assert_ne!(drop("refuse.txt").await, StatusCode::CREATED);

        // The desktop client's dialog: what a link may give.
        let props = r#"<d:propfind xmlns:d="DAV:" xmlns:ocs="http://open-collaboration-services.org/ns"><d:prop><ocs:share-permissions/></d:prop></d:propfind>"#;
        let d0 = [A, ("authorization", auth.as_str()), ("depth", "0")];
        let (_, _, b) = call(app, "PROPFIND", &format!("{f}/Docs"), &d0, props).await;
        assert!(b.contains(">21</x1:share-permissions>"), "{b}");

        // The "shared" icon: the folder keeps its drop link, the file's link was revoked.
        let props = r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:share-types/></d:prop></d:propfind>"#;
        let d1 = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let (_, _, b) = call(app, "PROPFIND", &format!("{f}/Docs"), &d1, props).await;
        let (folder, file) = b.split_once("a%20b.txt").unwrap();
        assert!(folder.contains("<oc:share-type>3</oc:share-type>"), "{b}");
        assert!(
            file.contains("<oc:share-types/>") && !file.contains("share-type>3"),
            "{b}"
        );
    }

    /// Capsicum: once set up, the whole server works in capability mode (SQLite included, past a WAL checkpoint).
    /// `cap_enter` is irreversible, so the scenario runs in a child process of the test binary.
    #[test]
    fn serves_in_capability_mode() {
        const CHILD: &str = "BEASTBOX_TEST_CAPMODE";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "http::tests::serves_in_capability_mode", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success() && log.contains("capability mode: ok"), "{log}");
            return;
        }
        let e = env_with(Settings {
            mcp: vec![("alpha".into(), true)],
            ..Settings::default()
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let t = e.state.registry.by_name("alpha").unwrap();
        t.data_root().limit_rights().unwrap();
        crate::fs::enter_capability_mode().unwrap();
        let err = std::fs::File::open("/etc/passwd").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECAPMODE));
        // `cap_rights_limit` forbids `CAP_SYMLINKAT` on the tenant root even inside capability mode.
        let sym_err = {
            let root = t.data_root().try_clone().unwrap();
            root.open_subdir(&crate::fs::SafePath::new("alice").unwrap()).unwrap()
        };
        assert!(sym_err.meta(None).unwrap().is_dir);
        rt.block_on(async {
            use crate::nc::thumb::tests::photo;
            let app = &e.app;
            let tok = token(&e, "alpha");
            let auth = basic("alice", &tok);
            let bearer = format!("Bearer {tok}");
            let a = [A, ("authorization", auth.as_str())];
            let d1 = [A, ("authorization", auth.as_str()), ("depth", "1")];
            let f = "/remote.php/dav/files/alice";
            assert_eq!(
                send(app, "MKCOL", &format!("{f}/Docs"), &a, b"").await.0,
                StatusCode::CREATED
            );
            let (s, h) = send(app, "PUT", &format!("{f}/Docs/p.jpg"), &a, &photo(64, 32, 1)).await;
            assert_eq!(s, StatusCode::CREATED);
            let mcp_h = [A, ("authorization", bearer.as_str()), ("content-type", "application/json")];
            let mcp_put = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files_put","arguments":{"path":"Docs/mcp.txt","content":"cap"}}}"#;
            let (s, _, body) = call(app, "POST", "/mcp", &mcp_h, mcp_put).await;
            assert_eq!(s, StatusCode::OK);
            assert!(body.contains("\"isError\":false"), "{body}");
            let mcp_get = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"files_get","arguments":{"path":"Docs/mcp.txt"}}}"#;
            let (_, _, body) = call(app, "POST", "/mcp", &mcp_h, mcp_get).await;
            assert!(body.contains("\"content\":\"cap\""), "{body}");
            let mcp_search = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"files_search","arguments":{"query":"mcp","path":"Docs"}}}"#;
            let (_, _, body) = call(app, "POST", "/mcp", &mcp_h, mcp_search).await;
            assert!(body.contains("Docs/mcp.txt"), "{body}");
            let id = h["oc-fileid"].to_str().unwrap().to_owned();
            assert_eq!(
                call(app, "GET", &format!("{f}/Docs/p.jpg"), &a, "").await.0,
                StatusCode::OK
            );
            let (s, _, body) = call(app, "PROPFIND", &format!("{f}/Docs"), &d1, "").await;
            assert_eq!(s, StatusCode::MULTI_STATUS);
            assert!(body.contains("p.jpg"));
            let preview = format!("/index.php/core/preview?fileId={id}&x=32&y=32");
            assert_eq!(status(app, "GET", &preview, &a).await, StatusCode::OK);
            let dest = format!("http://files.alpha.example{f}/Docs/q.jpg");
            let mv = [A, ("authorization", auth.as_str()), ("destination", dest.as_str())];
            assert_eq!(
                send(app, "MOVE", &format!("{f}/Docs/p.jpg"), &mv, b"").await.0,
                StatusCode::CREATED
            );
            assert_eq!(
                send(app, "DELETE", &format!("{f}/Docs/q.jpg"), &a, b"").await.0,
                StatusCode::NO_CONTENT
            );
            let trash = "/remote.php/dav/trashbin/alice/trash";
            let (_, _, body) = call(app, "PROPFIND", trash, &d1, "").await;
            assert!(body.contains("q.jpg"));
        });
        // Enough small transactions to pass SQLite's automatic WAL checkpoint (1000 pages).
        let t = e.state.registry.by_name("alpha").unwrap();
        for i in 0..3000u32 {
            let mut mac = [0u8; 32];
            mac[..4].copy_from_slice(&i.to_le_bytes());
            e.state.db.session_add(&t, "alice", &mac, 60).unwrap();
            assert_eq!(
                e.state.db.session_user(&t, &mac).unwrap().map(|r| r.user).as_deref(),
                Some("alice")
            );
        }
        // Window-function purge (`Q_EVENT_PURGE`) uses a temp B-tree: works in capability mode thanks to temp_store=MEMORY.
        e.state.db.share_events_purge(&t, 365).unwrap();
        println!("capability mode: ok");
    }

    #[tokio::test]
    async fn client_thumbnails() {
        use crate::nc::thumb::tests::{gif_img, photo, png_rgba, size, webp_img};
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let a = [A, ("authorization", auth.as_str())];
        let f = "/remote.php/dav/files/alice";
        send(app, "PUT", &format!("{f}/plage.JPG"), &a, &photo(800, 400, 6)).await;
        send(app, "PUT", &format!("{f}/shot.png"), &a, &png_rgba(200, 100)).await;
        send(app, "PUT", &format!("{f}/pic.webp"), &a, &webp_img(200, 100, true)).await;
        send(
            app,
            "PUT",
            &format!("{f}/anim.gif"),
            &a,
            &gif_img(120, 60, 0, 0, 120, 60),
        )
        .await;
        send(app, "PUT", &format!("{f}/notes.txt"), &a, b"x").await;
        let props = r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><oc:fileid/><nc:has-preview/></d:prop></d:propfind>"#;
        let auth = auth.as_str();
        let find = |name: &'static str| async move {
            let h = [A, ("authorization", auth), ("depth", "0")];
            let (_, _, b) = call(app, "PROPFIND", &format!("{f}/{name}"), &h, props).await;
            let id = b
                .split("<oc:fileid>")
                .nth(1)
                .unwrap()
                .split('<')
                .next()
                .unwrap()
                .to_owned();
            (id, b.contains("<nc:has-preview>true</nc:has-preview>"))
        };
        let (jpg, yes) = find("plage.JPG").await;
        assert!(yes);
        let (png_id, yes) = find("shot.png").await;
        assert!(yes);
        let (webp_id, yes) = find("pic.webp").await;
        assert!(yes);
        let (gif_id, yes) = find("anim.gif").await;
        assert!(yes);
        let (txt, no) = find("notes.txt").await;
        assert!(!no);
        let url =
            |id: &str, side: u32| format!("/index.php/core/preview?fileId={id}ocbeastbox&x={side}&y={side}&a=true");

        let get = |u: String| async move {
            let req = axum::http::Request::get(u)
                .header(A.0, A.1)
                .header("authorization", auth);
            let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
            let ct = res.headers().get("content-type").cloned();
            (
                res.status(),
                ct,
                axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap(),
            )
        };
        let (s, ct, body) = get(url(&jpg, 96)).await;
        assert_eq!((s, ct.unwrap()), (StatusCode::OK, "image/jpeg".parse().unwrap()));
        // Short side 96, turned upright (taken in portrait).
        let (w, h, _) = size(&body);
        assert_eq!((w, h), (96, 192));
        // PNG, WebP and GIF: served as JPEG thumbnails too.
        for (id, want, expected) in [
            (&png_id, 50, (100, 50)),
            (&webp_id, 50, (100, 50)),
            (&gif_id, 30, (60, 30)),
        ] {
            let (s, ct, b) = get(url(id, want)).await;
            assert_eq!((s, ct.unwrap()), (StatusCode::OK, "image/jpeg".parse().unwrap()));
            let (w, h, _) = size(&b);
            assert_eq!((w, h), expected);
        }
        // Side above the cap: capped, still served.
        let (_, _, big) = get(url(&jpg, 5000)).await;
        assert_eq!(size(&big).0, 400);
        // Conditional GET (If-None-Match): 304 on both preview and WebDAV GET, 200 when ETag differs.
        let (_, fh, _) = call(app, "GET", &format!("{f}/plage.JPG"), &a, "").await;
        let etag = fh[header::ETAG].to_str().unwrap().to_owned();
        let inm = [A, ("authorization", auth), ("if-none-match", etag.as_str())];
        assert_eq!(
            status(app, "GET", &format!("{f}/plage.JPG"), &inm).await,
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(status(app, "GET", &url(&jpg, 96), &inm).await, StatusCode::NOT_MODIFIED);
        // Unsupported formats, unknown ids and 304 never wait on `app.thumbs` (regression: Android bursts caused 503).
        let _held = e.state.thumbs.acquire_many(THUMB_CONCURRENCY as u32).await.unwrap();
        assert_eq!(status(app, "GET", &url(&txt, 96), &a).await, StatusCode::NOT_FOUND);
        assert_eq!(status(app, "GET", &url("123", 96), &a).await, StatusCode::NOT_FOUND);
        assert_eq!(status(app, "GET", &url(&jpg, 96), &inm).await, StatusCode::NOT_MODIFIED);
        drop(_held);
        let miss = [A, ("authorization", auth), ("if-none-match", "\"other\"")];
        assert_eq!(
            status(app, "GET", &format!("{f}/plage.JPG"), &miss).await,
            StatusCode::OK
        );
        assert_eq!(status(app, "GET", &url(&jpg, 96), &miss).await, StatusCode::OK);
        assert_eq!(status(app, "GET", &url(&jpg, 96), &[A]).await, StatusCode::UNAUTHORIZED);
        // Unsupported, unknown, malformed, no size: 404.
        for u in [
            url(&jpg, 0),
            url(&txt, 96),
            url("123", 96),
            "/index.php/core/preview?fileId=x".into(),
        ] {
            assert_eq!(status(app, "GET", &u, &a).await, StatusCode::NOT_FOUND, "{u}");
        }
        // Another tenant's alice does not see this file.
        let other = basic("alice", &token(&e, "beta"));
        let b = [("host", "cloud.beta.example"), ("authorization", other.as_str())];
        assert_eq!(status(app, "GET", &url(&jpg, 96), &b).await, StatusCode::NOT_FOUND);
        // Overwritten by something that is not a JPEG (same identity): no stale thumbnail.
        send(app, "PUT", &format!("{f}/plage.JPG"), &a, b"\xFF\xD8\xFF\xDAxx").await;
        assert_eq!(status(app, "GET", &url(&jpg, 96), &a).await, StatusCode::NOT_FOUND);
    }

    /// A client that stops sending its body is cut after `BODY_IDLE` (virtual time): answer given, nothing written.
    #[tokio::test]
    async fn stalled_upload_is_cut() {
        use futures_util::StreamExt;
        let e = env();
        let auth = basic("alice", &token(&e, "alpha"));
        let stalled = futures_util::stream::iter([Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"abc"))])
            .chain(futures_util::stream::pending());
        let req = axum::http::Request::put("/remote.php/dav/files/alice/lent.bin")
            .header(A.0, A.1)
            .header("authorization", auth)
            .body(Body::from_stream(stalled))
            .unwrap();
        tokio::time::pause();
        let r = e.app.clone().oneshot(req).await.unwrap();
        tokio::time::resume();
        assert!(r.status().is_client_error(), "{}", r.status());
        let disk = e.a_root.path().join("alice");
        assert!(!disk.join("lent.bin").exists());
        assert_eq!(std::fs::read_dir(disk.join(".beastbox-tmp")).unwrap().count(), 0);
    }

    /// ETag as seen by a client: two uploads of the same size and the same `X-OC-Mtime` but different contents change
    /// the ETag; an identical re-upload keeps it; the ETag announced by the PUT is the one of the next PROPFIND.
    #[tokio::test]
    async fn file_etag_follows_content_not_storage() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let file = "/remote.php/dav/files/alice/note.txt";
        let put = |body: &'static [u8]| {
            let auth = auth.clone();
            async move {
                let h = [A, ("authorization", auth.as_str()), ("x-oc-mtime", "1600000000")];
                let (s, h) = send(app, "PUT", file, &h, body).await;
                assert!(s.is_success(), "{s}");
                h["etag"].to_str().unwrap().to_owned()
            }
        };
        let propfind = || {
            let auth = auth.clone();
            async move {
                let h = [A, ("authorization", auth.as_str()), ("depth", "0")];
                let (_, _, b) = call(app, "PROPFIND", file, &h, "").await;
                format!(
                    "\"{}\"",
                    b.split("<d:getetag>\"").nth(1).unwrap().split('"').next().unwrap()
                )
            }
        };
        let v1 = put(b"version-1").await;
        assert_eq!(v1, propfind().await);
        let v2 = put(b"version-2").await; // same size, same announced time
        assert_ne!(v1, v2);
        assert_eq!(v2, propfind().await);
        assert_eq!(put(b"version-2").await, v2, "same content sent again: same ETag");
    }

    /// Favorites set from the clients (PROPPATCH `oc:favorite`, Android app requests): visible in PROPFIND,
    /// in the Favorites search and in the web interface; all or nothing; root, missing and read-only refused.
    #[tokio::test]
    async fn favorites_from_clients() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let a = [A, ("authorization", auth.as_str())];
        let f = "/remote.php/dav/files/alice";
        send(app, "MKCOL", &format!("{f}/Docs"), &a, b"").await;
        send(app, "PUT", &format!("{f}/Docs/plan.pdf"), &a, b"x").await;
        let set = r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?><D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><oc:favorite xmlns:oc="http://owncloud.org/ns">1</oc:favorite></D:prop></D:set></D:propertyupdate>"#;
        let remove = r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><oc:favorite xmlns:oc="http://owncloud.org/ns"/></D:prop></D:remove></D:propertyupdate>"#;
        let ask = r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:favorite/><d:getetag/></d:prop></d:propfind>"#;
        let d0 = [A, ("authorization", auth.as_str()), ("depth", "0")];
        let star = |b: &str| b.split("<oc:favorite>").nth(1).and_then(|x| x.chars().next());
        let file = format!("{f}/Docs/plan.pdf");

        let (_, _, before) = call(app, "PROPFIND", &file, &d0, ask).await;
        assert_eq!(star(&before), Some('0'));
        let etag = before
            .split("<d:getetag>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_owned();

        // Setting the star: 207, visible everywhere, ETag unchanged (a tag, not a content change).
        let (s, _, body) = call(app, "PROPPATCH", &file, &a, set).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("HTTP/1.1 200 OK") && body.contains(&format!("<d:href>{file}</d:href>")));
        let (_, _, after) = call(app, "PROPFIND", &file, &d0, ask).await;
        assert_eq!(star(&after), Some('1'));
        assert!(after.contains(&etag));
        let fav = r#"<d:eq><d:prop><oc:favorite xmlns:oc="http://owncloud.org/ns"/></d:prop><d:literal>yes</d:literal></d:eq>"#;
        let (_, _, found) = call(
            app,
            "SEARCH",
            "/remote.php/dav",
            &a,
            &search_body("/files/alice", fav, 50),
        )
        .await;
        assert!(found.contains(&format!("<d:href>{file}</d:href>")));
        let root = crate::fs::Root::open_dir(&e.a_root.path().join("alice")).unwrap();
        assert!(root.labels(Some(&SafePath::new("Docs/plan.pdf").unwrap())).unwrap().1);

        // Removing the star.
        assert_eq!(
            call(app, "PROPPATCH", &file, &a, remove).await.0,
            StatusCode::MULTI_STATUS
        );
        assert_eq!(star(&call(app, "PROPFIND", &file, &d0, ask).await.2), Some('0'));

        // Another property in the same request: nothing is applied (403 and 424).
        let mixed = set.replace(
            "</D:prop></D:set>",
            "<D:displayname>autre</D:displayname></D:prop></D:set>",
        );
        let (s, _, body) = call(app, "PROPPATCH", &file, &a, &mixed).await;
        assert!(s == StatusCode::MULTI_STATUS && body.contains("424") && body.contains("403"));
        assert_eq!(star(&call(app, "PROPFIND", &file, &d0, ask).await.2), Some('0'));

        // Refused: root, missing item, reserved path, malformed document, unauthenticated.
        assert_eq!(
            call(app, "PROPPATCH", &format!("{f}/"), &a, set).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PROPPATCH", &format!("{f}/absent.txt"), &a, set).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(app, "PROPPATCH", &format!("{f}/.trash"), &a, set).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(app, "PROPPATCH", &file, &a, "<D:propertyupdate").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(app, "PROPPATCH", &file, &[A], set).await.0,
            StatusCode::UNAUTHORIZED
        );

        // Read-only: 503, nothing is written.
        let ro = env_with(Settings {
            read_only: true,
            ..Settings::default()
        });
        let ro_auth = basic("alice", &token(&ro, "alpha"));
        std::fs::write(ro.a_root.path().join("alice/x.txt"), b"x").unwrap();
        let ro_h = [A, ("authorization", ro_auth.as_str())];
        let (s, _, _) = call(&ro.app, "PROPPATCH", "/remote.php/dav/files/alice/x.txt", &ro_h, set).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Trash as seen by Nextcloud clients (Android app requests): listing, contents of a deleted folder,
    /// restore with the same identity, permanent delete, trash emptied.
    #[tokio::test]
    async fn nextcloud_trashbin() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let a = [A, ("authorization", auth.as_str())];
        let d1 = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let f = "/remote.php/dav/files/alice";
        let tb = "/remote.php/dav/trashbin/alice";
        let disk = e.a_root.path().join("alice");

        let (_, _, caps) = call(app, "GET", "/ocs/v2.php/cloud/capabilities", &[A], "").await;
        assert!(caps.contains(r#""files":{"undelete":true}"#));

        assert_eq!(
            send(app, "MKCOL", &format!("{f}/d"), &a, b"").await.0,
            StatusCode::CREATED
        );
        let (_, h) = send(app, "PUT", &format!("{f}/d/a.txt"), &a, b"a").await;
        let id = h["oc-fileid"]
            .to_str()
            .unwrap()
            .trim_end_matches("ocbeastbox")
            .trim_start_matches('0')
            .to_owned();
        send(app, "PUT", &format!("{f}/d/b.txt"), &a, b"b").await;
        send(app, "DELETE", &format!("{f}/d/a.txt"), &a, b"").await;
        send(app, "DELETE", &format!("{f}/d"), &a, b"").await;

        // Android app request (WebdavUtils.getTrashbinPropSet).
        let props = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:resourcetype/><d:getcontenttype/><d:getcontentlength/><oc:size/><oc:id/><nc:trashbin-filename/><nc:trashbin-original-location/><nc:trashbin-deletion-time/><oc:fileid/></d:prop></d:propfind>"#;
        let (s, _, body) = call(app, "PROPFIND", &format!("{tb}/trash"), &d1, props).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("<nc:trashbin-original-location>d/a.txt</nc:trashbin-original-location>"));
        assert!(body.contains("<nc:trashbin-filename>d</nc:trashbin-filename>"));
        assert!(
            body.contains(&format!("<oc:fileid>{id}</oc:fileid>")),
            "identity kept: {body}"
        );
        let hrefs: Vec<&str> = body
            .split("<d:href>")
            .skip(2)
            .map(|x| x.split('<').next().unwrap())
            .collect();
        assert_eq!(hrefs.len(), 2);
        // Deleted in the same second: order not guaranteed, the folder is recognized by its trailing `/`.
        let (slot_d, slot_a) = match hrefs[0].ends_with('/') {
            true => (hrefs[0], hrefs[1]),
            false => (hrefs[1], hrefs[0]),
        };
        assert!(slot_d.starts_with(&format!("{tb}/trash/")) && slot_d.ends_with('/'));

        let (_, _, inner) = call(app, "PROPFIND", slot_d, &d1, props).await;
        assert!(inner.contains("<nc:trashbin-original-location>d/b.txt</nc:trashbin-original-location>"));
        assert!(inner.contains(&format!("{slot_d}b.txt</d:href>")));

        // Restore (RestoreTrashbinFileRemoteOperation): parent folder re-created, same identity.
        let dest = format!("http://files.alpha.example{tb}/restore/a.txt");
        let mv = [
            A,
            ("authorization", auth.as_str()),
            ("destination", dest.as_str()),
            ("overwrite", "T"),
        ];
        assert_eq!(send(app, "MOVE", slot_a, &mv, b"").await.0, StatusCode::CREATED);
        assert_eq!(std::fs::read(disk.join("d/a.txt")).unwrap(), b"a");
        let (_, _, back) = call(
            app,
            "PROPFIND",
            &format!("{f}/d/a.txt"),
            &[A, ("authorization", auth.as_str()), ("depth", "0")],
            props,
        )
        .await;
        assert!(back.contains(&format!("<oc:fileid>{id}</oc:fileid>")));
        assert_eq!(send(app, "MOVE", slot_a, &mv, b"").await.0, StatusCode::NOT_FOUND);
        let elsewhere = [
            A,
            ("authorization", auth.as_str()),
            ("destination", "/remote.php/dav/files/alice/x"),
        ];
        assert_eq!(
            send(app, "MOVE", slot_d, &elsewhere, b"").await.0,
            StatusCode::FORBIDDEN
        );

        // Deletes: inside a folder refused, an item, then trash emptied.
        assert_eq!(
            send(app, "DELETE", &format!("{slot_d}b.txt"), &a, b"").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(send(app, "DELETE", slot_d, &a, b"").await.0, StatusCode::NO_CONTENT);
        send(app, "DELETE", &format!("{f}/d"), &a, b"").await;
        assert_eq!(
            send(app, "DELETE", &format!("{tb}/trash"), &a, b"").await.0,
            StatusCode::NO_CONTENT
        );
        let (_, _, empty) = call(app, "PROPFIND", &format!("{tb}/trash"), &d1, props).await;
        assert_eq!(empty.matches("<d:response>").count(), 1);
        assert_eq!(std::fs::read_dir(disk.join(".trash")).unwrap().count(), 0);

        // Root and other user.
        let (_, _, home) = call(app, "PROPFIND", &format!("{tb}/"), &d1, "").await;
        assert!(home.contains(&format!("{tb}/restore/")) && home.contains(&format!("{tb}/trash/")));
        assert_eq!(
            status(app, "PROPFIND", "/remote.php/dav/trashbin/bob/trash", &d1).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(app, "PROPFIND", &format!("{tb}/trash/../x"), &d1).await,
            StatusCode::NOT_FOUND
        );
    }

    /// Chunked upload v2: chunks out of order, assembly, consistency check, cleanup.
    #[tokio::test]
    async fn chunked_upload_v2() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let disk = e.a_root.path().join("alice");
        let up = "/remote.php/dav/uploads/alice/web-123";
        let dest = "http://files.alpha.example/remote.php/dav/files/alice/gros.bin";
        let h = [
            A,
            ("authorization", auth.as_str()),
            ("destination", dest),
            ("oc-total-length", "11"),
        ];
        assert_eq!(send(app, "MKCOL", up, &h, b"").await.0, StatusCode::CREATED);
        assert_eq!(
            send(app, "PUT", &format!("{up}/00002"), &h, b"world").await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            send(app, "PUT", &format!("{up}/00001"), &h, b"hello ").await.0,
            StatusCode::CREATED
        );
        assert_eq!(
            send(app, "PUT", &format!("{up}/0"), &h, b"x").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(app, "PUT", &format!("{up}/10001"), &h, b"x").await.0,
            StatusCode::BAD_REQUEST
        );
        // Resume: PROPFIND lists the chunks received.
        let dp = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let (s, _, body) = call(app, "PROPFIND", up, &dp, "").await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(
            body.contains("/remote.php/dav/uploads/alice/web-123/00001</d:href>"),
            "{body}"
        );
        // Inconsistent announced total: 400, nothing written, chunks kept for a new attempt.
        let wrong = [
            A,
            ("authorization", auth.as_str()),
            ("destination", dest),
            ("oc-total-length", "12"),
        ];
        assert_eq!(
            send(app, "MOVE", &format!("{up}/.file"), &wrong, b"").await.0,
            StatusCode::BAD_REQUEST
        );
        assert!(!disk.join("gros.bin").exists());
        let mv = [
            A,
            ("authorization", auth.as_str()),
            ("destination", dest),
            ("oc-total-length", "11"),
            ("x-oc-mtime", "1600000000"),
        ];
        let (s, hd) = send(app, "MOVE", &format!("{up}/.file"), &mv, b"").await;
        assert_eq!(s, StatusCode::CREATED);
        assert!(hd.contains_key("oc-fileid") && hd.contains_key("oc-etag"));
        assert_eq!(std::fs::read(disk.join("gros.bin")).unwrap(), b"hello world");
        assert_eq!(std::fs::read_dir(disk.join(".beastbox-uploads")).unwrap().count(), 0);
        // Missing chunk: 400.
        let up2 = "/remote.php/dav/uploads/alice/web-456";
        send(app, "MKCOL", up2, &h, b"").await;
        send(app, "PUT", &format!("{up2}/00001"), &h, b"a").await;
        send(app, "PUT", &format!("{up2}/00003"), &h, b"c").await;
        let mv2 = [A, ("authorization", auth.as_str()), ("destination", dest)];
        assert_eq!(
            send(app, "MOVE", &format!("{up2}/.file"), &mv2, b"").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(send(app, "DELETE", up2, &mv2, b"").await.0, StatusCode::NO_CONTENT);
        // Unknown upload, another user's, hostile id: 404.
        assert_eq!(
            send(app, "PUT", "/remote.php/dav/uploads/alice/ghost/00001", &h, b"x")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(app, "MKCOL", "/remote.php/dav/uploads/bob/x", &h, b"").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(app, "MKCOL", "/remote.php/dav/uploads/alice/..", &h, b"").await.0,
            StatusCode::NOT_FOUND
        );
    }

    /// §0.2: read-only (configuration) → 503 on every write, reads intact.
    #[tokio::test]
    async fn read_only_mode() {
        let e = env_with(Settings {
            read_only: true,
            ..Settings::default()
        });
        let auth = basic("alice", &token(&e, "alpha"));
        let h = [A, ("authorization", auth.as_str()), ("depth", "0")];
        for m in ["MKCOL", "PUT", "DELETE"] {
            assert_eq!(
                send(&e.app, m, "/remote.php/dav/files/alice/x", &h, b"").await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        assert_eq!(
            send(&e.app, "PROPFIND", "/remote.php/dav/files/alice/", &h, b"")
                .await
                .0,
            StatusCode::MULTI_STATUS
        );
    }

    #[test]
    fn form_parsing() {
        assert_eq!(
            form_field(b"a=1&user=al%C3%A9+x&b=", "user").as_deref(),
            Some("al\u{e9} x")
        );
        assert_eq!(form_field(b"a=1", "user"), None);
        assert_eq!(form_field(b"\xff", "user"), None);
    }

    #[tokio::test]
    async fn notes_capabilities_authenticated_vs_anonymous() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));

        // Anonymous: notes advertised, notes_path is null.
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &[A], "").await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let notes = &v["ocs"]["data"]["capabilities"]["notes"];
        assert_eq!(notes["api_version"], serde_json::json!(["1.3"]));
        assert_eq!(notes["version"], "4.11.0");
        assert!(notes["notes_path"].is_null());

        // Authenticated: user's configured notes_path returned.
        let ah = [A, ("authorization", auth.as_str())];
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["ocs"]["data"]["capabilities"]["notes"]["notes_path"], "Notes");

        // Update via PUT /settings -> reflected immediately in capabilities.
        let (s, _, _) = call(
            app,
            "PUT",
            "/index.php/apps/notes/api/v1/settings",
            &ah,
            r#"{"notesPath":"/Docs/Journal/"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["ocs"]["data"]["capabilities"]["notes"]["notes_path"], "Docs/Journal");

        // Bad credentials: still 200 with notes_path: null (never leaks user's setting).
        let bad = basic("alice", "wrong-token");
        let bh = [A, ("authorization", bad.as_str())];
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &bh, "").await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert!(v["ocs"]["data"]["capabilities"]["notes"]["notes_path"].is_null());
    }

    #[tokio::test]
    async fn notes_crud_streaming_etags_and_query_params() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let ah = [A, ("authorization", auth.as_str())];

        // Missing folder -> 200, [], header X-Notes-API-Versions: 1.3.
        let (s, h, b) = call(app, "GET", "/index.php/apps/notes/api/v1/notes?pruneBefore=0", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        assert!(h.contains_key(header::ETAG));
        assert_eq!(b, "[]");

        // Stale migrated ID with trailing `?` -> 404 JSON + X-Notes-API-Versions.
        let (s, h, b) = call(
            app,
            "PUT",
            "/index.php/apps/notes/api/v1/notes/577203?",
            &ah,
            r#"{"title":"Old","content":"x"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        let err: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert!(err["message"].is_string());

        // POST with trailing `?` creates note in nested category.
        let (s, h, b) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes?",
            &ah,
            r#"{"title":"Shopping","content":"- Milk","category":"Personal/Home","favorite":false}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        let n1: serde_json::Value = serde_json::from_str(&b).unwrap();
        let id1 = n1["id"].as_u64().unwrap();
        let etag1 = n1["etag"].as_str().unwrap().to_owned();
        assert_eq!(n1["title"], "Shopping");
        assert_eq!(n1["content"], "- Milk");
        assert_eq!(n1["category"], "Personal/Home");
        assert_eq!(n1["favorite"], false);
        assert_eq!(n1["readonly"], false);
        assert_eq!(n1["error"], false);
        assert_eq!(n1["errorType"], "");

        // Re-sending unchanged title + category on PUT updates in place (no `(2)` rename).
        let put_ok = [
            A,
            ("authorization", auth.as_str()),
            ("if-match", &format!("\"{etag1}\"")),
        ];
        let (s, _, b) = call(
            app,
            "PUT",
            &format!("/index.php/apps/notes/api/v1/notes/{id1}?"),
            &put_ok,
            r#"{"title":"Shopping","content":"- Milk\n- Bread","category":"Personal/Home","favorite":false}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let n1b: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(n1b["id"], id1);
        assert_eq!(n1b["title"], "Shopping");
        assert_eq!(n1b["content"], "- Milk\n- Bread");
        let etag1b = n1b["etag"].as_str().unwrap().to_owned();
        assert_ne!(etag1b, etag1);

        // Non-UTF-8 If-Match header must fail closed with 412 (never silently overwrite).
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri(format!("/index.php/apps/notes/api/v1/notes/{id1}"))
            .header("host", A.1)
            .header("authorization", auth.as_str())
            .header(header::IF_MATCH, HeaderValue::from_bytes(b"\xff\xfe").unwrap())
            .body(Body::from(r#"{"content":"overwrite"}"#))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PRECONDITION_FAILED);

        // Wrong If-Match -> 412.
        let put_bad = [A, ("authorization", auth.as_str()), ("if-match", "\"stale\"")];
        let (s, _, _) = call(
            app,
            "PUT",
            &format!("/index.php/apps/notes/api/v1/notes/{id1}"),
            &put_bad,
            r#"{"content":"nope"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::PRECONDITION_FAILED);

        // Create second note in root category.
        let (s, _, b) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &ah,
            r##"{"content":"# Second\nBody"}"##,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let n2: serde_json::Value = serde_json::from_str(&b).unwrap();
        let id2 = n2["id"].as_u64().unwrap();
        assert_eq!(n2["title"], "Second");
        assert_eq!(n2["category"], "");

        // GET /notes full list + If-None-Match -> 304.
        let (s, h, b) = call(app, "GET", "/index.php/apps/notes/api/v1/notes", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        let list_etag = h.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
        let arr: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
        assert_eq!(arr.len(), 2);

        let inm = [
            A,
            ("authorization", auth.as_str()),
            ("if-none-match", list_etag.as_str()),
        ];
        let (s, _, b) = call(app, "GET", "/index.php/apps/notes/api/v1/notes", &inm, "").await;
        assert_eq!(s, StatusCode::NOT_MODIFIED);
        assert!(b.is_empty());

        // Single note exclude changes HTTP ETag so full GET does not falsely 304.
        let (s, h_ex, b_ex) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes/{id1}?exclude=content"),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let ex_v: serde_json::Value = serde_json::from_str(&b_ex).unwrap();
        assert!(ex_v.get("content").is_none());
        assert_eq!(ex_v["etag"], etag1b);
        let ex_etag = h_ex.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
        assert_ne!(ex_etag, format!("\"{etag1b}\""));
        let inm_ex = [A, ("authorization", auth.as_str()), ("if-none-match", ex_etag.as_str())];
        let (s, _, _) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes/{id1}"),
            &inm_ex,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // Chunking: chunkSize=1 returns first item + X-Notes-Chunk-Cursor: 1 + honors If-None-Match on cursor 0.
        let (s, h_c1, b_c1) = call(app, "GET", "/index.php/apps/notes/api/v1/notes?chunkSize=1", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h_c1.get("x-notes-chunk-cursor").unwrap(), "1");
        let c1_etag = h_c1.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
        assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&b_c1).unwrap().len(), 1);
        let inm_c = [A, ("authorization", auth.as_str()), ("if-none-match", c1_etag.as_str())];
        assert_eq!(
            call(app, "GET", "/index.php/apps/notes/api/v1/notes?chunkSize=1", &inm_c, "")
                .await
                .0,
            StatusCode::NOT_MODIFIED
        );
        // Continuation page (chunkCursor=1) ignores If-None-Match and omits cursor header.
        let (s, h_c2, b_c2) = call(
            app,
            "GET",
            "/index.php/apps/notes/api/v1/notes?chunkSize=1&chunkCursor=1",
            &inm_c,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(!h_c2.contains_key("x-notes-chunk-cursor"));
        assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&b_c2).unwrap().len(), 1);

        // Category filter + pruneBefore.
        let (s, _, b_cat) = call(
            app,
            "GET",
            "/index.php/apps/notes/api/v1/notes?category=Personal%2FHome",
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let cat_arr: Vec<serde_json::Value> = serde_json::from_str(&b_cat).unwrap();
        assert_eq!(cat_arr.len(), 1);
        assert_eq!(cat_arr[0]["id"], id1);

        let future = n1b["modified"].as_i64().unwrap() + 1000;
        let (s, _, b_pruned) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes?pruneBefore={future}"),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let pruned: Vec<serde_json::Value> = serde_json::from_str(&b_pruned).unwrap();
        assert_eq!(pruned.len(), 2);
        for item in &pruned {
            assert!(item.get("id").is_some());
            assert!(item.get("content").is_none());
            assert!(item.get("title").is_none());
        }
        // Exact boundary: pruneBefore == modified prunes; pruneBefore == modified - 1 keeps full note.
        let exact_mod = n1b["modified"].as_i64().unwrap();
        let (s, _, b_eq) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes?category=Personal%2FHome&pruneBefore={exact_mod}"),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let eq_arr: Vec<serde_json::Value> = serde_json::from_str(&b_eq).unwrap();
        assert!(eq_arr[0].get("content").is_none());
        let (s, _, b_lt) = call(
            app,
            "GET",
            &format!(
                "/index.php/apps/notes/api/v1/notes?category=Personal%2FHome&pruneBefore={}",
                exact_mod - 1
            ),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let lt_arr: Vec<serde_json::Value> = serde_json::from_str(&b_lt).unwrap();
        assert_eq!(lt_arr[0]["content"], "- Milk\n- Bread");

        // GET /notes/{id} with matching If-None-Match -> 304, invalid id -> 400.
        let inm_one = [
            A,
            ("authorization", auth.as_str()),
            ("if-none-match", &format!("\"{etag1b}\"")),
        ];
        assert_eq!(
            call(
                app,
                "GET",
                &format!("/index.php/apps/notes/api/v1/notes/{id1}"),
                &inm_one,
                ""
            )
            .await
            .0,
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/notes/not-a-number", &ah).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(app, "DELETE", "/index.php/apps/notes/api/v1/notes/not-a-number", &ah).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/notes?category=..%2Fbad", &ah).await,
            StatusCode::BAD_REQUEST
        );
        // GET /notes?exclude=content skips disk read and omits content.
        let (s, _, b_noc) = call(
            app,
            "GET",
            "/index.php/apps/notes/api/v1/notes?exclude=content",
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        for item in serde_json::from_str::<Vec<serde_json::Value>>(&b_noc).unwrap() {
            assert!(item.get("content").is_none());
            assert!(item.get("title").is_some());
        }
        // Out-of-range chunkCursor -> [].
        let (s, h_oob, b_oob) = call(
            app,
            "GET",
            "/index.php/apps/notes/api/v1/notes?chunkSize=1&chunkCursor=99",
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(!h_oob.contains_key("x-notes-chunk-cursor"));
        assert_eq!(b_oob, "[]");

        // DELETE moves to .trash/ (not permanent delete).
        let (s, _, _) = call(
            app,
            "DELETE",
            &format!("/index.php/apps/notes/api/v1/notes/{id2}"),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            call(
                app,
                "GET",
                &format!("/index.php/apps/notes/api/v1/notes/{id2}"),
                &ah,
                ""
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let d1 = [A, ("authorization", auth.as_str()), ("depth", "1")];
        let (s, _, trash_xml) = call(app, "PROPFIND", "/remote.php/dav/trashbin/alice/trash/", &d1, "").await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(trash_xml.contains("Second.md"), "{trash_xml}");
    }

    #[tokio::test]
    async fn notes_webdav_favorites_and_etag_interop() {
        let e = env();
        let app = &e.app;
        let auth = basic("alice", &token(&e, "alpha"));
        let ah = [A, ("authorization", auth.as_str())];
        let d0 = [A, ("authorization", auth.as_str()), ("depth", "0")];

        let (s, _, b) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &ah,
            r#"{"title":"Star","content":"hi","favorite":true}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let created: serde_json::Value = serde_json::from_str(&b).unwrap();
        let id = created["id"].as_u64().unwrap();
        let mod_before = created["modified"].as_i64().unwrap();

        let dav_file = "/remote.php/dav/files/alice/Notes/Star.md";
        let ask = r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:favorite/><d:getetag/></d:prop></d:propfind>"#;
        let (s, _, pf1) = call(app, "PROPFIND", dav_file, &d0, ask).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(pf1.contains("<oc:favorite>1</oc:favorite>"), "{pf1}");
        let dav_etag_before = pf1
            .split("<d:getetag>")
            .nth(1)
            .unwrap()
            .split("</d:getetag>")
            .next()
            .unwrap()
            .to_owned();

        // Unfavorite via WebDAV PROPPATCH -> WebDAV file ETag stays stable, Notes sees favorite=false.
        let remove = r#"<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><oc:favorite xmlns:oc="http://owncloud.org/ns"/></D:prop></D:remove></D:propertyupdate>"#;
        let (s, _, _) = call(app, "PROPPATCH", dav_file, &ah, remove).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);

        let (_, _, pf2) = call(app, "PROPFIND", dav_file, &d0, ask).await;
        assert!(pf2.contains("<oc:favorite>0</oc:favorite>"), "{pf2}");
        let dav_etag_after = pf2
            .split("<d:getetag>")
            .nth(1)
            .unwrap()
            .split("</d:getetag>")
            .next()
            .unwrap();
        assert_eq!(dav_etag_after, dav_etag_before);

        // Notes GET with pruneBefore = mod_before - 1 sees the updated note with favorite=false and new note ETag.
        let (s, _, b) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes?pruneBefore={}", mod_before - 1),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let arr: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
        assert_eq!(arr[0]["id"], id);
        assert_eq!(arr[0]["favorite"], false);
        assert_ne!(arr[0]["etag"], created["etag"]);

        // Creating another note renews root folder ETag visible over WebDAV.
        let (_, _, root1) = call(app, "PROPFIND", "/remote.php/dav/files/alice/", &d0, ask).await;
        let (s, _, _) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &ah,
            r#"{"title":"Other","content":"x"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (_, _, root2) = call(app, "PROPFIND", "/remote.php/dav/files/alice/", &d0, ask).await;
        assert_ne!(root1, root2);
    }

    #[tokio::test]
    async fn notes_refusals_and_cross_tenant_isolation() {
        let e = env();
        let app = &e.app;
        let ta = e.state.registry.by_name("alpha").unwrap();
        std::fs::create_dir(e.a_root.path().join("bob")).unwrap();
        crate::fs::Root::open_dir(&e.a_root.path().join("bob"))
            .unwrap()
            .ensure_layout()
            .unwrap();
        e.state.db.user_add(&ta, "bob", "h", false).unwrap();

        let alice_a = basic("alice", &token(&e, "alpha"));
        let bob_tok = auth::new_app_password(&e.state.db, &ta, "bob", "test").unwrap();
        let bob_a = basic("bob", &bob_tok);
        let alice_b = basic("alice", &token(&e, "beta"));
        let b_host = ("host", "cloud.beta.example");

        // Auth refusals: unauthenticated, human password, web session cookie.
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/notes", &[A]).await,
            StatusCode::UNAUTHORIZED
        );
        let human = basic("alice", "secret");
        assert_eq!(
            status(
                app,
                "GET",
                "/index.php/apps/notes/api/v1/notes",
                &[A, ("authorization", human.as_str())]
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        // Web session cookie does not open Notes API.
        let (ls, lh, _) = call(app, "POST", "/login", &[A], "user=alice&password=pw-alice").await;
        assert_eq!(ls, StatusCode::SEE_OTHER);
        let cookie = lh["set-cookie"].to_str().unwrap().split(';').next().unwrap();
        assert_eq!(
            status(
                app,
                "GET",
                "/index.php/apps/notes/api/v1/notes",
                &[A, ("cookie", cookie)]
            )
            .await,
            StatusCode::UNAUTHORIZED
        );

        // Alice creates a note on alpha.
        let ah = [A, ("authorization", alice_a.as_str())];
        let (s, _, b) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &ah,
            r#"{"title":"Private","content":"secret"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let id = serde_json::from_str::<serde_json::Value>(&b).unwrap()["id"]
            .as_u64()
            .unwrap();

        // Bob (same tenant) and beta/alice (other tenant) cannot read, update or delete Alice's note.
        for hdrs in [
            [A, ("authorization", bob_a.as_str())],
            [b_host, ("authorization", alice_b.as_str())],
        ] {
            assert_eq!(
                status(app, "GET", &format!("/index.php/apps/notes/api/v1/notes/{id}"), &hdrs).await,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(
                    app,
                    "PUT",
                    &format!("/index.php/apps/notes/api/v1/notes/{id}"),
                    &hdrs,
                    r#"{"content":"hijack"}"#,
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                status(
                    app,
                    "DELETE",
                    &format!("/index.php/apps/notes/api/v1/notes/{id}"),
                    &hdrs
                )
                .await,
                StatusCode::NOT_FOUND
            );
        }

        // Exact NOTE_MAX_BYTES content accepted (also exercises > 2 KiB JSON body under NOTES_BODY_MAX).
        let exact_content = format!(
            r#"{{"title":"Max","content":"{}"}}"#,
            "a".repeat(crate::nc::notes::NOTE_MAX_BYTES)
        );
        let (s, _, b) = call(app, "POST", "/index.php/apps/notes/api/v1/notes", &ah, &exact_content).await;
        assert_eq!(s, StatusCode::OK);
        let max_id = serde_json::from_str::<serde_json::Value>(&b).unwrap()["id"]
            .as_u64()
            .unwrap();
        assert_eq!(
            call(
                app,
                "DELETE",
                &format!("/index.php/apps/notes/api/v1/notes/{max_id}"),
                &ah,
                ""
            )
            .await
            .0,
            StatusCode::OK
        );

        // Oversized body (> 1 MiB) and oversized content (> 512 KiB) -> 413.
        let huge_body = format!(
            r#"{{"content":"{}"}}"#,
            "a".repeat(crate::nc::notes::NOTES_BODY_MAX + 16)
        );
        assert_eq!(
            call(app, "POST", "/index.php/apps/notes/api/v1/notes", &ah, &huge_body)
                .await
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let big_content = format!(
            r#"{{"content":"{}"}}"#,
            "a".repeat(crate::nc::notes::NOTE_MAX_BYTES + 1)
        );
        assert_eq!(
            call(app, "POST", "/index.php/apps/notes/api/v1/notes", &ah, &big_content)
                .await
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );

        // Non-UTF-8 .md file: GET /notes and GET /notes/{id} return error=true + readonly=true, PUT -> 415.
        std::fs::write(e.a_root.path().join("alice/Notes/bad.md"), [0xff, 0xfe, 0x01]).unwrap();
        let (s, _, b) = call(app, "GET", "/index.php/apps/notes/api/v1/notes", &ah, "").await;
        assert_eq!(s, StatusCode::OK);
        let arr: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
        let bad_note = arr.iter().find(|n| n["title"] == "bad").unwrap();
        assert_eq!(bad_note["readonly"], true);
        assert_eq!(bad_note["error"], true);
        assert_eq!(bad_note["errorType"], "not_utf8");
        assert_eq!(bad_note["content"], "");
        let bad_id = bad_note["id"].as_u64().unwrap();
        let (s, _, b_one) = call(
            app,
            "GET",
            &format!("/index.php/apps/notes/api/v1/notes/{bad_id}"),
            &ah,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let one_v: serde_json::Value = serde_json::from_str(&b_one).unwrap();
        assert_eq!(one_v["error"], true);
        assert_eq!(one_v["errorType"], "not_utf8");
        assert_eq!(one_v["readonly"], true);
        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{bad_id}"),
                &ah,
                r#"{"content":"fix"}"#,
            )
            .await
            .0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        // Malformed JSON and invalid category on POST/PUT -> 400; oversized PUT -> 413.
        assert_eq!(
            call(app, "POST", "/index.php/apps/notes/api/v1/notes", &ah, "{")
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                app,
                "POST",
                "/index.php/apps/notes/api/v1/notes",
                &ah,
                r#"{"category":"../bad"}"#,
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{id}"),
                &ah,
                "{",
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{id}"),
                &ah,
                r#"{"category":".hidden"}"#,
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{id}"),
                &ah,
                &big_content,
            )
            .await
            .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            call(
                app,
                "PUT",
                "/index.php/apps/notes/api/v1/notes/bad-id",
                &ah,
                r#"{"content":"x"}"#,
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // PUT /settings refusals & normalization.
        for bad_json in [
            r#"{"notesPath":""}"#,
            r#"{"notesPath":"../etc"}"#,
            r#"{"notesPath":".trash"}"#,
            r#"{"notesPath":".hidden"}"#,
            r#"{"fileSuffix":".txt"}"#,
            r#"{"fileSuffix":".html"}"#,
            r#"{"noteMode":"bogus"}"#,
            "not json",
        ] {
            assert_eq!(
                call(app, "PUT", "/index.php/apps/notes/api/v1/settings", &ah, bad_json)
                    .await
                    .0,
                StatusCode::BAD_REQUEST,
                "{bad_json}"
            );
        }
        // PUT /settings without notesPath keeps existing setting and accepts valid noteMode.
        let (s, _, b_keep) = call(
            app,
            "PUT",
            "/index.php/apps/notes/api/v1/settings",
            &ah,
            r#"{"noteMode":"preview"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&b_keep).unwrap()["notesPath"],
            "Notes"
        );
        // notes_path pointing to a regular file -> 409.
        std::fs::write(e.a_root.path().join("alice/blocker"), b"file").unwrap();
        assert_eq!(
            call(
                app,
                "PUT",
                "/index.php/apps/notes/api/v1/settings",
                &ah,
                r#"{"notesPath":"/blocker/","fileSuffix":".md"}"#,
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/notes", &ah).await,
            StatusCode::CONFLICT
        );

        // Read-only server -> writes 503, reads return readonly: true.
        let e_ro = env_with(Settings {
            read_only: true,
            ..Settings::default()
        });
        std::fs::create_dir_all(e_ro.a_root.path().join("alice/Notes")).unwrap();
        std::fs::write(e_ro.a_root.path().join("alice/Notes/r.md"), b"hello").unwrap();
        let ro_auth = basic("alice", &token(&e_ro, "alpha"));
        let roh = [A, ("authorization", ro_auth.as_str())];
        let (s, _, b) = call(&e_ro.app, "GET", "/index.php/apps/notes/api/v1/notes", &roh, "").await;
        assert_eq!(s, StatusCode::OK);
        let ro_arr: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
        assert_eq!(ro_arr[0]["readonly"], true);
        let ro_id = ro_arr[0]["id"].as_u64().unwrap();
        let (s, h, b) = call(
            &e_ro.app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &roh,
            r#"{"content":"x"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        assert!(
            serde_json::from_str::<serde_json::Value>(&b).is_ok(),
            "expected JSON 503: {b}"
        );
        let (s, h, b) = call(
            &e_ro.app,
            "PUT",
            &format!("/index.php/apps/notes/api/v1/notes/{ro_id}"),
            &roh,
            r#"{"content":"x"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        assert!(
            serde_json::from_str::<serde_json::Value>(&b).is_ok(),
            "expected JSON 503: {b}"
        );
        let (s, h, b) = call(
            &e_ro.app,
            "DELETE",
            &format!("/index.php/apps/notes/api/v1/notes/{ro_id}"),
            &roh,
            "",
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(h.get("x-notes-api-versions").unwrap(), "1.3");
        assert!(
            serde_json::from_str::<serde_json::Value>(&b).is_ok(),
            "expected JSON 503: {b}"
        );
        assert_eq!(
            call(
                &e_ro.app,
                "PUT",
                "/index.php/apps/notes/api/v1/settings",
                &roh,
                r#"{"notesPath":"Other"}"#,
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn restricted_tokens_webdav_and_uploads() {
        let e = env();
        let app = &e.app;
        let t_alpha = e.state.registry.by_name("alpha").unwrap();
        let t_beta = e.state.registry.by_name("beta").unwrap();
        let sp = |s: &str| crate::fs::SafePath::new(s).unwrap();
        let b_host = ("host", "files.beta.example");

        let mk_tok = |t: &crate::tenant::TenantCtx, user: &str, label: &str, ro: bool, scope: Option<&str>| {
            let access = crate::auth::TokenAccess::new(ro, scope.into_iter().map(sp).collect());
            basic(
                user,
                &crate::auth::new_app_password_with_access(&e.state.db, t, user, label, &access).unwrap(),
            )
        };
        let full = mk_tok(&t_alpha, "alice", "full", false, None);
        let ro = mk_tok(&t_alpha, "alice", "ro", true, None);
        let scoped = mk_tok(&t_alpha, "alice", "mcp", false, Some("mcp"));
        let scoped_ro = mk_tok(&t_alpha, "alice", "mcp-ro", true, Some("mcp"));
        let nested = mk_tok(&t_alpha, "alice", "nested", false, Some("Work/MCP"));
        let beta_scoped = mk_tok(&t_beta, "alice", "beta-mcp", false, Some("mcp"));

        let fh = [A, ("authorization", full.as_str())];
        let roh = [A, ("authorization", ro.as_str())];
        let sh = [A, ("authorization", scoped.as_str())];
        let sroh = [A, ("authorization", scoped_ro.as_str())];
        let bh = [b_host, ("authorization", beta_scoped.as_str())];

        // Seed files outside scope, in sibling prefix `mcp2`, and in `Work`.
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/out.txt", &fh, "secret")
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp2", &fh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/mcp2/sib.txt", &fh, "sib")
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/Work", &fh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/Work/other.txt", &fh, "w")
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/del.txt", &fh, "d")
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/files/alice/del.txt", &fh).await,
            StatusCode::NO_CONTENT
        );

        // OPTIONS Allow narrows on read-only tokens.
        let (s, h, _) = call(app, "OPTIONS", "/remote.php/dav/files/alice/", &roh, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h.get("allow").unwrap(), "OPTIONS, GET, HEAD, PROPFIND");

        // Writable scoped token can MKCOL its own missing scope folder, but not outside or sibling.
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp", &sh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/other", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp2/x", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp/sub", &sh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp/sub2", &sroh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/ro-dir", &roh).await,
            StatusCode::FORBIDDEN
        );

        // Writes inside scope succeed; writes outside scope, on boundary `mcp`, or with read-only fail with 403.
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/mcp/a.txt", &sh, "hello")
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/out2.txt", &sh, "no")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/mcp", &sh, "no").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/mcp/a.txt", &sroh, "no")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/mcp/a.txt", &roh, "no")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/files/alice/mcp", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/files/alice/out.txt", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/files/alice/mcp/a.txt", &sroh).await,
            StatusCode::FORBIDDEN
        );

        // PROPPATCH: allowed strictly inside scope for writable; 403 on scope root, outside, or read-only.
        let fav = r#"<d:propertyupdate xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:set><d:prop><oc:favorite>1</oc:favorite></d:prop></d:set></d:propertyupdate>"#;
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/mcp/a.txt", &sh, fav)
                .await
                .0,
            StatusCode::MULTI_STATUS
        );
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/mcp", &sh, fav)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/mcp/a.txt", &sroh, fav)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/out.txt", &roh, fav)
                .await
                .0,
            StatusCode::FORBIDDEN
        );

        // COPY & MOVE boundaries.
        let mv_out = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/escaped.txt"),
        ];
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/files/alice/mcp/a.txt", &mv_out).await,
            StatusCode::FORBIDDEN
        );
        let mv_scope = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp/renamed"),
        ];
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/files/alice/mcp", &mv_scope).await,
            StatusCode::FORBIDDEN
        );
        let cp_in = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp/stolen.txt"),
        ];
        assert_eq!(
            status(app, "COPY", "/remote.php/dav/files/alice/out.txt", &cp_in).await,
            StatusCode::FORBIDDEN
        );
        let cp_ok = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp/b.txt"),
        ];
        assert_eq!(
            status(app, "COPY", "/remote.php/dav/files/alice/mcp/a.txt", &cp_ok).await,
            StatusCode::CREATED
        );
        let mv_ok = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp/c.txt"),
        ];
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/files/alice/mcp/b.txt", &mv_ok).await,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/files/alice/mcp/c.txt", &sh).await,
            StatusCode::NO_CONTENT
        );
        let cp_ro = [
            A,
            ("authorization", ro.as_str()),
            ("destination", "/remote.php/dav/files/alice/out-cp.txt"),
        ];
        assert_eq!(
            status(app, "COPY", "/remote.php/dav/files/alice/out.txt", &cp_ro).await,
            StatusCode::FORBIDDEN
        );

        // GET / HEAD / PROPFIND boundaries & permissions.
        let pf_props = r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:ocs="http://open-collaboration-services.org/ns"><d:prop><oc:permissions/><ocs:share-permissions/><oc:share-types/></d:prop></d:propfind>"#;
        // Authorization runs before path-shape (405) or body-parse (400) checks on PUT /, MKCOL /, and PROPPATCH.
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/", &roh, "x").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/files/alice/", &sh, "x").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/", &roh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/mcp/a.txt", &sroh, "<bad")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PROPPATCH", "/remote.php/dav/files/alice/out.txt", &sh, "<bad")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        // COPY overwrite onto the scope directory itself -> 403.
        let cp_onto_scope = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp"),
            ("overwrite", "T"),
        ];
        assert_eq!(
            status(app, "COPY", "/remote.php/dav/files/alice/mcp/a.txt", &cp_onto_scope).await,
            StatusCode::FORBIDDEN
        );
        // Regular file at scope path reports read-only `G` permissions (cannot be overwritten/deleted).
        let file_scope = mk_tok(&t_alpha, "alice", "file-scope", false, Some("out.txt"));
        let (s, _, body) = call(
            app,
            "PROPFIND",
            "/remote.php/dav/files/alice/out.txt",
            &[A, ("authorization", file_scope.as_str()), ("depth", "0")],
            pf_props,
        )
        .await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(
            body.contains("<oc:permissions>G</oc:permissions>") && !body.contains("GDNVW"),
            "{body}"
        );
        // Same-tenant other user (`bob`) is isolated from `alice`'s restricted tokens.
        e.state.db.user_add(&t_alpha, "bob", "h", false).unwrap();
        std::fs::create_dir(e.a_root.path().join("bob")).unwrap();
        crate::fs::Root::open_dir(&e.a_root.path().join("bob"))
            .unwrap()
            .ensure_layout()
            .unwrap();
        let bob_scoped = mk_tok(&t_alpha, "bob", "bob-mcp", false, Some("mcp"));
        assert_eq!(
            status(
                app,
                "GET",
                "/remote.php/dav/files/alice/mcp/a.txt",
                &[A, ("authorization", bob_scoped.as_str())]
            )
            .await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/bob/mcp/a.txt", &sh).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(app, "HEAD", "/remote.php/dav/files/alice/", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/out.txt", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/mcp2/sib.txt", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/mcp/a.txt", &sh).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/mcp/a.txt", &sroh).await,
            StatusCode::OK
        );
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/out.txt", &roh).await,
            StatusCode::OK
        );
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/files/alice/",
                &[A, ("authorization", scoped.as_str()), ("depth", "1")],
                pf_props
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/files/alice/mcp2",
                &[A, ("authorization", scoped.as_str()), ("depth", "1")],
                pf_props
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/files/alice/Work",
                &[A, ("authorization", nested.as_str()), ("depth", "1")],
                pf_props
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (s, _, body) = call(
            app,
            "PROPFIND",
            "/remote.php/dav/files/alice/mcp",
            &[A, ("authorization", scoped.as_str()), ("depth", "1")],
            pf_props,
        )
        .await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("<oc:permissions>GCK</oc:permissions>"), "{body}");
        assert!(body.contains("<oc:permissions>GDNVW</oc:permissions>"), "{body}");
        assert!(body.contains("share-permissions") && body.contains(">0<"), "{body}");
        // Direct Depth:0 PROPFIND on a child inside the scope is NOT a scope root (keeps full GDNVW).
        let (s, _, body) = call(
            app,
            "PROPFIND",
            "/remote.php/dav/files/alice/mcp/a.txt",
            &[A, ("authorization", scoped.as_str()), ("depth", "0")],
            pf_props,
        )
        .await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("<oc:permissions>GDNVW</oc:permissions>"), "{body}");
        let (s, _, body) = call(
            app,
            "PROPFIND",
            "/remote.php/dav/files/alice/mcp",
            &[A, ("authorization", scoped_ro.as_str()), ("depth", "1")],
            pf_props,
        )
        .await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(
            body.contains("<oc:permissions>G</oc:permissions>") && !body.contains("GDNVW"),
            "{body}"
        );

        // Chunked uploads: read-only refused; scoped allowed into `mcp/` only; staging isolated across scopes!
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/ro-up", &roh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/sro-up", &sroh).await,
            StatusCode::FORBIDDEN
        );
        let bad_dest = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/out.bin"),
        ];
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/sc-bad", &bad_dest).await,
            StatusCode::FORBIDDEN
        );
        let ok_dest = [
            A,
            ("authorization", scoped.as_str()),
            ("destination", "/remote.php/dav/files/alice/mcp/up.bin"),
        ];
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/sc-ok", &ok_dest).await,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/uploads/alice/sc-ok/00001", &sh, "chunk")
                .await
                .0,
            StatusCode::CREATED
        );
        // Assemble outside scope -> 403; assemble inside scope -> 201.
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/uploads/alice/sc-ok/.file", &bad_dest).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/uploads/alice/sc-ok/.file", &ok_dest).await,
            StatusCode::CREATED
        );

        // Cross-scope upload poisoning refused in both directions!
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/full-up", &fh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/uploads/alice/full-up/00001", &sh, "evil")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/uploads/alice/full-up",
                &[A, ("authorization", scoped.as_str()), ("depth", "1")],
                ""
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/uploads/alice/full-up", &sh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "MOVE", "/remote.php/dav/uploads/alice/full-up/.file", &ok_dest).await,
            StatusCode::FORBIDDEN
        );
        // Scoped pre-created upload ID cannot be touched by unrestricted client either.
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/pre-sc", &sh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/uploads/alice/pre-sc", &fh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(app, "PUT", "/remote.php/dav/uploads/alice/pre-sc/00001", &fh, "x")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/uploads/alice/pre-sc", &fh).await,
            StatusCode::FORBIDDEN
        );

        // WebDAV SEARCH: scoped token only sees entries inside `mcp/`.
        let search_body = r#"<d:searchrequest xmlns:d="DAV:"><d:basicsearch><d:select><d:prop><d:displayname/></d:prop></d:select><d:from><d:scope><d:href>/files/alice</d:href></d:scope></d:from><d:where><d:like><d:prop><d:displayname/></d:prop><d:literal>%.txt%</d:literal></d:like></d:where></d:basicsearch></d:searchrequest>"#;
        let (s, _, body) = call(app, "SEARCH", "/remote.php/dav", &sh, search_body).await;
        assert_eq!(s, StatusCode::MULTI_STATUS);
        assert!(body.contains("/mcp/a.txt"), "{body}");
        assert!(
            !body.contains("out.txt") && !body.contains("sib.txt") && !body.contains("other.txt"),
            "{body}"
        );

        // WebDAV Trashbin: scoped refused on all methods; read-only unscoped PROPFIND ok, MOVE/DELETE 403.
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/trashbin/alice/trash",
                &[A, ("authorization", scoped.as_str()), ("depth", "1")],
                ""
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/trashbin/alice/trash", &sh).await,
            StatusCode::FORBIDDEN
        );
        let (s, h, _) = call(app, "OPTIONS", "/remote.php/dav/trashbin/alice/trash", &roh, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h.get("allow").unwrap(), "OPTIONS, PROPFIND");
        assert_eq!(
            call(
                app,
                "PROPFIND",
                "/remote.php/dav/trashbin/alice/trash",
                &[A, ("authorization", ro.as_str()), ("depth", "1")],
                ""
            )
            .await
            .0,
            StatusCode::MULTI_STATUS
        );
        assert_eq!(
            status(app, "DELETE", "/remote.php/dav/trashbin/alice/trash", &roh).await,
            StatusCode::FORBIDDEN
        );

        // Cross-tenant isolation: beta scoped token cannot access alpha's `mcp/a.txt`.
        assert_eq!(
            status(app, "GET", "/remote.php/dav/files/alice/mcp/a.txt", &bh).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(
                app,
                "GET",
                "/remote.php/dav/files/alice/mcp/a.txt",
                &[A, ("authorization", beta_scoped.as_str())]
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn restricted_tokens_nc_preview_shares_and_notes() {
        use crate::nc::thumb::tests::png_rgba;
        let e = env();
        let app = &e.app;
        let t_alpha = e.state.registry.by_name("alpha").unwrap();
        let sp = |s: &str| crate::fs::SafePath::new(s).unwrap();
        let mk_tok = |label: &str, ro: bool, scope: Option<&str>| {
            let access = crate::auth::TokenAccess::new(ro, scope.into_iter().map(sp).collect());
            basic(
                "alice",
                &crate::auth::new_app_password_with_access(&e.state.db, &t_alpha, "alice", label, &access).unwrap(),
            )
        };
        let full = mk_tok("full", false, None);
        let ro = mk_tok("ro", true, None);
        let mcp = mk_tok("mcp", false, Some("mcp"));
        let notes_rw = mk_tok("notes-rw", false, Some("Notes"));
        let notes_ro = mk_tok("notes-ro", true, Some("Notes"));

        let fh = [A, ("authorization", full.as_str())];
        let roh = [A, ("authorization", ro.as_str())];
        let mh = [A, ("authorization", mcp.as_str())];
        let nrh = [A, ("authorization", notes_rw.as_str())];
        let nroh = [A, ("authorization", notes_ro.as_str())];

        // 1. Thumbnails (/index.php/core/preview): scoped key cannot probe fileIds outside its scope.
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp", &fh).await,
            StatusCode::CREATED
        );
        assert_eq!(
            status(app, "MKCOL", "/remote.php/dav/files/alice/mcp2", &fh).await,
            StatusCode::CREATED
        );
        let (_, h_in) = send(
            app,
            "PUT",
            "/remote.php/dav/files/alice/mcp/in.png",
            &fh,
            &png_rgba(40, 40),
        )
        .await;
        let (_, h_out) = send(
            app,
            "PUT",
            "/remote.php/dav/files/alice/out.png",
            &fh,
            &png_rgba(40, 40),
        )
        .await;
        let (_, h_sib) = send(
            app,
            "PUT",
            "/remote.php/dav/files/alice/mcp2/sib.png",
            &fh,
            &png_rgba(40, 40),
        )
        .await;
        let id_in = h_in.get("oc-fileid").unwrap().to_str().unwrap();
        let id_out = h_out.get("oc-fileid").unwrap().to_str().unwrap();
        let id_sib = h_sib.get("oc-fileid").unwrap().to_str().unwrap();

        assert_eq!(
            status(
                app,
                "GET",
                &format!("/index.php/core/preview?fileId={id_in}&x=32&y=32"),
                &mh
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            status(
                app,
                "GET",
                &format!("/index.php/core/preview?fileId={id_out}&x=32&y=32"),
                &mh
            )
            .await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(
                app,
                "GET",
                &format!("/index.php/core/preview?fileId={id_sib}&x=32&y=32"),
                &mh
            )
            .await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(
                app,
                "GET",
                &format!("/index.php/core/preview?fileId={id_out}&x=32&y=32"),
                &roh
            )
            .await,
            StatusCode::OK
        );

        // 2. OCS Shares (v1 and v2): restricted keys get bare HTTP 403 (never OCS v1 HTTP 200!).
        let (s, _, b) = call(
            app,
            "POST",
            "/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json",
            &fh,
            "path=/mcp/in.png&shareType=3&permissions=1",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let share_id = serde_json::from_str::<serde_json::Value>(&b).unwrap()["ocs"]["data"]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        for ver in ["v1", "v2"] {
            let base = format!("/ocs/{ver}.php/apps/files_sharing/api/v1/shares");
            let one = format!("{base}/{share_id}");
            assert_eq!(status(app, "GET", &base, &roh).await, StatusCode::OK);
            assert_eq!(status(app, "GET", &one, &roh).await, StatusCode::OK);
            assert_eq!(
                call(app, "POST", &base, &roh, "path=/out.png&shareType=3&permissions=1")
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(call(app, "PUT", &one, &roh, "label=x").await.0, StatusCode::FORBIDDEN);
            assert_eq!(status(app, "DELETE", &one, &roh).await, StatusCode::FORBIDDEN);
            assert_eq!(status(app, "GET", &base, &mh).await, StatusCode::FORBIDDEN);
            assert_eq!(status(app, "GET", &one, &mh).await, StatusCode::FORBIDDEN);
            assert_eq!(
                call(app, "POST", &base, &mh, "path=/mcp/in.png&shareType=3&permissions=1")
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(call(app, "PUT", &one, &mh, "label=x").await.0, StatusCode::FORBIDDEN);
            assert_eq!(status(app, "DELETE", &one, &mh).await, StatusCode::FORBIDDEN);
        }

        // 3. OCS capabilities: notes_path hidden when outside scope, shown when covered.
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &mh, "").await;
        assert_eq!(s, StatusCode::OK);
        assert!(serde_json::from_str::<serde_json::Value>(&b).unwrap()["ocs"]["data"]["capabilities"]["notes"]["notes_path"].is_null());
        let (s, _, b) = call(app, "GET", "/ocs/v2.php/cloud/capabilities?format=json", &nrh, "").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&b).unwrap()["ocs"]["data"]["capabilities"]["notes"]["notes_path"],
            "Notes"
        );

        // 4. Notes API: uncovered scope -> 403; covered writable -> CRUD ok, PUT /settings 403; read-only -> GET readonly:true, writes 403.
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/notes", &mh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/settings", &mh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "POST",
                "/index.php/apps/notes/api/v1/notes",
                &mh,
                r#"{"content":"x"}"#
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "PUT",
                "/index.php/apps/notes/api/v1/settings",
                &mh,
                r#"{"notesPath":"mcp"}"#
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        let (s, _, b) = call(
            app,
            "POST",
            "/index.php/apps/notes/api/v1/notes",
            &nrh,
            r#"{"title":"Hi","content":"Body"}"#,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let nid = serde_json::from_str::<serde_json::Value>(&b).unwrap()["id"]
            .as_u64()
            .unwrap();
        assert_eq!(
            status(app, "GET", &format!("/index.php/apps/notes/api/v1/notes/{nid}"), &mh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{nid}"),
                &mh,
                r#"{"content":"x"}"#
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "DELETE", &format!("/index.php/apps/notes/api/v1/notes/{nid}"), &mh).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(app, "GET", "/index.php/apps/notes/api/v1/settings", &nrh).await,
            StatusCode::OK
        );
        assert_eq!(
            call(
                app,
                "PUT",
                "/index.php/apps/notes/api/v1/settings",
                &nrh,
                r#"{"notesPath":"Other"}"#
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );

        for h in [&roh, &nroh] {
            let (s, _, b) = call(app, "GET", "/index.php/apps/notes/api/v1/notes", h, "").await;
            assert_eq!(s, StatusCode::OK);
            let arr: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
            assert_eq!(arr[0]["readonly"], true);
            let (s, _, b) = call(app, "GET", &format!("/index.php/apps/notes/api/v1/notes/{nid}"), h, "").await;
            assert_eq!(s, StatusCode::OK);
            assert_eq!(serde_json::from_str::<serde_json::Value>(&b).unwrap()["readonly"], true);
            assert_eq!(
                status(app, "GET", "/index.php/apps/notes/api/v1/settings", h).await,
                StatusCode::OK
            );
            assert_eq!(
                call(
                    app,
                    "POST",
                    "/index.php/apps/notes/api/v1/notes",
                    h,
                    r#"{"content":"x"}"#
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                call(
                    app,
                    "PUT",
                    &format!("/index.php/apps/notes/api/v1/notes/{nid}"),
                    h,
                    r#"{"content":"x"}"#
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                status(app, "DELETE", &format!("/index.php/apps/notes/api/v1/notes/{nid}"), h).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                call(
                    app,
                    "PUT",
                    "/index.php/apps/notes/api/v1/settings",
                    h,
                    r#"{"notesPath":"Other"}"#
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
        }

        assert_eq!(
            call(
                app,
                "PUT",
                &format!("/index.php/apps/notes/api/v1/notes/{nid}"),
                &nrh,
                r#"{"content":"Updated"}"#
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            status(
                app,
                "DELETE",
                &format!("/index.php/apps/notes/api/v1/notes/{nid}"),
                &nrh
            )
            .await,
            StatusCode::OK
        );

        // Narrower (`Notes/Sub`) or sibling (`Notes2`) scope does not cover `Notes`.
        for bad_scope in ["Notes/Sub", "Notes2"] {
            let tok = mk_tok(bad_scope, false, Some(bad_scope));
            let bh = [A, ("authorization", tok.as_str())];
            assert_eq!(
                status(app, "GET", "/index.php/apps/notes/api/v1/notes", &bh).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                status(app, "GET", "/index.php/apps/notes/api/v1/settings", &bh).await,
                StatusCode::FORBIDDEN
            );
        }
    }

    #[test]
    fn body_too_slow_boundaries() {
        assert_eq!(BODY_MIN_BYTES_PER_SEC, 4096);
        let grace = BODY_RATE_GRACE;
        // Below grace: never cut, even with 0 bytes.
        assert!(!body_too_slow(Duration::ZERO, 0));
        assert!(!body_too_slow(grace - Duration::from_millis(1), 0));
        // At grace: exact minimum rate passes, 1 byte below is cut, 1 byte above passes.
        let at_grace = grace.as_secs() * BODY_MIN_BYTES_PER_SEC;
        assert!(body_too_slow(grace, at_grace - 1));
        assert!(!body_too_slow(grace, at_grace));
        assert!(!body_too_slow(grace, at_grace + 1));
        // Long legitimate slow upload (1 h at exact minimum rate) passes; 1 byte below is cut.
        let one_hour = Duration::from_secs(3600);
        let at_hour = 3600 * BODY_MIN_BYTES_PER_SEC;
        assert!(body_too_slow(one_hour, at_hour - 1));
        assert!(!body_too_slow(one_hour, at_hour));
    }

    #[test]
    fn ip_slots_boundaries_and_ipv6_prefix() {
        let slots = IpSlots::new(2);
        let v4_a: IpAddr = "198.51.100.1".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.2".parse().unwrap();
        let v6_a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6_a2: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:1:3::1".parse().unwrap();

        let g1 = slots.try_acquire(v4_a);
        assert!(g1.is_some());
        let g2 = slots.try_acquire(v4_a);
        assert!(g2.is_some());
        // Above limit for v4_a.
        assert!(slots.try_acquire(v4_a).is_none());
        // Independent IPv4 still succeeds.
        let gb = slots.try_acquire(v4_b);
        assert!(gb.is_some());
        // Dropping one frees a slot for v4_a.
        drop(g1);
        let g3 = slots.try_acquire(v4_a);
        assert!(g3.is_some());
        assert!(slots.try_acquire(v4_a).is_none());

        // IPv6 addresses in the same /64 share one budget; another /64 is independent.
        let g6_1 = slots.try_acquire(v6_a1);
        let g6_2 = slots.try_acquire(v6_a2);
        assert!(g6_1.is_some() && g6_2.is_some());
        assert!(slots.try_acquire(v6_a1).is_none());
        assert!(slots.try_acquire(v6_a2).is_none());
        let g6_other = slots.try_acquire(v6_other);
        assert!(g6_other.is_some());

        drop((g2, g3, gb, g6_1, g6_2, g6_other));
        assert!(slots.map().is_empty(), "all released slots must be pruned");
    }

    /// A client trickling 1 byte every 20 s (always inside `BODY_IDLE`) is cut once past `BODY_RATE_GRACE`.
    #[tokio::test]
    async fn trickled_upload_is_cut() {
        let e = env();
        let auth = basic("alice", &token(&e, "alpha"));
        let trickle = futures_util::stream::unfold(0u32, |n| async move {
            if n > 0 {
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
            Some((Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"x")), n + 1))
        });
        let req = axum::http::Request::put("/remote.php/dav/files/alice/trickle.bin")
            .header(A.0, A.1)
            .header("authorization", auth)
            .body(Body::from_stream(trickle))
            .unwrap();
        tokio::time::pause();
        let r = e.app.clone().oneshot(req).await.unwrap();
        tokio::time::resume();
        assert!(r.status().is_client_error(), "{}", r.status());
        let disk = e.a_root.path().join("alice");
        assert!(!disk.join("trickle.bin").exists());
        assert_eq!(std::fs::read_dir(disk.join(".beastbox-tmp")).unwrap().count(), 0);
    }

    /// One client IP cannot monopolize the server beyond `MAX_INFLIGHT_PER_IP`, while other IPs and other tenants
    /// keep getting served; releasing the held requests restores access for that IP.
    #[tokio::test]
    async fn per_ip_inflight_limit_is_enforced_and_isolated() {
        let e = env();
        let auth = basic("alice", &token(&e, "alpha"));
        let (tx, mut rx) = tokio::sync::broadcast::channel::<()>(1);
        let mut handles = Vec::with_capacity(MAX_INFLIGHT_PER_IP);
        for i in 0..MAX_INFLIGHT_PER_IP {
            let app = e.app.clone();
            let auth = auth.clone();
            let mut stop = tx.subscribe();
            let body_stream = futures_util::stream::once(async move {
                let _ = stop.recv().await;
                Err::<axum::body::Bytes, std::io::Error>(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            });
            let req = axum::http::Request::put(format!("/remote.php/dav/files/alice/hold-{i}.bin"))
                .header(A.0, A.1)
                .header("x-real-ip", "198.51.100.10")
                .header("authorization", auth)
                .body(Body::from_stream(body_stream))
                .unwrap();
            handles.push(tokio::spawn(async move { app.oneshot(req).await.unwrap() }));
        }
        // Wait until all MAX_INFLIGHT_PER_IP requests have entered resolve_tenant and are awaiting their body.
        tokio::task::yield_now().await;
        for _ in 0..20 {
            if status(&e.app, "GET", "/status.php", &[A, ("x-real-ip", "198.51.100.10")]).await
                == StatusCode::TOO_MANY_REQUESTS
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (s, h) = send(&e.app, "GET", "/status.php", &[A, ("x-real-ip", "198.51.100.10")], b"").await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(h["retry-after"], "5");
        // Another IP on the same tenant and on the other tenant still succeed.
        assert_eq!(
            status(&e.app, "GET", "/status.php", &[A, ("x-real-ip", "198.51.100.11")]).await,
            StatusCode::OK
        );
        assert_eq!(
            status(
                &e.app,
                "GET",
                "/status.php",
                &[("host", "cloud.beta.example"), ("x-real-ip", "198.51.100.11")]
            )
            .await,
            StatusCode::OK
        );
        // Release all held requests and verify IP 198.51.100.10 is served again.
        let _ = tx.send(());
        let _ = rx.try_recv();
        for h in handles {
            let _ = h.await;
        }
        assert_eq!(
            status(&e.app, "GET", "/status.php", &[A, ("x-real-ip", "198.51.100.10")]).await,
            StatusCode::OK
        );
    }

    /// OCS share creation on a nonexistent path must not expose raw OS error strings.
    #[tokio::test]
    async fn ocs_share_missing_path_does_not_leak_os_error() {
        let e = env();
        let auth = basic("alice", &token(&e, "alpha"));
        let (s, _, body) = call(
            &e.app,
            "POST",
            "/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json",
            &[A, ("authorization", auth.as_str())],
            "path=/does-not-exist.txt&shareType=3&permissions=1",
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(body.contains("Item not found"), "{body}");
        assert!(!body.contains("os error") && !body.contains("No such file"), "{body}");
    }

    proptest::proptest! {
        #[test]
        fn body_rate_guard_is_monotonic(
            elapsed_ms in 0u64..=3_600_000,
            extra_ms in 0u64..=600_000,
            received in 0u64..=100_000_000,
            extra_bytes in 0u64..=10_000_000,
        ) {
            let d1 = Duration::from_millis(elapsed_ms);
            let d2 = Duration::from_millis(elapsed_ms.saturating_add(extra_ms));
            if d1 < BODY_RATE_GRACE {
                proptest::prop_assert!(!body_too_slow(d1, received));
            }
            // More bytes at the same elapsed time never turns an accepted body into too slow.
            if !body_too_slow(d1, received) {
                proptest::prop_assert!(!body_too_slow(d1, received.saturating_add(extra_bytes)));
            }
            // More elapsed time with the same bytes never turns a too-slow body into accepted.
            if body_too_slow(d1, received) {
                proptest::prop_assert!(body_too_slow(d2, received));
            }
        }

        #[test]
        fn ip_slots_never_exceed_limit_and_clean_up(
            limit in 1usize..=8,
            ops in proptest::collection::vec((0u8..6, proptest::bool::ANY), 1..80),
        ) {
            let addrs: [IpAddr; 6] = [
                "198.51.100.1".parse().unwrap(),
                "198.51.100.2".parse().unwrap(),
                "2001:db8:1:2::1".parse().unwrap(),
                "2001:db8:1:2::2".parse().unwrap(),
                "2001:db8:1:3::1".parse().unwrap(),
                "::ffff:198.51.100.1".parse().unwrap(),
            ];
            let slots = IpSlots::new(limit);
            let mut held: Vec<Vec<IpSlot<'_>>> = (0..addrs.len()).map(|_| Vec::new()).collect();
            for (idx, acquire) in ops {
                let i = usize::from(idx);
                if acquire {
                    if let Some(g) = slots.try_acquire(addrs[i]) {
                        held[i].push(g);
                    }
                } else {
                    held[i].pop();
                }
                for &count in slots.map().values() {
                    proptest::prop_assert!(count >= 1 && count <= limit);
                }
            }
            drop(held);
            proptest::prop_assert!(slots.map().is_empty());
        }
    }
}

//! Private Prometheus text exposition.

use axum::Router;
use axum::http::header;
use axum::routing::get;
use std::time::Instant;

pub fn router(started: Instant) -> Router {
    Router::new().route(
        "/metrics",
        get(move || async move {
            let uptime = started.elapsed().as_secs_f64();
            (
                [
                    (header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                format!(
                    "# HELP beastbox_process_uptime_seconds Time since the Beastbox listener started.\n\
                     # TYPE beastbox_process_uptime_seconds gauge\n\
                     beastbox_process_uptime_seconds {uptime}\n"
                ),
            )
        }),
    )
}

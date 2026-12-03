//! Web session cookies, sign-in gates, CSRF checks, same-site origin guards, and re-authentication (`Reproof`).

use super::{WELCOME, lang, message, see_other};
use crate::auth::{self, UserCtx};
use crate::http::{App, Base, ClientIp, blocking, form_field};
use crate::i18n::Lang;
use crate::tenant::TenantCtx;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then_some(v)
        })
}

/// A cookie's name: `__Host-` prefix (exact host, `Secure`, `Path=/`, §4.1) except on the HTTP test bench (`insecure_cookies`).
pub(crate) fn cookie_name(app: &App, base: &str) -> String {
    if app.settings.insecure_cookies {
        format!("bb{base}")
    } else {
        format!("__Host-bb{base}")
    }
}

pub(crate) fn set_cookie(app: &App, name: &str, value: &str, max_age: i64) -> String {
    let secure = if app.settings.insecure_cookies { "" } else { "; Secure" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// User logged in through a web session.
pub(crate) struct WebUser {
    pub u: UserCtx,
    pub csrf: String,
    pub(super) secret: String,
    /// Where the session must go before anything else (`None`: it opens the application). Only that page and
    /// `/logout` accept it.
    pub(crate) gate: Option<&'static str>,
    /// Two-step verification on for the account.
    pub(super) totp: bool,
    /// Hidden files (name starting with `.`) shown in the web pages: the `hidden` cookie (`1`), hidden by default.
    pub(crate) show_hidden: bool,
    /// The account has a password, and when this session was opened: what `Reproof` asks again.
    pub(crate) has_password: bool,
    pub(crate) signed_in: i64,
}

/// Second step of the sign-in (two-step verification).
pub(crate) const LOGIN_CODE: &str = "/login/code";
/// Setting up two-step verification required by the tenant.
pub(super) const TOTP_SETUP: &str = "/web/2fa-setup";

/// The page a session must go through first, in this order: the code (password alone is not enough), then the
/// password set by the administrator, then two-step verification required by the tenant.
fn gate(app: &App, t: &TenantCtx, row: &crate::db::SessionRow) -> Option<&'static str> {
    if row.pending {
        Some(LOGIN_CODE)
    } else if row.must_change {
        Some(WELCOME)
    } else if !row.totp
        && app.settings.two_factor(t.name()) == crate::config::TwoFactor::Required
        && !t.provider_second_factor()
    {
        Some(TOTP_SETUP)
    } else {
        None
    }
}

/// The session, whatever its state: only for the pages behind a gate (code, welcome, setup) and `/logout`.
pub(crate) async fn session_any(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap) -> Option<WebUser> {
    let secret = cookie(h, &cookie_name(app, "sess"))?.to_owned();
    let (app2, t2, s2) = (app.clone(), t.clone(), secret.clone());
    match blocking(move || auth::session_user(&app2.db, &t2, &s2)).await {
        Ok(Ok(Some((u, row)))) => Some(WebUser {
            csrf: auth::csrf_token(t, &secret),
            u,
            secret,
            gate: gate(app, t, &row),
            totp: row.totp,
            show_hidden: cookie(h, &cookie_name(app, "hidden")) == Some("1"),
            has_password: row.has_password,
            signed_in: row.created,
        }),
        Ok(Err(e)) => {
            tracing::error!(tenant = t.name(), "session read failed: {e}");
            None
        }
        _ => None,
    }
}

/// A session that opens the application (no gate left).
pub(super) async fn session(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap) -> Option<WebUser> {
    session_any(app, t, h).await.filter(|w| w.gate.is_none())
}

/// Session required: otherwise redirect to the login (pages) — the caller chooses — or to its gate.
pub(super) async fn need(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap) -> Result<WebUser, Response> {
    match session_any(app, t, h).await {
        Some(WebUser { gate: Some(g), .. }) => Err(see_other(g)),
        Some(w) => Ok(w),
        None => Err(see_other("/login")),
    }
}

/// The session behind gate `g`: the session itself, or where to send it (its own gate, the files, the login).
pub(super) async fn need_gate(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap, g: &str) -> Result<WebUser, Response> {
    match session_any(app, t, h).await {
        Some(w) if w.gate == Some(g) => Ok(w),
        Some(WebUser { gate: Some(other), .. }) => Err(see_other(other)),
        Some(_) => Err(see_other("/web/files/")),
        None => Err(see_other("/login")),
    }
}

/// Modifying form: session and CSRF token required (§8).
/// What an action that hands out lasting access (an app password: Login Flow, the mobile app's QR code, the Account page)
/// asks again besides the session, so that a stolen or borrowed session, or a phished click, is not enough: the
/// password when the account has one; otherwise (single sign-on) a code when two-step verification is on; otherwise a
/// sign-in of less than `FRESH_SIGN_IN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reproof {
    Password,
    Code,
    FreshSignIn,
}

/// How recent a sign-in must be when the account has neither a password nor two-step verification.
pub(crate) const FRESH_SIGN_IN: i64 = 5 * 60;

impl WebUser {
    /// What this session's account is asked again (`Reproof`).
    pub(crate) fn reproof(&self) -> Reproof {
        Reproof::of(self.has_password, self.totp)
    }
}

impl Reproof {
    pub(crate) fn of(has_password: bool, totp: bool) -> Self {
        match (has_password, totp) {
            (true, _) => Reproof::Password,
            (false, true) => Reproof::Code,
            (false, false) => Reproof::FreshSignIn,
        }
    }

    /// The form field it reads ("" when nothing is typed).
    pub(crate) fn field(self) -> &'static str {
        match self {
            Reproof::Password => "password",
            Reproof::Code => "code",
            Reproof::FreshSignIn => "",
        }
    }
}

/// Why a `Reproof` was not given.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unproven {
    /// Missing or wrong (a wrong one counts as an authentication failure).
    Wrong,
    TooMany,
    /// The sign-in is too old: sign in again (`sign_in_again`).
    Stale,
    Busy,
}

/// Has this browser already signed in to `user` in `t` (`__Host-bbknown`, M2)? Exempts the owner's known device
/// from the per-account password lockout so anonymous `/login` spam cannot lock them out. Rotates on password change.
pub(super) async fn is_known_device(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap, user: &str) -> bool {
    let Some(val) = cookie(h, &cookie_name(app, "known")).map(str::to_owned) else {
        return false;
    };
    let (app, t, user) = (app.clone(), t.clone(), user.to_owned());
    matches!(
        blocking(move || {
            Ok::<_, crate::Error>(
                app.db
                    .user_password_hash(&t, &user)?
                    .is_some_and(|hash| auth::known_device_ok(&t, &user, &hash, &val)),
            )
        })
        .await,
        Ok(Ok(true))
    )
}

/// Checks the `Reproof` of `w` against the form `body` (`now`: Unix time). Failures count like a sign-in's: per IP,
/// and per account (password — exempted on a known device — or code).
pub(crate) async fn reproof(
    app: &Arc<App>,
    w: &WebUser,
    h: &HeaderMap,
    ip: ClientIp,
    body: &[u8],
    now: i64,
) -> Result<(), Unproven> {
    let t = w.u.tenant().clone();
    let kind = w.reproof();
    if kind == Reproof::FreshSignIn {
        return if now.saturating_sub(w.signed_in) <= FRESH_SIGN_IN {
            Ok(())
        } else {
            Err(Unproven::Stale)
        };
    }
    let known = is_known_device(app, &t, h, w.u.user()).await;
    if t.failures().ip_blocked(ip.0)
        || (kind == Reproof::Password && t.failures().account_blocked(w.u.user()) && !known)
        || (kind == Reproof::Code && t.failures().code_blocked(w.u.user()))
    {
        return Err(Unproven::TooMany);
    }
    let Some(given) = form_field(body, kind.field()).filter(|g| !g.is_empty()) else {
        return Err(Unproven::Wrong);
    };
    let _permit = match kind {
        Reproof::Password => match tokio::time::timeout(Duration::from_secs(2), app.argon.acquire()).await {
            Ok(Ok(p)) => Some(p),
            _ => return Err(Unproven::Busy),
        },
        _ => None,
    };
    let (app2, u) = (app.clone(), w.u.clone());
    let ok = blocking(move || -> crate::Result<bool> {
        let (db, t, user) = (&app2.db, u.tenant(), u.user());
        Ok(match kind {
            Reproof::Password => auth::verify_human(db, t, user, &given, &app2.dummy_hash)?.is_some(),
            _ => auth::verify_second(db, t, user, &given, u64::try_from(now).unwrap_or(0))? != auth::Second::Wrong,
        })
    })
    .await;
    match ok {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => {
            tracing::warn!(tenant = t.name(), ip = %ip.0, user = w.u.user(), "proof asked again: wrong");
            t.failures().record_ip(ip.0);
            match kind {
                Reproof::Password => t.failures().record_account(w.u.user()),
                Reproof::Code => t.failures().record_code(w.u.user()),
                Reproof::FreshSignIn => {}
            }
            Err(Unproven::Wrong)
        }
        _ => Err(Unproven::Busy),
    }
}

/// The sign-in is too old for what was asked: this session ends, and the sign-in page comes back to `next`.
pub(crate) async fn sign_in_again(app: &Arc<App>, w: &WebUser, next: &str) -> Response {
    let (app2, t, secret) = (app.clone(), w.u.tenant().clone(), w.secret.clone());
    let _ = blocking(move || auth::end_session(&app2.db, &t, &secret)).await;
    let c = set_cookie(app, &cookie_name(app, "sess"), "", 0);
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, format!("/login?next={next}")),
            (header::SET_COOKIE, c),
        ],
    )
        .into_response()
}

/// A form posted from another site (F1: a forged sign-in into the attacker's account, or a forged use of a link).
/// `Sec-Fetch-Site`, set by the browser and not forgeable by a page, decides alone when present (`same-origin`/`none`
/// pass, even if a browser also sends `Origin: null`). `Origin` is the fallback for browsers/contexts without Fetch
/// Metadata (older Safari/WebView, plain-HTTP test bench): with `Referrer-Policy: same-origin` our own forms send the
/// real origin, while `null` and any other origin are refused.
/// A client that sends neither (CLI, sync tools) is not a browser to protect, it is let through.
pub(crate) fn from_another_site(h: &HeaderMap, base: &Base) -> bool {
    if let Some(s) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return s != "same-origin" && s != "none";
    }
    h.get(header::ORIGIN)
        .is_some_and(|o| o.to_str().ok() != Some(base.0.as_str()))
}

/// Refusal of a form posted from another site: nothing done, nothing set.
pub(crate) fn other_site_refused(lang: Lang) -> Response {
    message(
        lang,
        StatusCode::FORBIDDEN,
        lang.t("Refused"),
        lang.t("This form must be sent from this site's own page."),
        "/login",
    )
}

/// The CSRF token received (form field or header) is the session's, compared in constant time.
pub(crate) fn csrf_ok(given: Option<&str>, expected: &str) -> bool {
    given.is_some_and(|g| auth::constant_time_eq(g.as_bytes(), expected.as_bytes()))
}

pub(super) async fn need_form(app: &Arc<App>, t: &TenantCtx, h: &HeaderMap, body: &[u8]) -> Result<WebUser, Response> {
    let w = need(app, t, h).await?;
    if !csrf_ok(form_field(body, "csrf").as_deref(), &w.csrf) {
        let lang = lang(app, h);
        return Err(message(
            lang,
            StatusCode::FORBIDDEN,
            lang.t("Refused"),
            lang.t("Invalid form token: reload the page."),
            "/web/files/",
        ));
    }
    Ok(w)
}

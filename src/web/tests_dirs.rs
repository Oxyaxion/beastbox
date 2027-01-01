//! End-to-end coverage for directory versions: ZIP download and confirmed, non-overwriting copy.

use super::tests::{disk, put_snapshot, snapshot_env};
use crate::http::tests::{A, call, status};
use axum::http::StatusCode;

#[tokio::test]
async fn snapshot_versions_directory_zip_copy_and_size_confirmation() {
    let (e, cookie, csrf) = snapshot_env(crate::http::Settings::default()).await;
    let c = [A, ("cookie", cookie.as_str())];
    let stamp = crate::fs::date_stamp(1_798_372_800);
    let (s, _, body) = call(&e.app, "GET", "/web/view/Docs", &c, "").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("id=\"fiche-versions\""), "{body}");
    assert!(body.contains("Directory restores can be large"), "{body}");
    assert!(body.contains("name=\"confirm\""), "{body}");
    assert!(body.contains("Download (ZIP)"), "{body}");
    assert!(body.contains("value=\"daily-2\""), "{body}");
    assert!(!body.contains("value=\"daily-1\""), "{body}");
    assert!(!body.contains("value=\"daily-3\""), "{body}");
    assert!(!body.contains("value=\"replace\""), "{body}");

    // The directory route returns a real ZIP of the selected snapshot.
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri("/web/version/daily-1/Docs");
    for (k, v) in c {
        request = request.header(k, v);
    }
    let response = e
        .app
        .clone()
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/zip");
    // The archive carries the version's date: two versions of one folder do not collide once extracted.
    let zip_name = format!("Docs ({stamp}).zip");
    assert_eq!(
        response.headers()["content-disposition"].to_str().unwrap(),
        format!(
            "attachment; filename*=UTF-8''{}",
            crate::dav::href("", Some(&zip_name), false)
        )
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let zip = tempfile::tempdir().unwrap();
    std::fs::write(zip.path().join("docs.zip"), &bytes).unwrap();
    let old = std::process::Command::new("unzip")
        .arg("-p")
        .arg(zip.path().join("docs.zip"))
        .arg(format!("Docs ({stamp})/old.txt"))
        .output()
        .unwrap();
    assert!(old.status.success(), "{}", String::from_utf8_lossy(&old.stderr));
    assert_eq!(old.stdout, b"old");

    let form = |mode: &str, confirm: bool| {
        format!(
            "csrf={csrf}&snapshot=daily-1&path=Docs&mode={mode}{}",
            if confirm { "&confirm=1" } else { "" }
        )
    };
    assert_eq!(
        call(&e.app, "POST", "/web/version/restore", &c, &form("copy", false))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let existing = format!("Docs ({stamp})");
    assert!(!disk(&e).join(&existing).exists());
    assert_eq!(
        call(&e.app, "POST", "/web/version/restore", &c, &form("replace", true))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    std::fs::create_dir(disk(&e).join(&existing)).unwrap();
    std::fs::write(disk(&e).join(format!("{existing}/keep.txt")), b"keep").unwrap();
    let (s, h, _) = call(&e.app, "POST", "/web/version/restore", &c, &form("copy", true)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let copy_name = format!("Docs ({stamp}) (2)");
    let copy_url = format!("/web/view/{}", crate::dav::href("", Some(&copy_name), false));
    assert_eq!(h["location"].to_str().unwrap(), copy_url);
    assert_eq!(
        std::fs::read(disk(&e).join(format!("{copy_name}/old.txt"))).unwrap(),
        b"old"
    );
    assert_eq!(std::fs::read(disk(&e).join("Docs/current.txt")).unwrap(), b"current");
    assert_eq!(
        std::fs::read(disk(&e).join(format!("{existing}/keep.txt"))).unwrap(),
        b"keep"
    );
    assert!(!disk(&e).join(format!("{copy_name}/current.txt")).exists());

    // Deleted live items stay outside this feature's scope.
    put_snapshot(&disk(&e), "daily-1", "Ghost/old.txt", b"old", 1_798_372_800);
    assert_eq!(
        status(&e.app, "GET", "/web/version/daily-1/Ghost", &c).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/web/version/restore",
            &c,
            &format!("csrf={csrf}&snapshot=daily-1&path=Ghost&mode=copy&confirm=1"),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert!(!disk(&e).join(format!("Ghost ({stamp})")).exists());
}

/// A full disk or an exhausted quota on a restore answers 507, as every other write (§0.2), never a 500.
#[test]
fn snapshot_version_restore_maps_space_errors_to_507() {
    use crate::i18n::Lang;
    use std::io;
    let code = |e: &io::Error| super::restore_page(Lang::En, e).status();
    for raw in [libc::ENOSPC, libc::EDQUOT, libc::EFBIG] {
        assert_eq!(
            code(&io::Error::from_raw_os_error(raw)),
            StatusCode::INSUFFICIENT_STORAGE,
            "{raw}"
        );
    }
    assert_eq!(code(&io::Error::from_raw_os_error(libc::ENOENT)), StatusCode::NOT_FOUND);
    assert_eq!(
        code(&io::Error::other("disk failed")),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[test]
fn snapshot_version_dates_before_the_unix_epoch() {
    let when = std::time::UNIX_EPOCH - std::time::Duration::new(1, 500_000_000);
    assert_eq!(super::unix_seconds(when), -2);
    let when = std::time::UNIX_EPOCH - std::time::Duration::from_secs(2);
    assert_eq!(super::unix_seconds(when), -2);
}

#[tokio::test]
async fn snapshot_versions_reject_type_changes_and_special_files() {
    let (e, cookie, csrf) = snapshot_env(crate::http::Settings::default()).await;
    let c = [A, ("cookie", cookie.as_str())];
    std::fs::write(disk(&e).join("Mismatch"), b"live file").unwrap();
    put_snapshot(&disk(&e), "daily-1", "Mismatch/child.txt", b"old", 1_798_372_800);
    assert_eq!(
        status(&e.app, "GET", "/web/version/daily-1/Mismatch", &c).await,
        StatusCode::NOT_FOUND
    );

    let fifo = std::process::Command::new("mkfifo")
        .arg(disk(&e).join("Pipe"))
        .status()
        .unwrap();
    assert!(fifo.success());
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/web/version/restore",
            &c,
            &format!("csrf={csrf}&snapshot=daily-1&path=Pipe&mode=copy"),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn snapshot_versions_copy_conflict_after_100_collisions() {
    let (e, cookie, csrf) = snapshot_env(crate::http::Settings::default()).await;
    let c = [A, ("cookie", cookie.as_str())];
    let stamp = crate::fs::date_stamp(1_798_372_800);
    for attempt in 1..=100 {
        let name = if attempt == 1 {
            format!("doc ({stamp}).txt")
        } else {
            format!("doc ({stamp}) ({attempt}).txt")
        };
        std::fs::write(disk(&e).join(name), b"keep").unwrap();
    }
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/web/version/restore",
            &c,
            &format!("csrf={csrf}&snapshot=daily-1&path=doc.txt&mode=copy"),
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(std::fs::read(disk(&e).join("doc.txt")).unwrap(), b"current");
    let tenant = e.state.registry.by_name("alpha").unwrap();
    let root = tenant
        .data_root()
        .open_subdir(&crate::fs::SafePath::new("alice").unwrap())
        .unwrap();
    assert_eq!(root.clean_tmp().unwrap(), 0);
}

#[tokio::test]
async fn snapshot_versions_directory_with_etag_uses_effective_date() {
    let (e, cookie, csrf) = snapshot_env(crate::http::Settings::default()).await;
    let c = [A, ("cookie", cookie.as_str())];
    // Give daily-1/Docs a distinct ETag (simulating a nested change while direct mtime stayed old).
    crate::fs::set_dir_etag(&disk(&e).join(".zfs/snapshot/daily-1/Docs"), [9; 16]).unwrap();
    let tenant = e.state.registry.by_name("alpha").unwrap();
    let root = tenant
        .data_root()
        .open_subdir(&crate::fs::SafePath::new("alice").unwrap())
        .unwrap();
    let snap_meta = root
        .open_snapshot("daily-1")
        .unwrap()
        .meta(Some(&crate::fs::SafePath::new("Docs").unwrap()))
        .unwrap();
    let effective = crate::fs::version_mtime_secs(&snap_meta);
    assert!(
        effective > 1_798_372_800,
        "ctime ({effective}) should exceed stale mtime"
    );
    let effective_date = super::render::date(effective);
    let effective_stamp = crate::fs::date_stamp(effective);

    let (s, _, body) = call(&e.app, "GET", "/web/view/Docs", &c, "").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("value=\"daily-1\""), "{body}");
    assert!(body.contains(&effective_date), "expected {effective_date} in {body}");

    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri("/web/version/daily-1/Docs");
    for (k, v) in c {
        request = request.header(k, v);
    }
    let response = e
        .app
        .clone()
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let zip_name = format!("Docs ({effective_stamp}).zip");
    assert_eq!(
        response.headers()["content-disposition"].to_str().unwrap(),
        format!(
            "attachment; filename*=UTF-8''{}",
            crate::dav::href("", Some(&zip_name), false)
        )
    );

    let (s, h, _) = call(
        &e.app,
        "POST",
        "/web/version/restore",
        &c,
        &format!("csrf={csrf}&snapshot=daily-1&path=Docs&mode=copy&confirm=1"),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let copy_name = format!("Docs ({effective_stamp})");
    assert_eq!(
        h["location"].to_str().unwrap(),
        format!("/web/view/{}", crate::dav::href("", Some(&copy_name), false))
    );
}

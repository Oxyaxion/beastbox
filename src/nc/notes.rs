//! Nextcloud Notes REST API v1.3 (`/index.php/apps/notes/api/v1/...`), backed by plain `.md` files in each
//! user's configured folder.

use crate::auth::UserCtx;
use crate::dav::write::{journaled, writable_tenant, write_status};
use crate::etag;
use crate::fs::{Meta, Root, SafePath};
use crate::http::{App, ClientIp, blocking, require_user};
use crate::tenant::TenantCtx;
use axum::Extension;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::response::Response;
use futures_util::stream;
use http_body_util::BodyExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

pub const API_VERSION: &str = "1.3";
pub const APP_VERSION: &str = "4.11.0";
/// Maximum size of a single note file (matches the web text editor).
pub const NOTE_MAX_BYTES: usize = crate::web::render::PREVIEW_MAX;
/// Maximum JSON request body for `POST /notes` and `PUT /notes/{id}` (read after authentication).
pub const NOTES_BODY_MAX: usize = 1024 * 1024;
/// Hard bounds on the notes folder walk (§0.4): fail closed (503) rather than silently truncating.
pub const MAX_NOTES: usize = 2_000;
pub const MAX_DIRS: usize = 500;
pub const MAX_NOTES_PATH_DEPTH: usize = 16;
pub const MAX_CATEGORY_DEPTH: usize = 16;
/// Leaves room for `" (99).md"` within `SafePath`'s 255-byte component limit.
pub const MAX_TITLE_BYTES: usize = 200;

pub(crate) const EX_ETAG: u16 = 1;
pub(crate) const EX_READONLY: u16 = 1 << 1;
pub(crate) const EX_CONTENT: u16 = 1 << 2;
pub(crate) const EX_TITLE: u16 = 1 << 3;
pub(crate) const EX_CATEGORY: u16 = 1 << 4;
pub(crate) const EX_FAVORITE: u16 = 1 << 5;
pub(crate) const EX_MODIFIED: u16 = 1 << 6;
pub(crate) const EX_ERROR: u16 = 1 << 7;
pub(crate) const EX_ERROR_TYPE: u16 = 1 << 8;

/// Validated per-user notes folder path (relative to user root, non-empty, no hidden components, depth <= 16).
pub fn validate_notes_path(raw: &str) -> std::result::Result<SafePath, &'static str> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || c == '/');
    if trimmed.is_empty() {
        return Err("Notes folder cannot be empty.");
    }
    let path = SafePath::new(trimmed).map_err(|_| "Invalid notes folder path.")?;
    if path.depth() > MAX_NOTES_PATH_DEPTH || path.as_str().split('/').any(|c| c.starts_with('.')) {
        return Err("Invalid notes folder path.");
    }
    Ok(path)
}

/// Validated note category (`None` for empty/root category; otherwise relative path, no hidden components, depth <= 16).
pub fn validate_category(raw: &str) -> std::result::Result<Option<SafePath>, &'static str> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || c == '/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    let path = SafePath::new(trimmed).map_err(|_| "Invalid category.")?;
    if path.depth() > MAX_CATEGORY_DEPTH || path.as_str().split('/').any(|c| c.starts_with('.')) {
        return Err("Invalid category.");
    }
    Ok(Some(path))
}

fn clean_title_stem(raw: &str) -> Option<String> {
    let nfc: String = raw.nfc().collect();
    let mut out = String::with_capacity(nfc.len().min(MAX_TITLE_BYTES));
    let mut prev_space = true;
    for ch in nfc.chars() {
        let mapped = if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            ' '
        } else {
            ch
        };
        if mapped.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = out
        .trim_start_matches(|c: char| c == '.' || c.is_whitespace())
        .trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let mut cut = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > MAX_TITLE_BYTES {
            break;
        }
        cut = next;
    }
    let final_stem = trimmed.get(..cut).unwrap_or("").trim_end();
    if final_stem.is_empty() {
        None
    } else {
        Some(final_stem.to_owned())
    }
}

/// Sanitizes an explicit note title (used on `PUT`). Falls back to `"New note"` if empty after cleaning.
pub fn sanitize_explicit_title(raw: &str) -> String {
    clean_title_stem(raw).unwrap_or_else(|| "New note".to_owned())
}

/// Sanitizes a title for `POST`, deriving from the first non-empty line of `content` when missing/blank.
pub fn sanitize_title(title: Option<&str>, content: &str) -> String {
    if let Some(t) = title
        && let Some(clean) = clean_title_stem(t)
    {
        return clean;
    }
    for line in content.lines() {
        let candidate = line.trim().trim_start_matches('#').trim();
        if !candidate.is_empty()
            && let Some(clean) = clean_title_stem(candidate)
        {
            return clean;
        }
    }
    "New note".to_owned()
}

/// Returns the `.md` suffix slice (case-insensitive) of a non-hidden note filename, or `None`.
pub(crate) fn note_ext(name: &str) -> Option<&str> {
    if name.starts_with('.') || name.len() <= 3 {
        return None;
    }
    let split = name.len() - 3;
    let ext = name.get(split..)?;
    ext.eq_ignore_ascii_case(".md").then_some(ext)
}

fn sha256_hex16(update: impl FnOnce(&mut Sha256)) -> String {
    let mut h = Sha256::new();
    update(&mut h);
    let d = h.finalize();
    crate::hex(d.get(..16).unwrap_or(&[0; 16]))
}

/// Deterministic Notes ETag (32 hex chars): tracks file ETag, relative path in notes folder, and favorite flag.
pub(crate) fn note_etag(rel_path: &str, meta: &Meta) -> String {
    let file_etag = etag::of(meta);
    sha256_hex16(|h| {
        h.update(b"N\0");
        h.update(file_etag.as_bytes());
        h.update(b"\0");
        h.update(rel_path.as_bytes());
        h.update([0u8, u8::from(meta.favorite)]);
    })
}

/// HTTP `ETag` value for a single note: folds non-zero `exclude` bitmask so partial responses never cause false 304s.
pub(crate) fn http_note_etag(etag: &str, exclude: u16) -> String {
    if exclude == 0 {
        return etag.to_owned();
    }
    sha256_hex16(|h| {
        h.update(b"NE\0");
        h.update(etag.as_bytes());
        h.update(exclude.to_le_bytes());
    })
}

/// Deterministic collection ETag for `GET /notes` over all matched entries sorted by `(id, rel_path)`.
pub(crate) fn collection_etag(
    category: Option<&str>,
    exclude: u16,
    prune_before: Option<i64>,
    entries: &[(u64, &str, i64)],
) -> String {
    sha256_hex16(|h| {
        h.update(b"NL\0");
        if let Some(c) = category {
            h.update([1u8]);
            h.update(c.as_bytes());
        } else {
            h.update([0u8]);
        }
        h.update(exclude.to_le_bytes());
        match prune_before {
            Some(ts) => {
                h.update([1u8]);
                h.update(ts.to_le_bytes());
            }
            None => h.update([0u8]),
        }
        for (id, etag, modified) in entries {
            h.update(id.to_le_bytes());
            h.update(etag.as_bytes());
            h.update(modified.to_le_bytes());
        }
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ListQuery {
    pub category: Option<String>,
    pub exclude: u16,
    pub prune_before: Option<i64>,
    pub chunk_size: Option<usize>,
    pub chunk_cursor: usize,
}

fn decode_query_part(s: &str) -> Option<String> {
    let plus_as_space = s.replace('+', " ");
    percent_encoding::percent_decode_str(&plus_as_space)
        .decode_utf8()
        .ok()
        .map(std::borrow::Cow::into_owned)
}

impl ListQuery {
    pub(crate) fn parse(raw_query: &str) -> Self {
        let mut out = Self::default();
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
            let Some(k) = decode_query_part(k_raw) else {
                continue;
            };
            let Some(v) = decode_query_part(v_raw) else {
                continue;
            };
            match k.as_str() {
                "category" => out.category = Some(v),
                "exclude" => {
                    for field in v.split(',') {
                        out.exclude |= match field.trim() {
                            "etag" => EX_ETAG,
                            "readonly" => EX_READONLY,
                            "content" => EX_CONTENT,
                            "title" => EX_TITLE,
                            "category" => EX_CATEGORY,
                            "favorite" => EX_FAVORITE,
                            "modified" => EX_MODIFIED,
                            "error" => EX_ERROR,
                            "errorType" => EX_ERROR_TYPE,
                            _ => 0,
                        };
                    }
                }
                "pruneBefore" => {
                    if let Ok(ts) = v.parse::<i64>() {
                        out.prune_before = Some(ts);
                    }
                }
                "chunkSize" => {
                    if let Ok(n) = v.parse::<usize>()
                        && n > 0
                    {
                        out.chunk_size = Some(n);
                    }
                }
                "chunkCursor" => {
                    if let Ok(n) = v.parse::<usize>() {
                        out.chunk_cursor = n;
                    }
                }
                _ => {}
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NoteEntry {
    pub id: u64,
    pub full_path: SafePath,
    pub rel_path: String,
    pub title: String,
    pub category: String,
    pub meta: Meta,
    pub etag: String,
    pub modified: i64,
}

#[derive(Debug)]
pub(crate) enum WalkError {
    NotADir,
    LimitExceeded,
    Io(io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FolderState {
    Exists,
    Missing,
    NotADir,
    TooLarge,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NotePatch {
    pub title: Option<String>,
    pub content: Option<String>,
    pub category: Option<Option<SafePath>>,
    pub favorite: Option<bool>,
    pub modified: Option<i64>,
}

fn walk_status(err: WalkError) -> StatusCode {
    match err {
        WalkError::NotADir => StatusCode::CONFLICT,
        WalkError::LimitExceeded => StatusCode::SERVICE_UNAVAILABLE,
        WalkError::Io(e) => write_status(&e),
    }
}

fn valid_modified(ts: Option<i64>) -> Option<i64> {
    ts.filter(|t| (1..=crate::dav::MAX_MTIME).contains(t))
}

pub(crate) fn etag_matches(header: &str, raw_etag: &str) -> bool {
    let quoted = format!("\"{raw_etag}\"");
    header.split(',').map(str::trim).any(|item| {
        let s = item.strip_prefix("W/").unwrap_or(item);
        s == "*" || s == raw_etag || s == quoted
    })
}

fn join_safe(base: &SafePath, sub: Option<&SafePath>) -> std::result::Result<SafePath, StatusCode> {
    match sub {
        None => Ok(base.clone()),
        Some(s) => SafePath::new(&format!("{}/{}", base.as_str(), s.as_str())).map_err(|_| StatusCode::BAD_REQUEST),
    }
}

fn build_entry(
    full_path: SafePath,
    rel_path: String,
    category: String,
    name: &str,
    ext: &str,
    meta: Meta,
) -> NoteEntry {
    let stem_len = name.len().saturating_sub(ext.len());
    let title = name.get(..stem_len).unwrap_or("").to_owned();
    let id = etag::fileid(&meta);
    let etag = note_etag(&rel_path, &meta);
    let modified = meta.mtime.max(meta.ctime);
    NoteEntry {
        id,
        full_path,
        rel_path,
        title,
        category,
        meta,
        etag,
        modified,
    }
}

pub(crate) fn walk_notes(root: &Root, notes_path: &SafePath) -> std::result::Result<Vec<NoteEntry>, WalkError> {
    walk_notes_bounded(root, notes_path, MAX_NOTES, MAX_DIRS)
}

fn walk_notes_bounded(
    root: &Root,
    notes_path: &SafePath,
    max_notes: usize,
    max_dirs: usize,
) -> std::result::Result<Vec<NoteEntry>, WalkError> {
    match root.meta(Some(notes_path)) {
        Ok(m) if m.is_dir => {}
        Ok(_) => return Err(WalkError::NotADir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(WalkError::Io(e)),
    }
    let mut stack = vec![(notes_path.clone(), String::new(), 0usize)];
    let mut dirs_seen = 0usize;
    let mut out = Vec::new();
    while let Some((dir_path, category, depth)) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > max_dirs {
            return Err(WalkError::LimitExceeded);
        }
        let reader = root.read_dir(Some(&dir_path)).map_err(WalkError::Io)?;
        for item in reader {
            let (name, meta) = item.map_err(WalkError::Io)?;
            if name.starts_with('.') {
                continue;
            }
            let Ok(full_path) = SafePath::new(&format!("{}/{name}", dir_path.as_str())) else {
                continue;
            };
            let rel_path = if category.is_empty() {
                name.clone()
            } else {
                format!("{category}/{name}")
            };
            if meta.is_dir {
                if depth < MAX_CATEGORY_DEPTH {
                    if dirs_seen.saturating_add(stack.len()) >= max_dirs {
                        return Err(WalkError::LimitExceeded);
                    }
                    stack.push((full_path, rel_path, depth + 1));
                }
            } else if meta.is_file
                && let Some(ext) = note_ext(&name)
                && meta.size <= NOTE_MAX_BYTES as u64
            {
                if out.len() >= max_notes {
                    return Err(WalkError::LimitExceeded);
                }
                out.push(build_entry(full_path, rel_path, category.clone(), &name, ext, meta));
            }
        }
    }
    Ok(out)
}

pub(crate) fn inspect_notes_folder(root: &Root, notes_path: &SafePath) -> FolderState {
    match root.meta(Some(notes_path)) {
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => FolderState::NotADir,
        Err(_) => FolderState::Missing,
        Ok(_) => match walk_notes(root, notes_path) {
            Ok(_) => FolderState::Exists,
            Err(WalkError::LimitExceeded) => FolderState::TooLarge,
            Err(WalkError::NotADir) => FolderState::NotADir,
            Err(WalkError::Io(_)) => FolderState::Exists,
        },
    }
}

pub(crate) fn read_note_content(root: &Root, path: &SafePath) -> io::Result<std::result::Result<String, ()>> {
    let (file, meta) = root.open_file(path)?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.size).unwrap_or(0).min(NOTE_MAX_BYTES));
    file.take(NOTE_MAX_BYTES as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > NOTE_MAX_BYTES {
        return Ok(Err(()));
    }
    Ok(String::from_utf8(buf).map_err(|_| ()))
}

fn ensure_dirs(root: &Root, target: &SafePath) -> std::result::Result<(), StatusCode> {
    let mut acc = String::new();
    for seg in target.as_str().split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        let p = SafePath::new(&acc).map_err(|_| StatusCode::BAD_REQUEST)?;
        match root.mkdir(&p) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let m = root.meta(Some(&p)).map_err(|e| write_status(&e))?;
                if !m.is_dir {
                    return Err(StatusCode::CONFLICT);
                }
            }
            Err(e) => return Err(write_status(&e)),
        }
    }
    Ok(())
}

fn pick_free_path(
    root: &Root,
    dir: &SafePath,
    stem: &str,
    ext: &str,
) -> std::result::Result<(SafePath, String), StatusCode> {
    for n in 1u8..=99 {
        let name = if n == 1 {
            format!("{stem}{ext}")
        } else {
            format!("{stem} ({n}){ext}")
        };
        let candidate = SafePath::new(&format!("{}/{name}", dir.as_str())).map_err(|_| StatusCode::BAD_REQUEST)?;
        match root.meta(Some(&candidate)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((candidate, name)),
            Ok(_) => continue,
            Err(e) => return Err(write_status(&e)),
        }
    }
    Err(StatusCode::CONFLICT)
}

pub(crate) fn create_note_fs(
    u: &UserCtx,
    notes_path: &SafePath,
    title: Option<&str>,
    content: &str,
    category: Option<&SafePath>,
    favorite: bool,
    modified: Option<i64>,
) -> std::result::Result<(NoteEntry, String), StatusCode> {
    if content.len() > NOTE_MAX_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let root = u.root().map_err(|e| write_status(&e))?;
    let target_dir = join_safe(notes_path, category)?;
    let stem = sanitize_title(title, content);
    let mtime = valid_modified(modified);
    let cat_str = category.map(|c| c.as_str().to_owned()).unwrap_or_default();

    let mut chosen: Option<(SafePath, String)> = None;
    let res = journaled(u, &root, &[Some(&target_dir)], || {
        ensure_dirs(&root, &target_dir).map_err(|s| io::Error::other(s.as_u16().to_string()))?;
        let (path, name) =
            pick_free_path(&root, &target_dir, &stem, ".md").map_err(|s| io::Error::other(s.as_u16().to_string()))?;
        let mut w = root.writer(&path)?;
        w.write(content.as_bytes())?;
        w.commit(mtime, None, |old| old.is_none())?;
        if favorite {
            root.set_favorite(Some(&path), true)?;
        }
        chosen = Some((path, name));
        Ok(())
    });
    if let Err(e) = res {
        if let Ok(code) = e.to_string().parse::<u16>()
            && let Ok(status) = StatusCode::from_u16(code)
        {
            return Err(status);
        }
        return Err(write_status(&e));
    }
    let Some((full_path, name)) = chosen else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let meta = root.meta(Some(&full_path)).map_err(|e| write_status(&e))?;
    let rel_path = if cat_str.is_empty() {
        name.clone()
    } else {
        format!("{cat_str}/{name}")
    };
    let entry = build_entry(full_path, rel_path, cat_str, &name, ".md", meta);
    Ok((entry, content.to_owned()))
}

pub(crate) fn update_note_fs(
    u: &UserCtx,
    notes_path: &SafePath,
    id: u64,
    if_match: Option<&str>,
    patch: NotePatch,
) -> std::result::Result<(NoteEntry, String), StatusCode> {
    if patch.content.as_ref().is_some_and(|c| c.len() > NOTE_MAX_BYTES) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let root = u.root().map_err(|e| write_status(&e))?;
    let notes = walk_notes(&root, notes_path).map_err(walk_status)?;
    let Some(current) = notes.into_iter().find(|n| n.id == id) else {
        return Err(StatusCode::NOT_FOUND);
    };
    if let Some(hdr) = if_match
        && !etag_matches(hdr, &current.etag)
    {
        return Err(StatusCode::PRECONDITION_FAILED);
    }
    let existing_content = match read_note_content(&root, &current.full_path) {
        Ok(Ok(s)) => s,
        Ok(Err(())) => return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Err(e) => return Err(write_status(&e)),
    };
    let raw_file_etag = etag::of(&current.meta);

    let target_cat: Option<SafePath> = match patch.category {
        Some(c) => c,
        None if current.category.is_empty() => None,
        None => Some(SafePath::new(&current.category).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?),
    };
    let target_cat_str = target_cat.as_ref().map(|c| c.as_str().to_owned()).unwrap_or_default();
    let target_dir = join_safe(notes_path, target_cat.as_ref())?;
    let current_name = current.full_path.split_parent().1;
    let ext = note_ext(current_name).unwrap_or(".md").to_owned();
    let target_stem = match &patch.title {
        Some(t) => sanitize_explicit_title(t),
        None => current.title.clone(),
    };
    let desired_name = format!("{target_stem}{ext}");
    let desired_path =
        SafePath::new(&format!("{}/{desired_name}", target_dir.as_str())).map_err(|_| StatusCode::BAD_REQUEST)?;
    let moving = desired_path != current.full_path;
    let mtime = valid_modified(patch.modified);

    let old_parent = current.full_path.split_parent().0;
    let mut final_chosen: Option<(SafePath, String)> = None;
    let content_ref = patch.content.as_deref();
    let fav_opt = patch.favorite;
    let cur_fav = current.meta.favorite;
    let cur_path = current.full_path.clone();
    let cur_name_owned = current_name.to_owned();
    let res = journaled(u, &root, &[old_parent.as_ref(), Some(&target_dir)], || {
        if moving {
            ensure_dirs(&root, &target_dir).map_err(|s| io::Error::other(s.as_u16().to_string()))?;
        }
        // Write content first while checking raw file ETag so a 412 race never leaves a renamed file behind.
        if let Some(body) = content_ref {
            let mut w = root.writer(&cur_path)?;
            w.write(body.as_bytes())?;
            w.commit(mtime, None, |old| old.is_some_and(|m| etag::of(m) == raw_file_etag))?;
        }
        let (final_path, final_name) = if moving {
            let (dest, name) = pick_free_path(&root, &target_dir, &target_stem, &ext)
                .map_err(|s| io::Error::other(s.as_u16().to_string()))?;
            root.rename(&cur_path, &dest, false, u.user())?;
            (dest, name)
        } else {
            (cur_path.clone(), cur_name_owned.clone())
        };
        if let Some(fav) = fav_opt
            && fav != cur_fav
        {
            root.set_favorite(Some(&final_path), fav)?;
        }
        final_chosen = Some((final_path, final_name));
        Ok(())
    });
    if let Err(e) = res {
        if let Ok(code) = e.to_string().parse::<u16>()
            && let Ok(status) = StatusCode::from_u16(code)
        {
            return Err(status);
        }
        return Err(write_status(&e));
    }
    let Some((final_path, final_name)) = final_chosen else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let meta = root.meta(Some(&final_path)).map_err(|e| write_status(&e))?;
    let rel_path = if target_cat_str.is_empty() {
        final_name.clone()
    } else {
        format!("{target_cat_str}/{final_name}")
    };
    let entry = build_entry(final_path, rel_path, target_cat_str, &final_name, &ext, meta);
    let final_content = patch.content.unwrap_or(existing_content);
    Ok((entry, final_content))
}

pub(crate) fn delete_note_fs(u: &UserCtx, notes_path: &SafePath, id: u64) -> std::result::Result<(), StatusCode> {
    let root = u.root().map_err(|e| write_status(&e))?;
    let notes = walk_notes(&root, notes_path).map_err(walk_status)?;
    let Some(current) = notes.into_iter().find(|n| n.id == id) else {
        return Err(StatusCode::NOT_FOUND);
    };
    let parent = current.full_path.split_parent().0;
    journaled(u, &root, &[parent.as_ref()], || {
        root.trash(&current.full_path, u.user())
    })
    .map_err(|e| write_status(&e))
}

// ---------------------------------------------------------------- HTTP layer

const H_VERSIONS: HeaderName = HeaderName::from_static("x-notes-api-versions");
const H_CURSOR: HeaderName = HeaderName::from_static("x-notes-chunk-cursor");

fn notes_headers(code: StatusCode, etag: Option<&str>, cursor: Option<usize>, body: Body) -> Response {
    let mut res = Response::new(body);
    *res.status_mut() = code;
    let h = res.headers_mut();
    h.insert(H_VERSIONS, HeaderValue::from_static(API_VERSION));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if code != StatusCode::NOT_MODIFIED {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
    }
    if let Some(tag) = etag
        && let Ok(v) = HeaderValue::from_str(&format!("\"{tag}\""))
    {
        h.insert(header::ETAG, v);
    }
    if let Some(next) = cursor
        && let Ok(v) = HeaderValue::from_str(&next.to_string())
    {
        h.insert(H_CURSOR, v);
    }
    res
}

fn json_err(code: StatusCode, msg: &str) -> Response {
    let body = serde_json::json!({ "message": msg }).to_string();
    notes_headers(code, None, None, Body::from(body))
}

fn status_err(code: StatusCode) -> Response {
    let msg = match code {
        StatusCode::BAD_REQUEST => "Invalid request",
        StatusCode::NOT_FOUND => "Note not found",
        StatusCode::CONFLICT => "Conflict",
        StatusCode::PRECONDITION_FAILED => "Precondition failed",
        StatusCode::PAYLOAD_TOO_LARGE => "Note too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "Note is not valid UTF-8",
        StatusCode::INSUFFICIENT_STORAGE => "Insufficient storage",
        StatusCode::SERVICE_UNAVAILABLE => "Service unavailable",
        _ => "Request failed",
    };
    json_err(code, msg)
}

fn serialize_note(entry: &NoteEntry, content: &str, non_utf8: bool, server_ro: bool, exclude: u16) -> String {
    let mut m = serde_json::Map::with_capacity(10);
    m.insert("id".into(), serde_json::Value::from(entry.id));
    if exclude & EX_ETAG == 0 {
        m.insert("etag".into(), serde_json::Value::from(entry.etag.as_str()));
    }
    if exclude & EX_READONLY == 0 {
        m.insert("readonly".into(), serde_json::Value::from(server_ro || non_utf8));
    }
    if exclude & EX_CONTENT == 0 {
        m.insert("content".into(), serde_json::Value::from(content));
    }
    if exclude & EX_TITLE == 0 {
        m.insert("title".into(), serde_json::Value::from(entry.title.as_str()));
    }
    if exclude & EX_CATEGORY == 0 {
        m.insert("category".into(), serde_json::Value::from(entry.category.as_str()));
    }
    if exclude & EX_FAVORITE == 0 {
        m.insert("favorite".into(), serde_json::Value::from(entry.meta.favorite));
    }
    if exclude & EX_MODIFIED == 0 {
        m.insert("modified".into(), serde_json::Value::from(entry.modified));
    }
    if exclude & EX_ERROR == 0 {
        m.insert("error".into(), serde_json::Value::from(non_utf8));
    }
    if exclude & EX_ERROR_TYPE == 0 {
        m.insert(
            "errorType".into(),
            serde_json::Value::from(if non_utf8 { "not_utf8" } else { "" }),
        );
    }
    serde_json::Value::Object(m).to_string()
}

fn settings_json(notes_path: &str) -> String {
    serde_json::json!({
        "notesPath": notes_path,
        "fileSuffix": ".md",
        "noteMode": "edit",
    })
    .to_string()
}

async fn read_json_body(mut body: Body, max: usize) -> std::result::Result<Bytes, Response> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| json_err(StatusCode::BAD_REQUEST, "Unreadable body"))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max {
                return Err(status_err(StatusCode::PAYLOAD_TOO_LARGE));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

async fn user_notes_safe_path(app: &Arc<App>, u: &UserCtx) -> std::result::Result<SafePath, Response> {
    let app2 = app.clone();
    let u2 = u.clone();
    let raw = blocking(move || app2.db.user_notes_path(u2.tenant(), u2.user()))
        .await?
        .map_err(|_| status_err(StatusCode::SERVICE_UNAVAILABLE))?
        .unwrap_or_else(|| "Notes".to_owned());
    validate_notes_path(&raw).map_err(|_| status_err(StatusCode::INTERNAL_SERVER_ERROR))
}

fn parse_id(raw: &str) -> Option<u64> {
    raw.parse::<u64>().ok()
}

struct StreamState {
    root: Root,
    entries: Vec<NoteEntry>,
    idx: usize,
    wrote_any: bool,
    done: bool,
    prune_before: Option<i64>,
    exclude: u16,
    read_only: bool,
}

fn stream_notes_body(
    root: Root,
    entries: Vec<NoteEntry>,
    prune_before: Option<i64>,
    exclude: u16,
    read_only: bool,
) -> Body {
    let init = StreamState {
        root,
        entries,
        idx: 0,
        wrote_any: false,
        done: false,
        prune_before,
        exclude,
        read_only,
    };
    let s = stream::unfold(init, |mut st| async move {
        loop {
            if st.done {
                return None;
            }
            let Some(entry) = st.entries.get(st.idx).cloned() else {
                st.done = true;
                let tail = if st.wrote_any { "]" } else { "[]" };
                return Some((Ok::<Bytes, io::Error>(Bytes::from_static(tail.as_bytes())), st));
            };
            st.idx += 1;
            let item_json = if st.prune_before.is_some_and(|t| entry.modified <= t) {
                format!(r#"{{"id":{}}}"#, entry.id)
            } else if st.exclude & EX_CONTENT != 0 {
                // Content excluded: skip disk read (still check UTF-8 only when content is requested).
                serialize_note(&entry, "", false, st.read_only, st.exclude)
            } else {
                let Ok(root_clone) = st.root.try_clone() else {
                    continue;
                };
                let path = entry.full_path.clone();
                match blocking(move || read_note_content(&root_clone, &path)).await {
                    Ok(Ok(Ok(text))) => serialize_note(&entry, &text, false, st.read_only, st.exclude),
                    Ok(Ok(Err(()))) => serialize_note(&entry, "", true, true, st.exclude),
                    Ok(Err(_)) | Err(_) => continue,
                }
            };
            let prefix = if st.wrote_any { "," } else { "[" };
            st.wrote_any = true;
            let mut chunk = String::with_capacity(prefix.len() + item_json.len());
            chunk.push_str(prefix);
            chunk.push_str(&item_json);
            return Some((Ok::<Bytes, io::Error>(Bytes::from(chunk)), st));
        }
    });
    Body::from_stream(s)
}

/// `GET /index.php/apps/notes/api/v1/notes`
pub async fn list(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    uri: Uri,
    h: HeaderMap,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    let q = ListQuery::parse(uri.query().unwrap_or(""));
    let cat_filter = match &q.category {
        Some(raw) => match validate_category(raw) {
            Ok(Some(p)) => Some(p.as_str().to_owned()),
            Ok(None) => Some(String::new()),
            Err(m) => return json_err(StatusCode::BAD_REQUEST, m),
        },
        None => None,
    };
    let inm = h
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let u2 = u.clone();
    let walked = blocking(move || -> std::result::Result<(Root, Vec<NoteEntry>), WalkError> {
        let root = u2.root().map_err(WalkError::Io)?;
        let entries = walk_notes(&root, &np)?;
        Ok((root, entries))
    })
    .await;
    let (root, mut entries) = match walked {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => {
            if matches!(e, WalkError::LimitExceeded) {
                tracing::warn!(tenant = t.name(), user = u.user(), "notes folder exceeds limits");
            }
            return status_err(walk_status(e));
        }
        Err(r) => return r,
    };
    if let Some(ref cat) = cat_filter {
        entries.retain(|e| &e.category == cat);
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.rel_path.cmp(&b.rel_path)));
    let etag_inputs: Vec<(u64, &str, i64)> = entries.iter().map(|e| (e.id, e.etag.as_str(), e.modified)).collect();
    let col_etag = collection_etag(cat_filter.as_deref(), q.exclude, q.prune_before, &etag_inputs);
    if q.chunk_cursor == 0
        && let Some(ref hdr) = inm
        && etag_matches(hdr, &col_etag)
    {
        return notes_headers(StatusCode::NOT_MODIFIED, Some(&col_etag), None, Body::empty());
    }
    let total = entries.len();
    let (slice, next_cursor) = match q.chunk_size {
        Some(sz) => {
            let start = q.chunk_cursor.min(total);
            let end = start.saturating_add(sz).min(total);
            let next = (end < total).then_some(end);
            (entries.get(start..end).unwrap_or(&[]).to_vec(), next)
        }
        None => (entries, None),
    };
    let body = stream_notes_body(
        root,
        slice,
        q.prune_before,
        q.exclude,
        app.settings.read_only || u.is_read_only(),
    );
    notes_headers(StatusCode::OK, Some(&col_etag), next_cursor, body)
}

/// `GET /index.php/apps/notes/api/v1/notes/{id}`
pub async fn get(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    Path(raw_id): Path<String>,
    uri: Uri,
    h: HeaderMap,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(id) = parse_id(&raw_id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid note id");
    };
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    let q = ListQuery::parse(uri.query().unwrap_or(""));
    let inm = h
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let read_only = app.settings.read_only || u.is_read_only();

    let res = blocking(
        move || -> std::result::Result<(NoteEntry, Option<std::result::Result<String, ()>>), StatusCode> {
            let root = u.root().map_err(|e| write_status(&e))?;
            let notes = walk_notes(&root, &np).map_err(walk_status)?;
            let Some(entry) = notes.into_iter().find(|n| n.id == id) else {
                return Err(StatusCode::NOT_FOUND);
            };
            let tag = http_note_etag(&entry.etag, q.exclude);
            if inm.as_deref().is_some_and(|hdr| etag_matches(hdr, &tag)) {
                return Ok((entry, None));
            }
            let body = if q.exclude & EX_CONTENT != 0 {
                Ok(String::new())
            } else {
                read_note_content(&root, &entry.full_path).map_err(|e| write_status(&e))?
            };
            Ok((entry, Some(body)))
        },
    )
    .await;
    match res {
        Ok(Ok((entry, None))) => {
            let tag = http_note_etag(&entry.etag, q.exclude);
            notes_headers(StatusCode::NOT_MODIFIED, Some(&tag), None, Body::empty())
        }
        Ok(Ok((entry, Some(Ok(text))))) => {
            let tag = http_note_etag(&entry.etag, q.exclude);
            let json = serialize_note(&entry, &text, false, read_only, q.exclude);
            notes_headers(StatusCode::OK, Some(&tag), None, Body::from(json))
        }
        Ok(Ok((entry, Some(Err(()))))) => {
            let tag = http_note_etag(&entry.etag, q.exclude);
            let json = serialize_note(&entry, "", true, true, q.exclude);
            notes_headers(StatusCode::OK, Some(&tag), None, Body::from(json))
        }
        Ok(Err(code)) => status_err(code),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct CreateBody {
    title: Option<String>,
    content: Option<String>,
    category: Option<String>,
    favorite: Option<bool>,
    modified: Option<i64>,
}

/// `POST /index.php/apps/notes/api/v1/notes`
pub async fn create(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if u.is_read_only() {
        return status_err(StatusCode::FORBIDDEN);
    }
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    if writable_tenant(&app, u.tenant()).await.is_err() {
        return status_err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let raw = match read_json_body(body, NOTES_BODY_MAX).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let req: CreateBody = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "Invalid JSON"),
    };
    let content = req.content.unwrap_or_default();
    let category = match req.category.as_deref() {
        Some(c) => match validate_category(c) {
            Ok(p) => p,
            Err(m) => return json_err(StatusCode::BAD_REQUEST, m),
        },
        None => None,
    };
    let title = req.title;
    let favorite = req.favorite.unwrap_or(false);
    let modified = req.modified;
    let res = blocking(move || {
        create_note_fs(
            &u,
            &np,
            title.as_deref(),
            &content,
            category.as_ref(),
            favorite,
            modified,
        )
    })
    .await;
    match res {
        Ok(Ok((entry, text))) => {
            let json = serialize_note(&entry, &text, false, false, 0);
            notes_headers(StatusCode::OK, Some(&entry.etag), None, Body::from(json))
        }
        Ok(Err(code)) => status_err(code),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct UpdateBody {
    title: Option<String>,
    content: Option<String>,
    category: Option<String>,
    favorite: Option<bool>,
    modified: Option<i64>,
}

/// `PUT /index.php/apps/notes/api/v1/notes/{id}`
pub async fn update(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    Path(raw_id): Path<String>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if u.is_read_only() {
        return status_err(StatusCode::FORBIDDEN);
    }
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    if writable_tenant(&app, u.tenant()).await.is_err() {
        return status_err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let Some(id) = parse_id(&raw_id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid note id");
    };
    let raw = match read_json_body(body, NOTES_BODY_MAX).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let req: UpdateBody = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "Invalid JSON"),
    };
    let category = match req.category.as_deref() {
        Some(c) => match validate_category(c) {
            Ok(p) => Some(p),
            Err(m) => return json_err(StatusCode::BAD_REQUEST, m),
        },
        None => None,
    };
    let if_match = match h.get(header::IF_MATCH) {
        None => None,
        Some(v) => match v.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => return status_err(StatusCode::PRECONDITION_FAILED),
        },
    };
    let patch = NotePatch {
        title: req.title,
        content: req.content,
        category,
        favorite: req.favorite,
        modified: req.modified,
    };
    let res = blocking(move || update_note_fs(&u, &np, id, if_match.as_deref(), patch)).await;
    match res {
        Ok(Ok((entry, text))) => {
            let json = serialize_note(&entry, &text, false, false, 0);
            notes_headers(StatusCode::OK, Some(&entry.etag), None, Body::from(json))
        }
        Ok(Err(code)) => status_err(code),
        Err(r) => r,
    }
}

/// `DELETE /index.php/apps/notes/api/v1/notes/{id}`
pub async fn delete(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    Path(raw_id): Path<String>,
    h: HeaderMap,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if u.is_read_only() {
        return status_err(StatusCode::FORBIDDEN);
    }
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    if writable_tenant(&app, u.tenant()).await.is_err() {
        return status_err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let Some(id) = parse_id(&raw_id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid note id");
    };
    match blocking(move || delete_note_fs(&u, &np, id)).await {
        Ok(Ok(())) => notes_headers(StatusCode::OK, None, None, Body::from("\"\"")),
        Ok(Err(code)) => status_err(code),
        Err(r) => r,
    }
}

/// `GET /index.php/apps/notes/api/v1/settings`
pub async fn get_settings(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    h: HeaderMap,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let np = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if !u.covers_folder(&np) {
        return status_err(StatusCode::FORBIDDEN);
    }
    notes_headers(StatusCode::OK, None, None, Body::from(settings_json(np.as_str())))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsBody {
    notes_path: Option<String>,
    file_suffix: Option<String>,
    note_mode: Option<String>,
}

/// `PUT /index.php/apps/notes/api/v1/settings`
pub async fn put_settings(
    State(app): State<Arc<App>>,
    Extension(t): Extension<TenantCtx>,
    Extension(ip): Extension<ClientIp>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let u = match require_user(&app, &t, ip, &h).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if u.is_restricted() {
        return status_err(StatusCode::FORBIDDEN);
    }
    if app.settings.read_only {
        app.refuse_operation(crate::metrics::Refusal::ReadOnly);
        return status_err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let req: SettingsBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "Invalid JSON"),
    };
    if let Some(ref suf) = req.file_suffix
        && suf != ".md"
    {
        return json_err(StatusCode::BAD_REQUEST, "Only .md notes are supported");
    }
    if let Some(ref mode) = req.note_mode
        && !matches!(mode.as_str(), "edit" | "preview" | "rich")
    {
        return json_err(StatusCode::BAD_REQUEST, "Invalid noteMode");
    }
    let new_path = match req.notes_path.as_deref() {
        Some(raw) => match validate_notes_path(raw) {
            Ok(p) => Some(p),
            Err(m) => return json_err(StatusCode::BAD_REQUEST, m),
        },
        None => None,
    };
    let current_path = match user_notes_safe_path(&app, &u).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let final_path = match new_path {
        Some(p) => {
            let app2 = app.clone();
            let u2 = u.clone();
            let p_str = p.as_str().to_owned();
            let saved = blocking(move || app2.db.user_set_notes_path(u2.tenant(), u2.user(), &p_str)).await;
            match saved {
                Ok(Ok(true)) => p,
                Ok(Ok(false)) => return status_err(StatusCode::NOT_FOUND),
                Ok(Err(_)) => return status_err(StatusCode::SERVICE_UNAVAILABLE),
                Err(r) => return r,
            }
        }
        None => current_path,
    };
    notes_headers(
        StatusCode::OK,
        None,
        None,
        Body::from(settings_json(final_path.as_str())),
    )
}

/// Fuzz target entry point (`fuzz/fuzz_targets/notes.rs`, `fuzzing` feature only).
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub fn fuzz_notes(data: &[u8]) {
    let _ = serde_json::from_slice::<CreateBody>(data);
    let _ = serde_json::from_slice::<UpdateBody>(data);
    let _ = serde_json::from_slice::<SettingsBody>(data);
    let text = String::from_utf8_lossy(data);
    let _ = ListQuery::parse(&text);
    if let Ok(p) = validate_notes_path(&text) {
        assert!(p.depth() <= MAX_NOTES_PATH_DEPTH);
        assert!(!p.as_str().split('/').any(|c| c.starts_with('.')));
    }
    if let Ok(Some(c)) = validate_category(&text) {
        assert!(c.depth() <= MAX_CATEGORY_DEPTH);
        assert!(!c.as_str().split('/').any(|c| c.starts_with('.')));
    }
    let (a, b) = data.split_at(data.len() / 2);
    let (ta, tb) = (String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    let stem = sanitize_title(Some(&ta), &tb);
    assert!(!stem.is_empty() && stem.len() <= MAX_TITLE_BYTES && !stem.starts_with('.'));
    assert!(SafePath::new(&format!("{stem}.md")).is_ok());
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::fs::FileId;
    use proptest::prelude::*;

    fn sample_meta() -> Meta {
        Meta {
            is_dir: false,
            is_file: true,
            size: 12,
            mtime: 1_700_000_000,
            mtime_nsec: 0,
            ctime: 1_700_000_000,
            ino: 10,
            dev: 1,
            id: Some(FileId([0x42; 16])),
            dir_etag: None,
            sha1: Some("a".repeat(40)),
            favorite: false,
        }
    }

    #[test]
    fn notes_path_validation_and_normalization() {
        assert_eq!(validate_notes_path("Notes").unwrap().as_str(), "Notes");
        assert_eq!(validate_notes_path("/Notes/").unwrap().as_str(), "Notes");
        assert_eq!(
            validate_notes_path("  Documents/Notes/  ").unwrap().as_str(),
            "Documents/Notes"
        );
        assert_eq!(validate_notes_path("e\u{301}crits").unwrap().as_str(), "\u{e9}crits");
        let depth16 = vec!["a"; 16].join("/");
        assert_eq!(validate_notes_path(&depth16).unwrap().depth(), 16);
        let depth17 = vec!["a"; 17].join("/");
        assert!(validate_notes_path(&depth17).is_err());

        for bad in [
            "",
            "/",
            "///",
            "   ",
            "/ /",
            "..",
            ".",
            "a/../b",
            ".hidden",
            "Notes/.hidden",
            ".trash",
            ".beastbox-tmp",
            "a\\b",
            "a\0b",
            "a\nb",
        ] {
            assert!(validate_notes_path(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn note_ext_matches_md_case_insensitively() {
        assert_eq!(note_ext("hello.md"), Some(".md"));
        assert_eq!(note_ext("HELLO.MD"), Some(".MD"));
        assert_eq!(note_ext("a.Md"), Some(".Md"));
        assert_eq!(note_ext("hello.txt"), None);
        assert_eq!(note_ext("hello.html"), None);
        assert_eq!(note_ext(".md"), None);
        assert_eq!(note_ext(".hidden.md"), None);
    }

    #[test]
    fn category_validation_and_bounds() {
        assert_eq!(validate_category("").unwrap(), None);
        assert_eq!(validate_category("/").unwrap(), None);
        assert_eq!(validate_category("///").unwrap(), None);
        assert_eq!(validate_category("/ /").unwrap(), None);
        assert_eq!(validate_category("Work").unwrap().unwrap().as_str(), "Work");
        assert_eq!(validate_category("/Work/Sub/").unwrap().unwrap().as_str(), "Work/Sub");
        let depth16 = vec!["c"; 16].join("/");
        assert_eq!(validate_category(&depth16).unwrap().unwrap().depth(), 16);
        let depth17 = vec!["c"; 17].join("/");
        assert!(validate_category(&depth17).is_err());
        for bad in ["..", ".", "Work/../Etc", ".hidden", "Work/.git", "a\\b", "a\0b"] {
            assert!(validate_category(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn title_sanitization_and_derivation() {
        assert_eq!(sanitize_title(None, "\n  ## Shopping list \n- Milk"), "Shopping list");
        assert_eq!(sanitize_title(Some("   "), "# First\nSecond"), "First");
        assert_eq!(sanitize_title(None, "   \n  "), "New note");
        assert_eq!(sanitize_explicit_title("..."), "New note");
        assert_eq!(sanitize_explicit_title("///"), "New note");
        assert_eq!(sanitize_explicit_title(""), "New note");
        assert_eq!(sanitize_explicit_title(". . .a"), "a");
        assert_eq!(sanitize_explicit_title(".././.a"), "a");
        assert_eq!(sanitize_explicit_title(". . ."), "New note");
        assert_eq!(
            sanitize_explicit_title("..a/b\\c:d*e?f\"g<h>i|j\nk"),
            "a b c d e f g h i j k"
        );
        // Truncates multibyte UTF-8 safely at <= 200 bytes, preserving exact 200-byte stems.
        assert_eq!(
            sanitize_explicit_title(&"a".repeat(MAX_TITLE_BYTES)).len(),
            MAX_TITLE_BYTES
        );
        assert_eq!(
            sanitize_explicit_title(&"a".repeat(MAX_TITLE_BYTES + 10)).len(),
            MAX_TITLE_BYTES
        );
        let odd_utf8 = format!("a{}", "é".repeat(120));
        let clean = sanitize_explicit_title(&odd_utf8);
        assert_eq!(clean.len(), MAX_TITLE_BYTES - 1);
        assert!(SafePath::new(&format!("{clean}.md")).is_ok());
    }

    #[tokio::test]
    async fn status_err_headers_and_read_json_body_boundaries() {
        for (code, want) in [
            (StatusCode::BAD_REQUEST, "Invalid request"),
            (StatusCode::NOT_FOUND, "Note not found"),
            (StatusCode::CONFLICT, "Conflict"),
            (StatusCode::PRECONDITION_FAILED, "Precondition failed"),
            (StatusCode::PAYLOAD_TOO_LARGE, "Note too large"),
            (StatusCode::UNSUPPORTED_MEDIA_TYPE, "Note is not valid UTF-8"),
            (StatusCode::INSUFFICIENT_STORAGE, "Insufficient storage"),
            (StatusCode::SERVICE_UNAVAILABLE, "Service unavailable"),
            (StatusCode::INTERNAL_SERVER_ERROR, "Request failed"),
        ] {
            let r = status_err(code);
            assert_eq!(r.status(), code);
            assert_eq!(
                r.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/json; charset=utf-8"
            );
            let b = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["message"], want);
        }
        let r304 = notes_headers(StatusCode::NOT_MODIFIED, Some("abc"), None, Body::empty());
        assert!(r304.headers().get(header::CONTENT_TYPE).is_none());

        assert_eq!(
            read_json_body(Body::from("abcd"), 4).await.unwrap(),
            Bytes::from_static(b"abcd")
        );
        let err = read_json_body(Body::from("abcdef"), 4).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn etag_math_tracks_metadata_and_exclude() {
        let m1 = sample_meta();
        let e1 = note_etag("Note.md", &m1);
        assert_eq!(e1.len(), 32);
        let mut m2 = m1.clone();
        m2.favorite = true;
        assert_ne!(e1, note_etag("Note.md", &m2));
        assert_ne!(e1, note_etag("Sub/Note.md", &m1));
        assert_eq!(http_note_etag(&e1, 0), e1);
        assert_ne!(http_note_etag(&e1, EX_CONTENT), e1);
        assert_ne!(
            collection_etag(None, 0, None, &[(1, &e1, 10)]),
            collection_etag(Some("Work"), 0, None, &[(1, &e1, 10)])
        );
        assert_ne!(
            collection_etag(None, 0, None, &[(1, &e1, 10)]),
            collection_etag(None, EX_CONTENT, None, &[(1, &e1, 10)])
        );
        assert_ne!(
            collection_etag(None, 0, None, &[(1, &e1, 10)]),
            collection_etag(None, 0, Some(10), &[(1, &e1, 10)])
        );
    }

    #[test]
    fn query_parsing_handles_empty_encoded_and_malformed() {
        assert_eq!(ListQuery::parse(""), ListQuery::default());
        assert_eq!(ListQuery::parse("pruneBefore=0").prune_before, Some(0));
        let q = ListQuery::parse("category=Work%2FSub&exclude=content,etag,id,unknown&chunkSize=50&chunkCursor=100");
        assert_eq!(q.category.as_deref(), Some("Work/Sub"));
        assert_eq!(q.exclude, EX_CONTENT | EX_ETAG);
        assert_eq!(q.chunk_size, Some(50));
        assert_eq!(q.chunk_cursor, 100);
        // Malformed numbers and unknown params ignored safely.
        let bad = ListQuery::parse("pruneBefore=nope&chunkSize=0&chunkCursor=-5&foo=bar");
        assert_eq!(bad.prune_before, None);
        assert_eq!(bad.chunk_size, None);
        assert_eq!(bad.chunk_cursor, 0);

        // Plus-decoded category and every excludable field bit.
        let all = ListQuery::parse(
            "category=My+Notes&exclude=etag,readonly,content,title,category,favorite,modified,error,errorType,id",
        );
        assert_eq!(all.category.as_deref(), Some("My Notes"));
        assert_eq!(
            all.exclude,
            EX_ETAG
                | EX_READONLY
                | EX_CONTENT
                | EX_TITLE
                | EX_CATEGORY
                | EX_FAVORITE
                | EX_MODIFIED
                | EX_ERROR
                | EX_ERROR_TYPE
        );
    }

    #[test]
    fn etag_matches_and_valid_modified_boundaries() {
        assert!(etag_matches("*", "abc"));
        assert!(etag_matches("abc", "abc"));
        assert!(etag_matches("\"abc\"", "abc"));
        assert!(etag_matches("W/\"abc\"", "abc"));
        assert!(etag_matches("\"other\", \"abc\"", "abc"));
        assert!(!etag_matches("\"other\"", "abc"));
        assert!(!etag_matches("", "abc"));

        assert_eq!(valid_modified(None), None);
        assert_eq!(valid_modified(Some(-1)), None);
        assert_eq!(valid_modified(Some(0)), None);
        assert_eq!(valid_modified(Some(1)), Some(1));
        assert_eq!(valid_modified(Some(crate::dav::MAX_MTIME)), Some(crate::dav::MAX_MTIME));
        assert_eq!(valid_modified(Some(crate::dav::MAX_MTIME + 1)), None);

        // serialize_note with all exclude bits leaves only `id`.
        let m = sample_meta();
        let entry = build_entry(
            SafePath::new("Notes/a.md").unwrap(),
            "a.md".into(),
            String::new(),
            "a.md",
            ".md",
            m,
        );
        let all_ex = EX_ETAG
            | EX_READONLY
            | EX_CONTENT
            | EX_TITLE
            | EX_CATEGORY
            | EX_FAVORITE
            | EX_MODIFIED
            | EX_ERROR
            | EX_ERROR_TYPE;
        let only_id: serde_json::Value =
            serde_json::from_str(&serialize_note(&entry, "body", false, false, all_ex)).unwrap();
        assert_eq!(only_id.as_object().unwrap().len(), 1);
        assert_eq!(only_id["id"], entry.id);
    }

    proptest! {
        #[test]
        fn notes_sanitizers_never_escape_or_panic(raw in ".*", title in prop::option::of(".*"), body in ".*") {
            if let Ok(p) = validate_notes_path(&raw) {
                prop_assert!(p.depth() <= MAX_NOTES_PATH_DEPTH);
                prop_assert!(!p.as_str().split('/').any(|c| c.starts_with('.')));
            }
            if let Ok(Some(c)) = validate_category(&raw) {
                prop_assert!(c.depth() <= MAX_CATEGORY_DEPTH);
                prop_assert!(!c.as_str().split('/').any(|c| c.starts_with('.')));
            }
            let s = sanitize_title(title.as_deref(), &body);
            prop_assert!(!s.is_empty());
            prop_assert!(s.len() <= MAX_TITLE_BYTES);
            prop_assert!(!s.starts_with('.'));
            let fname = format!("{s}.md");
            prop_assert!(SafePath::new(&fname).is_ok());
            let _ = ListQuery::parse(&raw);
        }
    }
}

#[cfg(test)]
mod fs_tests {
    use super::*;
    use crate::http::tests::{Env, env};
    use std::os::unix::fs::symlink;

    fn alice(e: &Env) -> (UserCtx, std::path::PathBuf) {
        let t = e.state.registry.by_name("alpha").unwrap();
        let u = UserCtx::local_admin(&t, "alice").unwrap();
        (u, e.a_root.path().join("alice"))
    }

    #[test]
    fn walk_missing_folder_returns_empty_and_file_returns_not_a_dir() {
        let e = env();
        let (u, disk) = alice(&e);
        let root = u.root().unwrap();
        let np = SafePath::new("Notes").unwrap();
        assert!(walk_notes(&root, &np).unwrap().is_empty());
        assert_eq!(inspect_notes_folder(&root, &np), FolderState::Missing);

        std::fs::write(disk.join("Notes"), b"not a dir").unwrap();
        assert!(matches!(walk_notes(&root, &np), Err(WalkError::NotADir)));
        assert_eq!(inspect_notes_folder(&root, &np), FolderState::NotADir);
        // Ancestor is a regular file (ENOTDIR) -> NotADir on inspect, WalkError::Io on walk.
        let nested = SafePath::new("Notes/Sub").unwrap();
        assert_eq!(inspect_notes_folder(&root, &nested), FolderState::NotADir);
        assert!(matches!(walk_notes(&root, &nested), Err(WalkError::Io(_))));
        assert!(pick_free_path(&root, &np, "a", ".md").is_err());
    }

    #[test]
    fn walk_ensure_dirs_and_size_boundaries() {
        use std::os::unix::fs::PermissionsExt;
        let e = env();
        let (u, disk) = alice(&e);
        let root = u.root().unwrap();
        let np = SafePath::new("Notes").unwrap();

        // Unreadable subfolder -> walk returns WalkError::Io.
        let closed = disk.join("Notes/closed");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::set_permissions(&closed, PermissionsExt::from_mode(0o000)).unwrap();
        let walked = walk_notes(&root, &np);
        std::fs::set_permissions(&closed, PermissionsExt::from_mode(0o700)).unwrap();
        assert!(matches!(walked, Err(WalkError::Io(_))));

        // ensure_dirs: file in path -> CONFLICT; non-writable parent -> FORBIDDEN.
        std::fs::write(disk.join("Notes/blocker"), b"file").unwrap();
        assert_eq!(
            ensure_dirs(&root, &SafePath::new("Notes/blocker/sub").unwrap()),
            Err(StatusCode::CONFLICT)
        );
        std::fs::set_permissions(disk.join("Notes"), PermissionsExt::from_mode(0o500)).unwrap();
        let denied = ensure_dirs(&root, &SafePath::new("Notes/newsub").unwrap());
        std::fs::set_permissions(disk.join("Notes"), PermissionsExt::from_mode(0o700)).unwrap();
        assert_eq!(denied, Err(StatusCode::FORBIDDEN));

        // Exact NOTE_MAX_BYTES accepted on create & update; NOTE_MAX_BYTES + 2 refused (413).
        let at_cap = "x".repeat(NOTE_MAX_BYTES);
        let over_cap = "x".repeat(NOTE_MAX_BYTES + 2);
        let (created, body) = create_note_fs(&u, &np, Some("Cap"), &at_cap, None, false, None).unwrap();
        assert_eq!(body.len(), NOTE_MAX_BYTES);
        assert_eq!(
            create_note_fs(&u, &np, Some("TooBig"), &over_cap, None, false, None).unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let (_, updated_body) = update_note_fs(
            &u,
            &np,
            created.id,
            None,
            NotePatch {
                content: Some(at_cap),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(updated_body.len(), NOTE_MAX_BYTES);
        assert_eq!(
            update_note_fs(
                &u,
                &np,
                created.id,
                None,
                NotePatch {
                    content: Some(over_cap),
                    ..Default::default()
                },
            )
            .unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn walk_size_and_depth_boundaries() {
        let e = env();
        let (u, disk) = alice(&e);
        let notes = disk.join("Notes");
        std::fs::create_dir_all(&notes).unwrap();
        // Exact NOTE_MAX_BYTES included; NOTE_MAX_BYTES + 1 skipped.
        std::fs::write(notes.join("at_max.md"), vec![b'a'; NOTE_MAX_BYTES]).unwrap();
        std::fs::write(notes.join("over_max.md"), vec![b'a'; NOTE_MAX_BYTES + 1]).unwrap();
        // Depth 16 subfolder included; depth 17 skipped.
        let d16 = notes.join(vec!["d"; MAX_CATEGORY_DEPTH].join("/"));
        let d17 = d16.join("too_deep");
        std::fs::create_dir_all(&d17).unwrap();
        std::fs::write(d16.join("in16.md"), b"ok").unwrap();
        std::fs::write(d17.join("in17.md"), b"skip").unwrap();

        let root = u.root().unwrap();
        let np = SafePath::new("Notes").unwrap();
        let list = walk_notes(&root, &np).unwrap();
        let titles: Vec<&str> = list.iter().map(|n| n.title.as_str()).collect();
        assert!(titles.contains(&"at_max"));
        assert!(!titles.contains(&"over_max"));
        assert!(titles.contains(&"in16"));
        assert!(!titles.contains(&"in17"));
        // read_note_content at exact cap succeeds; over cap returns Ok(Err(())).
        assert_eq!(
            read_note_content(&root, &SafePath::new("Notes/at_max.md").unwrap())
                .unwrap()
                .unwrap()
                .len(),
            NOTE_MAX_BYTES
        );
        assert!(
            read_note_content(&root, &SafePath::new("Notes/over_max.md").unwrap())
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn walk_skips_hidden_symlinks_non_md_and_oversized() {
        let e = env();
        let (u, disk) = alice(&e);
        let notes = disk.join("Notes");
        std::fs::create_dir_all(notes.join(".hidden_dir")).unwrap();
        std::fs::create_dir_all(notes.join("Work/Sub")).unwrap();
        std::fs::write(notes.join(".secret.md"), b"secret").unwrap();
        std::fs::write(notes.join(".hidden_dir/x.md"), b"hidden").unwrap();
        std::fs::write(notes.join("plain.txt"), b"txt").unwrap();
        std::fs::write(notes.join("photo.jpg"), b"\xff\xd8").unwrap();
        std::fs::write(notes.join("big.md"), vec![b'a'; NOTE_MAX_BYTES + 1]).unwrap();
        std::fs::write(notes.join("ok.md"), b"hello").unwrap();
        std::fs::write(notes.join("Work/Sub/UPPER.MD"), b"nested").unwrap();
        let _ = symlink(notes.join("ok.md"), notes.join("link.md"));

        let root = u.root().unwrap();
        let np = SafePath::new("Notes").unwrap();
        assert_eq!(inspect_notes_folder(&root, &np), FolderState::Exists);
        let mut list = walk_notes(&root, &np).unwrap();
        list.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].title, "UPPER");
        assert_eq!(list[0].category, "Work/Sub");
        assert_eq!(list[0].modified, list[0].meta.mtime.max(list[0].meta.ctime));
        assert_eq!(list[1].title, "ok");
        assert_eq!(list[1].category, "");
    }

    #[test]
    fn walk_fails_closed_above_caps() {
        let e = env();
        let (u, disk) = alice(&e);
        let notes = disk.join("Notes");
        std::fs::create_dir_all(&notes).unwrap();
        for i in 0..3 {
            std::fs::write(notes.join(format!("n{i}.md")), b"x").unwrap();
        }
        let root = u.root().unwrap();
        let np = SafePath::new("Notes").unwrap();
        assert_eq!(walk_notes_bounded(&root, &np, 3, 10).unwrap().len(), 3);
        assert!(matches!(
            walk_notes_bounded(&root, &np, 2, 10),
            Err(WalkError::LimitExceeded)
        ));

        std::fs::create_dir_all(notes.join("d1")).unwrap();
        std::fs::create_dir_all(notes.join("d2")).unwrap();
        // Root dir + d1 + d2 = 3 dirs.
        assert!(walk_notes_bounded(&root, &np, 10, 3).is_ok());
        assert!(matches!(
            walk_notes_bounded(&root, &np, 10, 2),
            Err(WalkError::LimitExceeded)
        ));
    }

    #[test]
    fn create_note_collisions_2_through_99_and_409_at_100() {
        let e = env();
        let (u, _disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let (first, _) = create_note_fs(&u, &np, Some("Foo"), "body", None, false, None).unwrap();
        assert_eq!(first.title, "Foo");
        for n in 2..=99 {
            let (entry, _) = create_note_fs(&u, &np, Some("Foo"), "body", None, false, None).unwrap();
            assert_eq!(entry.title, format!("Foo ({n})"));
        }
        let err = create_note_fs(&u, &np, Some("Foo"), "body", None, false, None).unwrap_err();
        assert_eq!(err, StatusCode::CONFLICT);
    }

    #[test]
    fn update_resending_unchanged_title_and_category_keeps_path() {
        let e = env();
        let (u, disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let cat = SafePath::new("Work").unwrap();
        let (created, _) = create_note_fs(&u, &np, Some("Plan"), "v1", Some(&cat), false, None).unwrap();
        let (updated, content) = update_note_fs(
            &u,
            &np,
            created.id,
            Some(&created.etag),
            NotePatch {
                title: Some("Plan".into()),
                content: Some("v2".into()),
                category: Some(Some(cat)),
                favorite: Some(false),
                modified: None,
            },
        )
        .unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.title, "Plan");
        assert_eq!(updated.category, "Work");
        assert_eq!(updated.full_path, created.full_path);
        assert_eq!(content, "v2");
        assert!(!disk.join("Notes/Work/Plan (2).md").exists());
        // Omitting `category` keeps the existing category rather than moving to root.
        let (kept, _) = update_note_fs(
            &u,
            &np,
            updated.id,
            None,
            NotePatch {
                content: Some("v3".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(kept.category, "Work");
        assert_eq!(kept.full_path, created.full_path);
    }

    #[test]
    fn update_favorite_and_rename_preserve_fileid_and_bump_modified() {
        let e = env();
        let (u, _disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let (created, _) = create_note_fs(&u, &np, Some("Idea"), "text", None, false, Some(1_600_000_000)).unwrap();
        let root = u.root().unwrap();
        let raw_before = etag::of(&root.meta(Some(&created.full_path)).unwrap());
        let dir_etag_before = etag::of(&root.meta(Some(&np)).unwrap());

        let (fav_note, _) = update_note_fs(
            &u,
            &np,
            created.id,
            Some(&created.etag),
            NotePatch {
                favorite: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fav_note.id, created.id);
        assert!(fav_note.meta.favorite);
        assert_ne!(fav_note.etag, created.etag);
        assert!(fav_note.modified >= 1_600_000_000);
        // WebDAV file ETag unchanged on favorite-only toggle.
        assert_eq!(etag::of(&root.meta(Some(&fav_note.full_path)).unwrap()), raw_before);
        // Parent folder ETag renewed via journaled.
        assert_ne!(etag::of(&root.meta(Some(&np)).unwrap()), dir_etag_before);

        // Move to nested category + rename keeps fileid.
        let nested = SafePath::new("Proj/2026").unwrap();
        let (moved, _) = update_note_fs(
            &u,
            &np,
            fav_note.id,
            Some(&format!("\"{}\"", fav_note.etag)),
            NotePatch {
                title: Some("Renamed".into()),
                category: Some(Some(nested)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(moved.id, created.id);
        assert_eq!(moved.title, "Renamed");
        assert_eq!(moved.category, "Proj/2026");
        assert!(moved.meta.favorite);
    }

    #[test]
    fn update_refuses_non_utf8_415_and_etag_mismatch_412() {
        let e = env();
        let (u, disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let (created, _) = create_note_fs(&u, &np, Some("Good"), "ok", None, false, None).unwrap();
        let err = update_note_fs(
            &u,
            &np,
            created.id,
            Some("\"wrong-etag\""),
            NotePatch {
                content: Some("new".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err, StatusCode::PRECONDITION_FAILED);

        std::fs::write(disk.join("Notes/binary.md"), [0xff, 0xfe, 0x00]).unwrap();
        let bin = walk_notes(&u.root().unwrap(), &np)
            .unwrap()
            .into_iter()
            .find(|n| n.title == "binary")
            .unwrap();
        let err = update_note_fs(
            &u,
            &np,
            bin.id,
            None,
            NotePatch {
                content: Some("overwrite".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[test]
    fn delete_note_moves_to_trash_and_keeps_identity() {
        let e = env();
        let (u, _disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let (created, _) = create_note_fs(&u, &np, Some("Temp"), "bye", None, true, None).unwrap();
        delete_note_fs(&u, &np, created.id).unwrap();
        assert!(walk_notes(&u.root().unwrap(), &np).unwrap().is_empty());
        let root = u.root().unwrap();
        let trashed = root.trash_list().unwrap();
        assert_eq!(trashed.len(), 1);
        let restored = crate::dav::write::restore(&u, &trashed[0].slot).unwrap();
        let back = walk_notes(&root, &np).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].id, created.id);
        assert_eq!(back[0].full_path, restored);
        assert!(back[0].meta.favorite);
    }

    #[tokio::test]
    async fn stream_handles_concurrent_deletion_with_valid_json() {
        let e = env();
        let (u, disk) = alice(&e);
        let np = SafePath::new("Notes").unwrap();
        let (n1, _) = create_note_fs(&u, &np, Some("First"), "one", None, false, None).unwrap();
        let (n2, _) = create_note_fs(&u, &np, Some("Second"), "two", None, false, None).unwrap();
        let entries = vec![n1.clone(), n2.clone()];

        // First vanishes between pass 1 and pass 2 -> valid 1-element array, no leading comma.
        std::fs::remove_file(disk.join(n1.full_path.as_str())).unwrap();
        let body = stream_notes_body(u.root().unwrap(), entries.clone(), None, 0, false);
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["id"], n2.id);

        // Both vanish -> valid empty array `[]`.
        std::fs::remove_file(disk.join(n2.full_path.as_str())).unwrap();
        let body = stream_notes_body(u.root().unwrap(), entries, None, 0, false);
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"[]");
    }
}

#[cfg(all(test, feature = "fuzzing"))]
mod fuzz_seeds {
    use super::*;

    #[test]
    fn notes_seeds_replay() {
        let mut count = 0usize;
        for entry in std::fs::read_dir("fuzz/corpus/notes").unwrap() {
            let data = std::fs::read(entry.unwrap().path()).unwrap();
            fuzz_notes(&data);
            count += 1;
        }
        assert!(count >= 4);
    }
}

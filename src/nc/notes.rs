//! Nextcloud Notes REST API v1.3 (`/index.php/apps/notes/api/v1/...`), backed by plain `.md` files in each
//! user's configured folder.

use crate::auth::UserCtx;
use crate::dav::write::{journaled, write_status};
use crate::etag;
use crate::fs::{Meta, Root, SafePath};
use axum::http::StatusCode;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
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

pub(crate) const EX_ETAG: u16 = 1 << 0;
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
    let trimmed = raw.trim().trim_matches('/');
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
    let trimmed = raw.trim_matches('/');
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
    let trimmed = out.trim().trim_start_matches('.').trim();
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
    let final_stem = trimmed.get(..cut).unwrap_or("").trim().trim_start_matches('.').trim();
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
    #[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum WalkError {
    NotADir,
    LimitExceeded,
    Io(io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum FolderState {
    Exists,
    Missing,
    NotADir,
    TooLarge,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))]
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

#[cfg_attr(not(test), allow(dead_code))]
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

#[cfg_attr(not(test), allow(dead_code))]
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
        let reader = match root.read_dir(Some(&dir_path)) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(WalkError::Io(e)),
        };
        for item in reader {
            let (name, meta) = match item {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(WalkError::Io(e)),
            };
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

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn inspect_notes_folder(root: &Root, notes_path: &SafePath) -> FolderState {
    match root.meta(Some(notes_path)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => FolderState::Missing,
        Err(_) => FolderState::Missing,
        Ok(m) if !m.is_dir => FolderState::NotADir,
        Ok(_) => match walk_notes(root, notes_path) {
            Ok(_) => FolderState::Exists,
            Err(WalkError::LimitExceeded) => FolderState::TooLarge,
            Err(WalkError::NotADir) => FolderState::NotADir,
            Err(WalkError::Io(_)) => FolderState::Exists,
        },
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn read_note_content(root: &Root, path: &SafePath) -> io::Result<std::result::Result<String, ()>> {
    let (file, meta) = root.open_file(path)?;
    if !meta.is_file || meta.size > NOTE_MAX_BYTES as u64 {
        return Ok(Err(()));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.size).unwrap_or(0).min(NOTE_MAX_BYTES));
    file.take(NOTE_MAX_BYTES as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > NOTE_MAX_BYTES {
        return Ok(Err(()));
    }
    Ok(String::from_utf8(buf).map_err(|_| ()))
}

fn ensure_dirs(root: &Root, target: &SafePath) -> std::result::Result<Vec<SafePath>, StatusCode> {
    let mut created = Vec::new();
    let mut acc = String::new();
    for seg in target.as_str().split('/') {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        let p = SafePath::new(&acc).map_err(|_| StatusCode::BAD_REQUEST)?;
        match root.meta(Some(&p)) {
            Ok(m) if m.is_dir => {}
            Ok(_) => return Err(StatusCode::CONFLICT),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match root.mkdir(&p) {
                Ok(_) => created.push(p),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(write_status(&e)),
            },
            Err(e) => return Err(write_status(&e)),
        }
    }
    Ok(created)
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

fn collect_parent_dirs(paths: &[&SafePath]) -> Vec<Option<SafePath>> {
    let mut dirs: Vec<Option<SafePath>> = Vec::new();
    for p in paths {
        let mut cur = p.split_parent().0;
        if !dirs.contains(&cur) {
            dirs.push(cur.clone());
        }
        while let Some(d) = cur {
            let parent = d.split_parent().0;
            if !dirs.contains(&parent) {
                dirs.push(parent.clone());
            }
            cur = parent;
        }
    }
    dirs
}

#[cfg_attr(not(test), allow(dead_code))]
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

    // Ensure target_dir exists inside journaled write (recording root/ancestors if dirs created).
    let dir_parents = collect_parent_dirs(&[&target_dir]);
    let mut journal_dirs: Vec<Option<&SafePath>> = vec![Some(&target_dir)];
    for p in &dir_parents {
        let r = p.as_ref();
        if !journal_dirs.contains(&r) {
            journal_dirs.push(r);
        }
    }

    let mut chosen: Option<(SafePath, String)> = None;
    let res = journaled(u, &root, &journal_dirs, || {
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

#[cfg_attr(not(test), allow(dead_code))]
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
    let mut extra_parents = collect_parent_dirs(&[&target_dir]);
    if !extra_parents.contains(&old_parent) {
        extra_parents.push(old_parent);
    }
    let mut journal_dirs: Vec<Option<&SafePath>> = vec![Some(&target_dir)];
    for p in &extra_parents {
        let r = p.as_ref();
        if !journal_dirs.contains(&r) {
            journal_dirs.push(r);
        }
    }

    let mut final_chosen: Option<(SafePath, String)> = None;
    let content_ref = patch.content.as_deref();
    let fav_opt = patch.favorite;
    let cur_fav = current.meta.favorite;
    let cur_path = current.full_path.clone();
    let cur_name_owned = current_name.to_owned();
    let res = journaled(u, &root, &journal_dirs, || {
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

#[cfg_attr(not(test), allow(dead_code))]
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
        assert_eq!(
            sanitize_explicit_title("..a/b\\c:d*e?f\"g<h>i|j\nk"),
            "a b c d e f g h i j k"
        );
        // Truncates multibyte UTF-8 safely at <= 200 bytes.
        let long = "é".repeat(150);
        let clean = sanitize_explicit_title(&long);
        assert!(clean.len() <= MAX_TITLE_BYTES);
        assert!(!clean.is_empty());
        assert!(SafePath::new(&format!("{clean}.md")).is_ok());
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
}

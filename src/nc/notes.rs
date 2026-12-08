//! Nextcloud Notes REST API v1.3 (`/index.php/apps/notes/api/v1/...`), backed by plain `.md` files in each
//! user's configured folder.

use crate::etag;
use crate::fs::{Meta, SafePath};
use sha2::{Digest, Sha256};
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

//! Bounded literal content search across text files for MCP (`files_grep`).
//!
//! No regex engine (zero ReDoS risk, zero extra crates), fixed per-file and total byte budgets, wall-clock deadline,
//! binary/non-UTF-8 skipping, and UTF-8-safe excerpt slicing.

use crate::fs::{Root, SafePath};
use crate::web::render::{Kind, kind, looks_text, no_extension};
use serde_json::{Value, json};
use std::io::Read;
use std::time::{Duration, Instant};

pub(crate) const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 500;
pub(crate) const MAX_MATCHES: usize = 200;
pub(crate) const MAX_MATCHES_PER_FILE: usize = 20;
pub(crate) const DEFAULT_MATCHES: usize = 50;
pub(crate) const DEFAULT_MATCHES_PER_FILE: usize = 5;
pub(crate) const GREP_WAIT: Duration = Duration::from_secs(2);
const DEADLINE: Duration = Duration::from_secs(5);
const EXCERPT_CHARS: usize = 200;
const PROBE_BYTES: usize = 4096;

/// Files inspected by `files_grep`: the editor's plain-text/Markdown extensions plus extensionless files
/// (which are further verified with `looks_text` after reading). Binary extensions are never opened.
pub(crate) fn is_candidate(name: &str) -> bool {
    matches!(kind(name), Kind::Text | Kind::Markdown) || no_extension(name)
}

pub(crate) struct Options {
    pub query: String,
    pub case_sensitive: bool,
    pub max_matches: usize,
    pub max_per_file: usize,
    pub max_total_bytes: u64,
    pub deadline: Instant,
}

impl Options {
    pub(crate) fn new(query: String, case_sensitive: bool, max_matches: usize, max_per_file: usize) -> Self {
        Self {
            query,
            case_sensitive,
            max_matches,
            max_per_file,
            max_total_bytes: MAX_TOTAL_BYTES,
            deadline: Instant::now() + DEADLINE,
        }
    }
}

pub(crate) struct Outcome {
    pub matches: Vec<Value>,
    pub scanned_files: usize,
    pub skipped_large: usize,
    pub skipped_binary: usize,
    pub truncated: bool,
}

struct Matcher {
    needle: String,
    needle_lower: String,
    case_sensitive: bool,
    ascii: bool,
}

impl Matcher {
    fn new(query: &str, case_sensitive: bool) -> Self {
        let ascii = query.is_ascii();
        let needle_lower = if case_sensitive {
            String::new()
        } else {
            query.to_lowercase()
        };
        Self {
            needle: query.to_owned(),
            needle_lower,
            case_sensitive,
            ascii,
        }
    }

    /// Returns the character index in `line` where the first match starts, or `None`.
    /// Uses linear-time `str::find` via a reusable scratch buffer for ASCII case-insensitive matching,
    /// and maps lowercased byte offsets back to original `line` char indices for expanding Unicode case-folds.
    fn find_char_index(&self, line: &str, scratch: &mut String) -> Option<usize> {
        if self.case_sensitive {
            let pos = line.find(&self.needle)?;
            return Some(line.get(..pos).map_or(0, |s| s.chars().count()));
        }
        if self.ascii {
            scratch.clear();
            scratch.push_str(line);
            scratch.make_ascii_lowercase();
            let pos = scratch.find(&self.needle_lower)?;
            return Some(line.get(..pos).map_or(0, |s| s.chars().count()));
        }
        let lower = line.to_lowercase();
        let pos = lower.find(&self.needle_lower)?;
        let mut lower_bytes = 0usize;
        for (orig_idx, c) in line.chars().enumerate() {
            let next = lower_bytes + c.to_lowercase().map(char::len_utf8).sum::<usize>();
            if pos < next {
                return Some(orig_idx);
            }
            lower_bytes = next;
        }
        Some(0)
    }
}

/// Slices at most `EXCERPT_CHARS` characters (including ellipses) centered around `match_char`.
fn excerpt(line: &str, match_char: usize, needle_chars: usize) -> String {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= EXCERPT_CHARS {
        return line.to_owned();
    }
    let at = match_char.min(chars.len());
    let body_cap = EXCERPT_CHARS - 2;
    let span = needle_chars.min(body_cap);
    let context = body_cap.saturating_sub(span) / 2;
    let start = at.saturating_sub(context).min(chars.len().saturating_sub(body_cap));
    let lead = usize::from(start > 0);
    let max_body = EXCERPT_CHARS.saturating_sub(lead);
    let end = (start + max_body).min(chars.len());
    let trail = usize::from(end < chars.len());
    let end = (start + EXCERPT_CHARS.saturating_sub(lead + trail)).min(chars.len());
    let mut out = String::with_capacity(EXCERPT_CHARS + 4);
    if lead > 0 {
        out.push('…');
    }
    if let Some(slice) = chars.get(start..end) {
        out.extend(slice);
    }
    if trail > 0 {
        out.push('…');
    }
    out
}

/// Scans an explicit list of candidate paths under `root`, enforcing size, byte, match and deadline caps.
pub(crate) fn scan_paths(root: &Root, paths: &[SafePath], opts: &Options, initial_truncated: bool) -> Outcome {
    let matcher = Matcher::new(&opts.query, opts.case_sensitive);
    let needle_chars = opts.query.chars().count();
    let mut matches = Vec::new();
    let mut scanned_files = 0usize;
    let mut skipped_large = 0usize;
    let mut skipped_binary = 0usize;
    let mut truncated = initial_truncated;
    let mut total_read = 0u64;
    let mut buf = Vec::new();
    let mut scratch = String::new();

    for p in paths {
        if matches.len() >= opts.max_matches || Instant::now() >= opts.deadline {
            truncated = true;
            break;
        }
        let remaining = opts.max_total_bytes.saturating_sub(total_read);
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Ok((file, meta)) = root.open_file(p) else {
            continue;
        };
        if meta.size > MAX_FILE_BYTES {
            skipped_large += 1;
            truncated = true;
            continue;
        }
        if meta.size > remaining {
            truncated = true;
            break;
        }
        buf.clear();
        let cap = (MAX_FILE_BYTES + 1).min(remaining + 1);
        if file.take(cap).read_to_end(&mut buf).is_err() {
            continue;
        }
        if buf.len() as u64 > MAX_FILE_BYTES {
            skipped_large += 1;
            truncated = true;
            continue;
        }
        if buf.len() as u64 > remaining {
            truncated = true;
            break;
        }
        total_read = total_read.saturating_add(buf.len() as u64);
        let probe = buf.get(..buf.len().min(PROBE_BYTES)).unwrap_or_default();
        if !looks_text(probe) || buf.contains(&0) {
            skipped_binary += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            skipped_binary += 1;
            continue;
        };
        scanned_files += 1;
        let mut file_hits = 0usize;
        for (idx, line) in text.split('\n').enumerate() {
            if idx & 0xff == 0 && Instant::now() >= opts.deadline {
                truncated = true;
                break;
            }
            if let Some(ch) = matcher.find_char_index(line, &mut scratch) {
                matches.push(json!({
                    "path": p.as_str(),
                    "line": idx + 1,
                    "excerpt": excerpt(line, ch, needle_chars),
                }));
                file_hits += 1;
                if matches.len() >= opts.max_matches {
                    truncated = true;
                    break;
                }
                if file_hits >= opts.max_per_file {
                    break;
                }
            }
        }
    }

    Outcome {
        matches,
        scanned_files,
        skipped_large,
        skipped_binary,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::Root;

    fn sp(s: &str) -> SafePath {
        SafePath::new(s).unwrap()
    }

    #[test]
    fn excerpt_and_matcher_edges() {
        // Short line returned intact (CRLF stripped).
        assert_eq!(excerpt("hello world\r", 6, 5), "hello world");
        // Match at start, middle and end of a long UTF-8 line stays <= EXCERPT_CHARS (including ellipses).
        let long = format!("{}é{}", "α".repeat(300), "β".repeat(300));
        let mid = excerpt(&long, 300, 1);
        assert!(mid.starts_with('…') && mid.ends_with('…'));
        assert!(mid.contains('é'));
        assert!(mid.chars().count() <= EXCERPT_CHARS);

        let head = excerpt(&long, 0, 1);
        assert!(!head.starts_with('…') && head.ends_with('…'));
        assert!(head.chars().count() <= EXCERPT_CHARS);
        let tail = excerpt(&long, 600, 1);
        assert!(tail.starts_with('…') && !tail.ends_with('…'));
        assert!(tail.chars().count() <= EXCERPT_CHARS);

        // Expanding Unicode case-fold ('İ' -> "i\u{307}") before the match still centers excerpt on the match.
        let expanding = format!("{}été{}", "İ".repeat(250), "a".repeat(250));
        let m = Matcher::new("Été", false);
        let mut scratch = String::new();
        let ch = m.find_char_index(&expanding, &mut scratch).unwrap();
        assert_eq!(ch, 250);
        let ex = excerpt(&expanding, ch, 3);
        assert!(ex.contains("été"), "{ex}");
        assert!(ex.chars().count() <= EXCERPT_CHARS);
    }

    #[test]
    fn byte_budget_deadline_and_invalid_utf8_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let root = Root::open_dir(dir.path()).unwrap();
        root.ensure_layout().unwrap();
        let big_a = "needle ".repeat(200);
        root.atomic_write(&sp("a.txt"), &mut big_a.as_bytes()).unwrap();
        root.atomic_write(&sp("b.txt"), &mut big_a.as_bytes()).unwrap();
        root.atomic_write(&sp("empty.txt"), &mut &b""[..]).unwrap();
        root.atomic_write(&sp("bad.txt"), &mut &b"hello \xff\xfe needle"[..])
            .unwrap();

        // Invalid UTF-8 file is counted as skipped_binary and never errors.
        let opts = Options::new("needle".into(), false, 10, 5);
        let out = scan_paths(&root, &[sp("bad.txt")], &opts, false);
        assert_eq!(out.skipped_binary, 1);
        assert!(out.matches.is_empty());

        // Total byte budget stops cleanly before scanning even an empty file once remaining == 0.
        let mut tight = Options::new("needle".into(), false, 10, 5);
        tight.max_total_bytes = big_a.len() as u64;
        let out = scan_paths(&root, &[sp("a.txt"), sp("empty.txt"), sp("b.txt")], &tight, false);
        assert_eq!(out.scanned_files, 1);
        assert!(out.truncated);

        // Expired deadline stops immediately with truncated=true.
        let mut expired = Options::new("needle".into(), false, 10, 5);
        expired.deadline = Instant::now() - Duration::from_secs(1);
        let out = scan_paths(&root, &[sp("a.txt")], &expired, false);
        assert_eq!(out.scanned_files, 0);
        assert!(out.truncated);
    }
}

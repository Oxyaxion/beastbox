//! In-memory search index, per user (§0.4, §0.5, §8 item 4).
//!
//! - **Built on first use** (first search), never at startup; **evicted** after inactivity.
//! - **Compact**: names are stored per folder (one name per entry, no full path); each folder is a
//!   slot of an arena, and its name is read from its parent's entry.
//! - **Kept up to date by the server's writes**: `journaled` (every write goes through it) only rereads the touched
//!   parent folders. A moved folder is found again by its identity (`fileid`): its contents are not reread.
//! - **Safety net**: the index remembers the root's ETag after each update; if it differs at search time
//!   (`rescan`, change outside the application, concurrent write), the index is rebuilt.
//! - **Bounded**: at most 1,000,000 entries per tenant (all users combined); beyond that, incomplete index flagged.

use crate::fs::{FileId, Meta, Root, SafePath};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Maximum entries indexed per tenant (≈ 88 bytes each: ~80 MB for the 1 million file target, §0.5).
pub const TENANT_MAX: usize = 1_000_000;
/// Maximum results returned per search.
pub const LIMIT: usize = 200;
/// Inactivity after which a user's index is freed.
pub const IDLE: Duration = Duration::from_secs(60 * 60);
/// Parallel folder readers during a cold full-tree build (matches `fs::RESCAN_READERS`, measured best on HDD & NVMe).
const BUILD_WORKERS: usize = crate::fs::RESCAN_READERS;

const NONE: u32 = u32::MAX;

struct Entry {
    name: Box<str>,
    size: u64,
    mtime: i64,
    /// Last activity (`Meta::ctime`).
    ctime: i64,
    /// `oc:fileid` (`etag::fileid`), for the clients' thumbnails (`core/preview?fileId=`).
    fileid: u64,
    /// Slot of the folder, or `NONE` for a file.
    dir: u32,
    tags: Box<[Box<str>]>,
    favorite: bool,
}

struct Dir {
    parent: u32,
    id: Option<FileId>,
    entries: Vec<Entry>,
    live: bool,
}

struct UserIndex {
    /// Slot 0: the user's root.
    dirs: Vec<Dir>,
    free: Vec<u32>,
    by_id: HashMap<FileId, u32>,
    root_etag: Option<[u8; 16]>,
    entries: usize,
    cap: usize,
    truncated: bool,
}

/// A search result.
#[derive(Debug, Clone)]
pub struct Hit {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: i64,
    /// Last activity (`Meta::ctime`).
    pub ctime: i64,
    pub tags: Vec<String>,
    pub favorite: bool,
}

#[derive(Debug, Default)]
pub struct Found {
    pub hits: Vec<Hit>,
    /// More than `LIMIT` results: only the first ones are returned.
    pub more: bool,
    /// Index stopped at the tenant's cap: files are missing.
    pub incomplete: bool,
    /// Entries that matched every other criterion in `Query` but exceeded `Query::max_size`.
    pub skipped_size: usize,
}

/// Query: every word in the name (case, accents and punctuation ignored), every pattern (`*.md`), every `tag:x`, the
/// filters `type:`, `is:fav`,
/// `after:` and `before:`, and those of the Nextcloud clients' WebDAV search (`dav::search`).
#[derive(Debug, Default)]
pub struct Query {
    /// Folded (`fold`), letters and digits only.
    pub words: Vec<String>,
    /// Folded, matched against the whole name: `*` any run of characters, `?` one (`glob`).
    pub globs: Vec<String>,
    /// Folded.
    pub tags: Vec<String>,
    /// Favorites only.
    pub favorites: bool,
    /// Modified strictly after / before (Unix seconds).
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub dirs_only: bool,
    /// Files whose name passes this filter (type deduced from the extension, by the caller).
    pub files_named: Option<Named>,
    /// Newest first: the `LIMIT` newest of the whole space, not the first ones found.
    pub newest: bool,
    /// "Newest" by last activity (`ctime`: added, changed, moved, tagged) instead of the modification date.
    pub by_activity: bool,
    /// Only inside this folder (its subfolders included).
    pub under: Option<SafePath>,
    /// Only inside any of these disjoint folders (overrides `under` when non-empty).
    pub under_any: Vec<SafePath>,
    /// Only the entry with this `oc:fileid`.
    /// shortcut: a full scan of the user's index per lookup (a few ms at 1 M entries); add a map if it shows up in the metrics.
    pub fileid: Option<u64>,
    /// Override the result cap (default `LIMIT` = 200; clamped to `1..=1000`).
    pub max_hits: Option<usize>,
    /// Keep only entries with `size <= max_size` (used by bounded content grep so oversized files never evict smaller ones).
    pub max_size: Option<u64>,
}

/// Filter on file names.
pub type Named = fn(&str) -> bool;

/// `type:` values. `folder` is handled apart (`dirs_only`).
pub const TYPES: [(&str, Named); 7] = [
    ("image", |n| crate::web::render::icon(n, false) == "image"),
    ("video", |n| crate::web::render::icon(n, false) == "video"),
    ("audio", |n| crate::web::render::icon(n, false) == "audio"),
    ("pdf", |n| crate::web::render::icon(n, false) == "pdf"),
    ("doc", |n| {
        matches!(crate::web::render::icon(n, false), "doc" | "sheet" | "md" | "text")
    }),
    ("archive", |n| crate::web::render::icon(n, false) == "archive"),
    ("code", |n| {
        matches!(crate::web::render::icon(n, false), "code" | "json")
    }),
];

impl Query {
    /// Unknown or invalid operators (`after:hier`, `12:30`) are searched as words.
    pub fn parse(q: &str) -> Self {
        let mut out = Self::default();
        for w in q.split_whitespace().take(16) {
            let (op, v) = w.split_once(':').unwrap_or(("", w));
            let date = || crate::web::render::period_start(v);
            match op {
                "tag" => out.tags.extend(crate::fs::normalize_tag(v).map(|t| fold(&t))),
                "type" if v == "folder" => out.dirs_only = true,
                "type" if TYPES.iter().any(|t| t.0 == v) => {
                    out.files_named = TYPES.iter().find(|t| t.0 == v).map(|t| t.1)
                }
                "is" if v == "fav" => out.favorites = true,
                "after" if date().is_some() => out.after = date().map(|t| t - 1),
                "before" if date().is_some() => out.before = date(),
                _ if let Some(g) = pattern(w) => out.globs.push(g),
                _ => out.words.extend(
                    fold(w)
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned),
                ),
            }
        }
        out
    }
    /// All of the user's favorites.
    pub fn favorites() -> Self {
        Self {
            favorites: true,
            ..Self::default()
        }
    }
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
            && self.globs.is_empty()
            && self.tags.is_empty()
            && !self.favorites
            && self.after.is_none()
            && self.before.is_none()
            && !self.dirs_only
            && self.files_named.is_none()
            && self.fileid.is_none()
    }
    /// Bitmask of `self.words` matched in `name` (folder names propagated down the tree).
    fn word_mask(&self, name: &str) -> u128 {
        let mut mask = 0u128;
        for (i, w) in self.words.iter().take(128).enumerate() {
            if contains_ci(name, w) {
                mask += 1u128 << i;
            }
        }
        mask
    }
    /// `None`: `e` does not pass. Otherwise its rank: 0, the name without its extension is exactly the words; 1, every
    /// word starts a word of the name; 2, elsewhere in the name; 3, split across ancestor folder(s) and the name.
    fn score(&self, e: &Entry, ancestor_words: u128) -> Option<u8> {
        let pass = self.fileid.is_none_or(|f| e.fileid == f)
            && (!self.favorites || e.favorite)
            && self.after.is_none_or(|a| e.mtime > a)
            && self.before.is_none_or(|b| e.mtime < b)
            && (!self.dirs_only || e.dir != NONE)
            && self.files_named.is_none_or(|f| e.dir == NONE && f(&e.name))
            && self.tags.iter().all(|t| e.tags.iter().any(|x| folded_eq(x, t)));
        if !pass {
            return None;
        }
        if self.words.is_empty() && self.globs.is_empty() {
            return Some(0);
        }
        let mut all_in_name = true;
        let mut any_in_name = false;
        for (i, w) in self.words.iter().enumerate() {
            if contains_ci(&e.name, w) {
                any_in_name = true;
            } else if ancestor_words.checked_shr(i as u32).is_some_and(|m| m & 1 != 0) {
                all_in_name = false;
            } else {
                return None;
            }
        }
        if !self.words.is_empty() && !any_in_name {
            return None;
        }
        let n = fold(&e.name);
        if !self.globs.iter().all(|g| glob(g, &n)) {
            return None;
        }
        if self.newest || self.words.is_empty() {
            return Some(0);
        }
        if !all_in_name {
            return Some(3);
        }
        fn words(s: &str) -> Vec<&str> {
            s.split(|c: char| !c.is_alphanumeric())
                .filter(|x| !x.is_empty())
                .collect()
        }
        let stem = match n.rsplit_once('.') {
            Some((s, _)) if e.dir == NONE && !s.is_empty() => s,
            _ => &n,
        };
        let all = words(&n);
        Some(if words(stem) == self.words {
            0
        } else if self.words.iter().all(|w| all.iter().any(|x| x.starts_with(w.as_str()))) {
            1
        } else {
            2
        })
    }
}

/// Longest pattern, in characters (longer: searched as words). With a name of at most 255 characters, `glob` stays
/// below 64 × 255 steps per name, and only for the names that hold every fixed part.
const GLOB_MAX: usize = 64;

/// A word with `*` or `?`, as a pattern: folded, `**` merged. `None`: no wildcard, or longer than `GLOB_MAX` once
/// folded (then searched as words).
fn pattern(w: &str) -> Option<String> {
    if !w.contains(['*', '?']) {
        return None;
    }
    let mut g = String::new();
    for c in fold(w).chars() {
        if !(c == '*' && g.ends_with('*')) {
            g.push(c);
        }
    }
    (g.chars().count() <= GLOB_MAX).then_some(g)
}

/// `p` (`*` any run of characters, `?` one) matches the whole of `n`; both folded. One backtrack point, the last `*`:
/// at most len(p) × len(n) steps, never exponential.
fn glob(p: &str, n: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (p.chars().collect(), n.chars().collect());
    let (mut i, mut j) = (0, 0);
    // After the last `*`: where the pattern resumes, and the first name position not yet given to that `*`.
    let mut back: Option<(usize, usize)> = None;
    while j < n.len() {
        match (p.get(i), n.get(j)) {
            (Some('*'), _) => {
                back = Some((i + 1, j));
                i += 1;
            }
            (Some(&c), Some(&x)) if c == '?' || c == x => {
                i += 1;
                j += 1;
            }
            _ => match back {
                Some((bi, bj)) => {
                    back = Some((bi, bj + 1));
                    (i, j) = (bi, bj + 1);
                }
                None => return false,
            },
        }
    }
    p.get(i..).is_some_and(|rest| rest.iter().all(|&c| c == '*'))
}

/// Parses an explicit filename glob (folded, `**` merged, at most `GLOB_MAX` chars, no path separators).
pub fn parse_glob(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '\\', '\0']) {
        return None;
    }
    let mut g = String::new();
    let mut folded = String::new();
    let mut count = 0usize;
    for c in trimmed.chars() {
        folded.clear();
        fold_into(c, &mut folded);
        for fc in folded.chars() {
            if fc == '*' && g.ends_with('*') {
                continue;
            }
            count += 1;
            if count > GLOB_MAX {
                return None;
            }
            g.push(fc);
        }
    }
    (!g.is_empty()).then_some(g)
}

/// Tests whether a filename matches a glob previously returned by `parse_glob`.
pub fn matches_glob(pattern: &str, name: &str) -> bool {
    glob(pattern, &fold(name))
}

/// `Query::files_named` filter that keeps every file (and no folder).
pub fn any_file(_: &str) -> bool {
    true
}

/// Appends the search form of `c`: lowercase, accents removed (canonical decomposition without its combining marks),
/// œ æ ß spelled out. One character at a time, so that a match can be traced back to the name (highlighting).
pub fn fold_into(c: char, out: &mut String) {
    use unicode_normalization::char::{decompose_canonical, is_combining_mark};
    if c.is_ascii() {
        return out.push(c.to_ascii_lowercase());
    }
    // Decomposed, lowercased, decomposed again (a lowercase can be precomposed): `fold` gives back the same text twice.
    decompose_canonical(c, |d| {
        for l in d.to_lowercase() {
            decompose_canonical(l, |x| match x {
                _ if is_combining_mark(x) => {}
                'œ' => out.push_str("oe"),
                'æ' => out.push_str("ae"),
                'ß' => out.push_str("ss"),
                _ => out.push(x),
            })
        }
    })
}

/// Search form of a text (`fold_into`).
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    s.chars().for_each(|c| fold_into(c, &mut out));
    out
}

/// `t` is already folded. No allocation for ASCII (tags are stored lowercase).
fn folded_eq(x: &str, t: &str) -> bool {
    if x.is_ascii() { x == t } else { fold(x) == t }
}

/// `needle` is already folded. No allocation for ASCII (the common case).
fn contains_ci(hay: &str, needle: &str) -> bool {
    if hay.is_ascii() && needle.is_ascii() {
        let (h, n) = (hay.as_bytes(), needle.as_bytes());
        n.is_empty() || h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
    } else {
        fold(hay).contains(needle)
    }
}

fn join(dir: Option<&SafePath>, name: &str) -> Option<SafePath> {
    SafePath::new(&match dir {
        Some(d) => format!("{}/{name}", d.as_str()),
        None => name.to_owned(),
    })
    .ok()
}

fn make_entry(name: String, meta: &Meta, tags: Vec<String>, dir: u32) -> Entry {
    Entry {
        name: name.into(),
        size: meta.size,
        mtime: meta.mtime,
        ctime: meta.ctime,
        fileid: crate::etag::fileid(meta),
        dir,
        tags: tags.into_iter().map(Into::into).collect(),
        favorite: meta.favorite,
    }
}

/// Reads one folder's entries for parallel `UserIndex::build`, stopping once `approx + items.len() >= cap`
/// (keeping one extra entry so `commit_folder` flags `truncated`). Only fails when `top` (the root) fails.
fn read_folder(
    root: &Root,
    path: Option<&SafePath>,
    top: bool,
    approx: &AtomicUsize,
    cap: usize,
) -> io::Result<Vec<(String, Meta, Vec<String>)>> {
    let mut reader = match root.read_dir(path) {
        Ok(r) => r,
        Err(e) if top => return Err(e),
        Err(_) => return Ok(Vec::new()),
    };
    let mut items = Vec::new();
    while let Some(e) = reader.next_with_tags() {
        let v = match e {
            Ok(v) => v,
            Err(err) if top => return Err(err),
            Err(_) => break,
        };
        let over = approx.load(Ordering::Relaxed).saturating_add(items.len()) >= cap;
        items.push(v);
        if over {
            break;
        }
    }
    drop(reader);
    Ok(items)
}

impl UserIndex {
    /// Panic-free access (`indexing_slicing` forbidden): an invalid slot behaves like a dead folder.
    fn dir(&self, s: u32) -> Option<&Dir> {
        self.dirs.get(s as usize)
    }
    fn dir_mut(&mut self, s: u32) -> Option<&mut Dir> {
        self.dirs.get_mut(s as usize)
    }
    fn live(&self, s: u32) -> bool {
        self.dir(s).is_some_and(|d| d.live)
    }
    fn take_entries(&mut self, s: u32) -> Vec<Entry> {
        self.dir_mut(s)
            .map(|d| std::mem::take(&mut d.entries))
            .unwrap_or_default()
    }

    fn build(root: &Root, cap: usize) -> io::Result<Self> {
        let mut ix = Self {
            dirs: vec![Dir {
                parent: NONE,
                id: None,
                entries: Vec::new(),
                live: true,
            }],
            free: Vec::new(),
            by_id: HashMap::new(),
            // Read before the walk: a write during the build will cause a rebuild (never the opposite).
            root_etag: root.meta(None)?.dir_etag,
            entries: 0,
            cap,
            truncated: false,
        };
        let approx = AtomicUsize::new(0);
        let root_items = read_folder(root, None, true, &approx, cap)?;
        let mut queue = Vec::new();
        ix.commit_folder(0, None, root_items, &mut queue);
        approx.store(ix.entries, Ordering::Relaxed);
        if queue.is_empty() || ix.truncated {
            return Ok(ix);
        }
        // Parallel subfolder walk: queue depth > 1 on spinning disks / ZFS vdevs, bounded open descriptors.
        struct Walk {
            queue: Vec<(u32, SafePath)>,
            in_flight: usize,
            ix: UserIndex,
        }
        let state = Mutex::new(Walk {
            queue,
            in_flight: 0,
            ix,
        });
        let ready = Condvar::new();
        std::thread::scope(|scope| {
            for _ in 0..BUILD_WORKERS {
                scope.spawn(|| {
                    loop {
                        let (slot, path) = {
                            let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
                            loop {
                                if g.ix.truncated {
                                    return;
                                }
                                if let Some(job) = g.queue.pop() {
                                    g.in_flight += 1;
                                    break job;
                                }
                                if g.in_flight == 0 {
                                    return;
                                }
                                g = ready.wait(g).unwrap_or_else(|p| p.into_inner());
                            }
                        };
                        let items = read_folder(root, Some(&path), false, &approx, cap).unwrap_or_default();
                        let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
                        g.in_flight -= 1;
                        if !g.ix.truncated {
                            let mut more = Vec::new();
                            g.ix.commit_folder(slot, Some(&path), items, &mut more);
                            approx.store(g.ix.entries, Ordering::Relaxed);
                            if g.ix.truncated {
                                g.queue.clear();
                            } else {
                                g.queue.extend(more);
                            }
                        }
                        ready.notify_all();
                    }
                });
            }
        });
        Ok(state.into_inner().unwrap_or_else(|p| p.into_inner()).ix)
    }

    fn commit_folder(
        &mut self,
        slot: u32,
        path: Option<&SafePath>,
        items: Vec<(String, Meta, Vec<String>)>,
        queue: &mut Vec<(u32, SafePath)>,
    ) {
        let mut new = Vec::with_capacity(items.len());
        for (name, meta, tags) in items {
            if self.entries >= self.cap {
                self.truncated = true;
                queue.clear();
                break;
            }
            let Some(p) = join(path, &name) else {
                continue;
            };
            let dir = if meta.is_dir {
                let s = self.alloc(slot, meta.id);
                queue.push((s, p));
                s
            } else {
                NONE
            };
            self.entries += 1;
            new.push(make_entry(name, &meta, tags, dir));
        }
        if let Some(d) = self.dir_mut(slot) {
            d.entries = new;
        }
    }

    fn alloc(&mut self, parent: u32, id: Option<FileId>) -> u32 {
        let d = Dir {
            parent,
            id,
            entries: Vec::new(),
            live: true,
        };
        let s = match self
            .free
            .pop()
            .and_then(|s| self.dirs.get_mut(s as usize).map(|slot| (s, slot)))
        {
            Some((s, slot)) => {
                *slot = d;
                s
            }
            None => {
                self.dirs.push(d);
                (self.dirs.len() - 1) as u32
            }
        };
        if let Some(id) = id {
            self.by_id.insert(id, s);
        }
        s
    }

    fn free_tree(&mut self, root_slot: u32) {
        let mut stack = vec![root_slot];
        while let Some(s) = stack.pop() {
            let entries = self.take_entries(s);
            self.entries -= entries.len();
            for e in &entries {
                if e.dir != NONE {
                    stack.push(e.dir);
                }
            }
            if let Some(d) = self.dir_mut(s) {
                d.live = false;
                if let Some(id) = d.id.take()
                    && self.by_id.get(&id) == Some(&s)
                {
                    self.by_id.remove(&id);
                }
            }
            self.free.push(s);
        }
    }

    /// (Re)reads the folder `slot`. An already indexed subfolder whose parent is part of `batch` is taken over as is
    /// (move); a new one is indexed iteratively (one open directory descriptor at a time). Vanished subfolders go into
    /// `dropped` (folder, old parent).
    fn fill(
        &mut self,
        root: &Root,
        slot: u32,
        path: Option<&SafePath>,
        batch: &[u32],
        dropped: &mut Vec<(u32, u32)>,
    ) -> io::Result<()> {
        let mut work = vec![(slot, path.cloned(), true)];
        while let Some((cur, cur_path, top)) = work.pop() {
            let mut reader = match root.read_dir(cur_path.as_ref()) {
                Ok(r) => r,
                Err(e) if top => return Err(e),
                // Unreadable subfolder: kept empty rather than failing the whole index.
                Err(_) => continue,
            };
            let old = self.take_entries(cur);
            self.entries -= old.len();
            let mut new = Vec::new();
            let mut descend = Vec::new();
            while let Some(e) = reader.next_with_tags() {
                let (name, meta, tags) = match e {
                    Ok(v) => v,
                    Err(err) if top => return Err(err),
                    Err(_) => break,
                };
                if self.entries >= self.cap {
                    self.truncated = true;
                    break;
                }
                let Some(p) = join(cur_path.as_ref(), &name) else {
                    continue;
                };
                let dir = if meta.is_dir {
                    let known = meta.id.and_then(|id| self.by_id.get(&id).copied()).filter(|&s| {
                        self.dir(s)
                            .is_some_and(|d| d.live && s != cur && (d.parent == cur || batch.contains(&d.parent)))
                    });
                    match known.and_then(|s| self.dir_mut(s).map(|d| (s, d))) {
                        Some((s, d)) => {
                            d.parent = cur;
                            s
                        }
                        None => {
                            let s = self.alloc(cur, meta.id);
                            descend.push((s, Some(p), false));
                            s
                        }
                    }
                } else {
                    NONE
                };
                self.entries += 1;
                new.push(make_entry(name, &meta, tags, dir));
            }
            // Close the directory descriptor before descending into subfolders.
            drop(reader);
            for e in &old {
                if e.dir != NONE && !new.iter().any(|n| n.dir == e.dir) {
                    dropped.push((e.dir, cur));
                }
            }
            if let Some(d) = self.dir_mut(cur) {
                d.entries = new;
            }
            for sub in descend.into_iter().rev() {
                work.push(sub);
            }
        }
        Ok(())
    }

    /// Deepest indexed slot on the path of `dir`, and its path.
    fn resolve(&self, dir: Option<&SafePath>) -> (u32, Option<SafePath>) {
        let (mut slot, mut at) = (0u32, None::<SafePath>);
        let Some(d) = dir else { return (0, None) };
        for comp in d.as_str().split('/') {
            let next = self
                .dir(slot)
                .and_then(|d| d.entries.iter().find(|e| e.dir != NONE && &*e.name == comp));
            match (next, join(at.as_ref(), comp)) {
                (Some(e), Some(p)) => {
                    slot = e.dir;
                    at = Some(p);
                }
                _ => break,
            }
        }
        (slot, at)
    }

    fn refresh(&mut self, root: &Root, dirs: &[Option<&SafePath>]) -> io::Result<()> {
        let targets: Vec<(u32, Option<SafePath>)> = dirs.iter().map(|d| self.resolve(*d)).collect();
        let batch: Vec<u32> = targets.iter().map(|t| t.0).collect();
        let mut dropped = Vec::new();
        for (slot, path) in &targets {
            if self.live(*slot) {
                self.fill(root, *slot, path.as_ref(), &batch, &mut dropped)?;
            }
        }
        // Gone from a folder without reappearing elsewhere (its parent did not change): deleted or out of the space.
        for (s, from) in dropped {
            if self.dir(s).is_some_and(|d| d.live && d.parent == from) {
                self.free_tree(s);
            }
        }
        self.root_etag = root.meta(None)?.dir_etag;
        Ok(())
    }

    /// Path of an indexed folder, from the root down to it.
    fn dir_path(&self, mut s: u32) -> String {
        let mut parts = Vec::new();
        // Bounded by the number of slots: never an infinite loop, even on an inconsistent index.
        for _ in 0..self.dirs.len() {
            let Some(p) = self.dir(s).map(|d| d.parent).filter(|&p| s != 0 && p != NONE) else {
                break;
            };
            if let Some(e) = self.dir(p).and_then(|d| d.entries.iter().find(|e| e.dir == s)) {
                parts.push(&*e.name);
            }
            s = p;
        }
        parts.reverse();
        parts.join("/")
    }

    fn hit(&self, s: usize, e: &Entry) -> Hit {
        let b = self.dir_path(s as u32);
        Hit {
            path: if b.is_empty() {
                e.name.to_string()
            } else {
                format!("{b}/{}", e.name)
            },
            name: e.name.to_string(),
            is_dir: e.dir != NONE,
            size: e.size,
            mtime: e.mtime,
            ctime: e.ctime,
            tags: e.tags.iter().map(|t| t.to_string()).collect(),
            favorite: e.favorite,
        }
    }

    /// The `LIMIT` best entries that pass `q`: best rank (`Query::rank`), then newest (bounded heap: constant
    /// memory, the whole space is considered, not the first ones found).
    fn search(&self, q: &Query) -> Found {
        use std::cmp::Reverse;
        let mut stack = Vec::new();
        if !q.under_any.is_empty() {
            for p in &q.under_any {
                if let (s, Some(at)) = self.resolve(Some(p))
                    && at == *p
                {
                    let mut init_anc = 0u128;
                    for comp in p.as_str().split('/') {
                        init_anc |= q.word_mask(comp);
                    }
                    stack.push((s, init_anc));
                }
            }
            if stack.is_empty() {
                return Found {
                    incomplete: self.truncated,
                    ..Found::default()
                };
            }
        } else {
            let top = match &q.under {
                None => 0,
                Some(p) => match self.resolve(Some(p)) {
                    (s, Some(at)) if at == *p => s,
                    // Folder missing (or not indexed): nothing under it.
                    _ => {
                        return Found {
                            incomplete: self.truncated,
                            ..Found::default()
                        };
                    }
                },
            };
            let mut init_anc = 0u128;
            if let Some(p) = &q.under {
                for comp in p.as_str().split('/') {
                    init_anc |= q.word_mask(comp);
                }
            }
            stack.push((top, init_anc));
        }
        let cap = q.max_hits.unwrap_or(LIMIT).clamp(1, 1_000);
        let mut heap = std::collections::BinaryHeap::with_capacity(cap + 1);
        let mut more = false;
        let mut skipped_size = 0usize;
        while let Some((s, anc)) = stack.pop() {
            let Some(d) = self.dir(s).filter(|d| d.live) else {
                continue;
            };
            for (i, e) in d.entries.iter().enumerate() {
                if let Some(rank) = q.score(e, anc) {
                    if q.max_size.is_some_and(|m| e.size > m) {
                        skipped_size += 1;
                    } else {
                        heap.push(Reverse((
                            (Reverse(rank), if q.by_activity { e.ctime } else { e.mtime }),
                            s as usize,
                            i,
                        )));
                        if heap.len() > cap {
                            heap.pop();
                            more = true;
                        }
                    }
                }
                if e.dir != NONE {
                    stack.push((e.dir, anc | q.word_mask(&e.name)));
                }
            }
        }
        let mut v: Vec<_> = heap
            .into_iter()
            .filter_map(|Reverse((key, s, i))| Some((key, self.dirs.get(s)?.entries.get(i)?, s)))
            .map(|(key, e, s)| (key, fold(&e.name), e, s))
            .collect();
        // Same rank and same time (a copied batch): by name.
        v.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Found {
            hits: v.into_iter().map(|(_, _, e, s)| self.hit(s, e)).collect(),
            more,
            incomplete: self.truncated,
            skipped_size,
        }
    }
}

struct Slot {
    ix: RwLock<Option<UserIndex>>,
    entries: AtomicUsize,
    /// Last use, in seconds since `Indexes::epoch`.
    last: AtomicU64,
    /// Serializes builds of this user's index so concurrent callers wait asynchronously instead of tying up
    /// `blocking_threads`, and without holding `ix`'s write lock during the disk walk.
    build: Arc<tokio::sync::Mutex<()>>,
}

/// Indexes of a tenant's users.
pub struct Indexes {
    users: Mutex<HashMap<String, Arc<Slot>>>,
    epoch: Instant,
}

impl Default for Indexes {
    fn default() -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
            epoch: Instant::now(),
        }
    }
}

impl std::fmt::Debug for Indexes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Indexes")
    }
}

/// Write lock of an index; if poisoned (panic during an update), the index is thrown away.
fn write_lock(m: &RwLock<Option<UserIndex>>) -> RwLockWriteGuard<'_, Option<UserIndex>> {
    match m.write() {
        Ok(g) => g,
        Err(p) => {
            m.clear_poison();
            let mut g = p.into_inner();
            *g = None;
            g
        }
    }
}

fn read_lock(m: &RwLock<Option<UserIndex>>) -> Option<RwLockReadGuard<'_, Option<UserIndex>>> {
    m.read().ok()
}

impl Indexes {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    fn users(&self) -> MutexGuard<'_, HashMap<String, Arc<Slot>>> {
        self.users.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn slot(&self, user: &str) -> Arc<Slot> {
        self.users()
            .entry(user.to_owned())
            .or_insert_with(|| {
                Arc::new(Slot {
                    ix: RwLock::new(None),
                    entries: AtomicUsize::new(0),
                    last: AtomicU64::new(0),
                    build: Arc::new(tokio::sync::Mutex::new(())),
                })
            })
            .clone()
    }

    fn others_entries(&self, exclude: &Arc<Slot>) -> usize {
        self.users()
            .values()
            .filter(|s| !Arc::ptr_eq(s, exclude))
            .map(|s| s.entries.load(Ordering::Relaxed))
            .sum()
    }

    /// Builds and installs `slot`'s index if missing or stale (`root_etag != current`), then runs `f` on it.
    /// Caller holds `slot.build`. Never holds `slot.ix`'s write lock during the disk walk.
    fn build_into<R>(
        slot: &Arc<Slot>,
        root: &Root,
        current: Option<[u8; 16]>,
        cap: usize,
        epoch: Instant,
        f: impl FnOnce(&UserIndex) -> R,
    ) -> io::Result<R> {
        if let Some(g) = read_lock(&slot.ix)
            && let Some(ix) = g.as_ref()
            && ix.root_etag == current
        {
            return Ok(f(ix));
        }
        // Drop any stale index before building so peak memory stays within 1x the budget (§0.4).
        *write_lock(&slot.ix) = None;
        slot.entries.store(0, Ordering::Relaxed);
        let ix = UserIndex::build(root, cap)?;
        let out = f(&ix);
        let mut g = write_lock(&slot.ix);
        slot.entries.store(ix.entries, Ordering::Relaxed);
        slot.last.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
        *g = Some(ix);
        Ok(out)
    }

    /// Non-blocking search: uses `user`'s index only if it is already built, up to date, and not write-locked.
    /// Returns `Ok(None)` when the index is cold or stale (never walks the disk).
    pub fn try_search(&self, user: &str, root: &Root, q: &Query) -> io::Result<Option<Found>> {
        if q.is_empty() {
            return Ok(Some(Found::default()));
        }
        let Some(slot) = self.users().get(user).cloned() else {
            return Ok(None);
        };
        let current = root.meta(None)?.dir_etag;
        let Ok(g) = slot.ix.try_read() else {
            return Ok(None);
        };
        let Some(ix) = g.as_ref().filter(|ix| ix.root_etag == current) else {
            return Ok(None);
        };
        slot.last.store(self.now(), Ordering::Relaxed);
        Ok(Some(ix.search(q)))
    }

    /// Ensures `user`'s index is built before a blocking search, coalescing concurrent builds on the async
    /// runtime so waiting callers do not occupy `blocking_threads`. Fast path when already built and idle: zero
    /// blocking tasks.
    pub async fn warm(
        &self,
        user: &str,
        open_root: impl FnOnce() -> io::Result<Root> + Send + 'static,
    ) -> io::Result<()> {
        if let Some(slot) = self.users().get(user).cloned()
            && slot.build.try_lock().is_ok()
            && slot.ix.try_read().is_ok_and(|g| g.is_some())
        {
            return Ok(());
        }
        let slot = self.slot(user);
        let guard = slot.build.clone().lock_owned().await;
        if read_lock(&slot.ix).is_some_and(|g| g.is_some()) {
            return Ok(());
        }
        let cap = TENANT_MAX.saturating_sub(self.others_entries(&slot));
        let epoch = self.epoch;
        slot.last.store(self.now(), Ordering::Relaxed);
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let root = open_root()?;
            let current = root.meta(None)?.dir_etag;
            Self::build_into(&slot, &root, current, cap, epoch, |_| ())
        })
        .await
        .map_err(|_| io::Error::other("index build interrupted"))?
    }

    /// Search in `user`'s space (builds the index if needed). Blocking.
    pub fn search(&self, user: &str, root: &Root, q: &Query) -> io::Result<Found> {
        if q.is_empty() {
            return Ok(Found::default());
        }
        let slot = self.slot(user);
        slot.last.store(self.now(), Ordering::Relaxed);
        let current = root.meta(None)?.dir_etag;
        if let Some(g) = read_lock(&slot.ix)
            && let Some(ix) = g.as_ref()
            && ix.root_etag == current
        {
            return Ok(ix.search(q));
        }
        let _guard = slot.build.blocking_lock();
        let cap = TENANT_MAX.saturating_sub(self.others_entries(&slot));
        Self::build_into(&slot, root, current, cap, self.epoch, |ix| ix.search(q))
    }

    /// After a server write: rereads the touched folders, if `user`'s index exists. Blocking.
    /// On error, the index is thrown away (rebuilt at the next search): never a wrong result kept.
    pub fn refresh(&self, user: &str, root: &Root, dirs: &[Option<&SafePath>]) {
        let Some(slot) = self.users().get(user).cloned() else {
            return;
        };
        let mut g = write_lock(&slot.ix);
        let Some(ix) = g.as_mut() else { return };
        if ix.refresh(root, dirs).is_err() {
            *g = None;
        } else {
            slot.last.store(self.now(), Ordering::Relaxed);
        }
        slot.entries
            .store(g.as_ref().map_or(0, |ix| ix.entries), Ordering::Relaxed);
    }

    /// Frees the indexes inactive since `idle`.
    pub fn sweep(&self, idle: Duration) {
        let now = self.now();
        let mut evicted = Vec::new();
        self.users().retain(|_, s| {
            let keep = now.saturating_sub(s.last.load(Ordering::Relaxed)) < idle.as_secs();
            if !keep {
                evicted.push(s.clone());
            }
            keep
        });
        for s in evicted {
            *write_lock(&s.ix) = None;
            s.entries.store(0, Ordering::Relaxed);
        }
    }

    /// Indexed entries (all users), for measurements.
    pub fn entries(&self) -> usize {
        self.users().values().map(|s| s.entries.load(Ordering::Relaxed)).sum()
    }

    /// `(loaded_users, total_entries)` currently held in memory, for metrics.
    pub fn stats(&self) -> (usize, usize) {
        let users = self.users();
        let total = users.values().map(|s| s.entries.load(Ordering::Relaxed)).sum();
        (users.len(), total)
    }
}

/// Fuzzing (`fuzz/fuzz_targets/query.rs`): arbitrary web search text. No crash, words folded and non-empty, and the
/// highlighting of any name gives back exactly that name.
pub fn fuzz_query(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let q = Query::parse(text);
    assert!(q.words.iter().all(|w| !w.is_empty() && fold(w) == *w), "{text:?}");
    // Patterns: folded, bounded, no `**`; matching any name ends (and `*` alone takes everything).
    for g in &q.globs {
        assert!(g.contains(['*', '?']) && fold(g) == *g && !g.contains("**"), "{text:?}");
        assert!(g.chars().count() <= GLOB_MAX, "{text:?}");
        let _ = glob(g, &fold(text));
    }
    assert!(glob("*", &fold(text)));
    let parts = crate::web::render::marks(text, &q.words);
    assert_eq!(parts.iter().map(|p| p.0.as_str()).collect::<String>(), text);
    assert!(parts.windows(2).all(|w| matches!(w, [a, b] if a.1 != b.1)), "{text:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn tree() -> (tempfile::TempDir, Root) {
        let t = tempfile::tempdir().unwrap();
        let root = Root::open_dir(t.path()).unwrap();
        root.ensure_layout().unwrap();
        (t, root)
    }
    fn sp(s: &str) -> SafePath {
        SafePath::new(s).unwrap()
    }
    fn names(f: &Found) -> Vec<&str> {
        f.hits.iter().map(|h| h.path.as_str()).collect()
    }

    #[test]
    fn query_parse() {
        let q = Query::parse("Facture  tag:Impôts 2024");
        assert_eq!(q.words, ["facture", "2024"]);
        assert_eq!(q.tags, ["impots"]);
        assert!(Query::parse("   ").is_empty());
        // Accents, case and punctuation: words of letters and digits only.
        assert_eq!(
            Query::parse("ÉTÉ rapport_final-v2 l'œuvre").words,
            ["ete", "rapport", "final", "v2", "l", "oeuvre"]
        );
        assert!(Query::parse("--- ()").is_empty());
        // Filters.
        let q = Query::parse("type:pdf is:fav after:2024 before:2025-03-15");
        assert!(q.words.is_empty() && q.favorites && q.files_named.is_some_and(|f| f("a.PDF") && !f("a.txt")));
        let (a, b) = (q.after.unwrap(), q.before.unwrap());
        assert!(b - a > 400 * 86_400 && b - a < 440 * 86_400, "{a} {b}");
        assert!(Query::parse("type:folder").dirs_only);
        assert!(
            Query::parse("type:doc")
                .files_named
                .is_some_and(|f| f("a.odt") && f("b.xlsx") && f("c.md"))
        );
        // Unknown or invalid operator: searched as words.
        let q = Query::parse("type:exe after:hier 12:30 is:x");
        assert_eq!(q.words, ["type", "exe", "after", "hier", "12", "30", "is", "x"]);
        assert!(q.files_named.is_none() && q.after.is_none() && !q.favorites);
        assert!(
            contains_ci("Rapport-FINAL.pdf", "final") && contains_ci("Été.txt", "ete") && !contains_ci("abc", "abd")
        );
        assert_eq!(fold("Œuvre Straße ÅNGSTRÖM Ça ﬁ"), "oeuvre strasse angstrom ca ﬁ");
        assert!(folded_eq("impôts", "impots") && folded_eq("rh", "rh") && !folded_eq("rh", "r"));
    }

    /// Patterns: `*` any run (empty included), `?` exactly one character, anchored at both ends, folded like words.
    #[test]
    fn glob_patterns() {
        for (p, n, want) in [
            ("*.md", "index.md", true),
            ("*.md", ".md", true),
            ("*.md", "index.mdx", false),
            ("*.md", "index.m", false),
            ("index.*", "index.md", true),
            ("index.*", "index.", true),
            ("index.*", "index", false),
            ("?.txt", "a.txt", true),
            ("?.txt", ".txt", false),
            ("?.txt", "ab.txt", false),
            ("*", "", true),
            ("?", "", false),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXcYb", false),
            (
                "*a*a*a*b",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                false,
            ),
            ("ete?.txt", "ete1.txt", true),
            ("?", "é", true),
        ] {
            assert_eq!(glob(p, n), want, "{p} {n}");
        }
        let q = Query::parse("*.MD rapport ÉTÉ*  ***.txt");
        assert_eq!(q.globs, ["*.md", "ete*", "*.txt"]);
        assert_eq!(q.words, ["rapport"]);
        assert!(!Query::parse("*").is_empty());
        // Too long once folded ("œ" → "oe"): searched as words.
        let long = format!("*{}", "œ".repeat(GLOB_MAX - 1));
        assert!(pattern(&format!("*{}", "a".repeat(GLOB_MAX - 1))).is_some());
        assert!(pattern(&long).is_none());
        assert!(Query::parse(&long).globs.is_empty());

        let (t, root) = tree();
        let ix = Indexes::default();
        root.mkdir(&sp("Livres")).unwrap();
        root.mkdir(&sp("notes.md")).unwrap();
        for f in [
            "Livres/index.md",
            "Livres/Été.MD",
            "Livres/index.mdx",
            "lisez-moi.txt",
            "plan.md.bak",
        ] {
            root.atomic_write(&sp(f), &mut &b"x"[..]).unwrap();
        }
        let find = |q: &str| {
            let mut v: Vec<String> = ix
                .search("u", &root, &Query::parse(q))
                .unwrap()
                .hits
                .into_iter()
                .map(|h| h.path)
                .collect();
            v.sort();
            v
        };
        assert_eq!(find("*.md"), ["Livres/index.md", "Livres/Été.MD", "notes.md"]);
        assert_eq!(find("*.md type:doc"), ["Livres/index.md", "Livres/Été.MD"]);
        assert_eq!(find("ete*"), ["Livres/Été.MD"]);
        assert_eq!(find("index *.md"), ["Livres/index.md"]);
        assert_eq!(find("*.txt"), ["lisez-moi.txt"]);
        assert!(find("*.pdf").is_empty());
        // Patterns alone, like filters alone: newest first, whatever the names (one with no letter included).
        for (f, mtime) in [("_.md", 1_000), ("zz.md", 2_000_000_000)] {
            root.atomic_write(&sp(f), &mut &b"x"[..]).unwrap();
            let file = std::fs::File::options().write(true).open(t.path().join(f)).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime)).unwrap();
        }
        let fresh = Indexes::default();
        let order: Vec<String> = fresh
            .search("v", &root, &Query::parse("*.md"))
            .unwrap()
            .hits
            .into_iter()
            .map(|h| h.path)
            .collect();
        assert_eq!(order.first().map(String::as_str), Some("zz.md"), "{order:?}");
        assert_eq!(order.last().map(String::as_str), Some("_.md"), "{order:?}");
    }

    proptest::proptest! {
        /// `glob` agrees with the obvious recursive definition, on texts where `*` and `?` collide with the letters.
        #[test]
        fn glob_is_the_recursive_definition(p in "[ab*?]{0,8}", n in "[ab]{0,10}") {
            fn slow(p: &[char], n: &[char]) -> bool {
                match (p.split_first(), n.split_first()) {
                    (None, _) => n.is_empty(),
                    (Some(('*', pr)), _) => slow(pr, n) || n.split_first().is_some_and(|(_, nr)| slow(p, nr)),
                    (Some((c, pr)), Some((x, nr))) => (*c == '?' || c == x) && slow(pr, nr),
                    (Some(_), None) => false,
                }
            }
            let (pc, nc): (Vec<char>, Vec<char>) = (p.chars().collect(), n.chars().collect());
            proptest::prop_assert_eq!(glob(&p, &n), slow(&pc, &nc), "{} {}", p, n);
        }
    }

    /// Accents ignored, ranking (exact name, then start of word, then elsewhere; newest first within a rank), a
    /// folder's scope, `type:` and dates.
    #[test]
    fn rank_scope_and_filters() {
        let (t, root) = tree();
        let ix = Indexes::default();
        for d in ["Compta", "Compta/2024", "Archives"] {
            root.mkdir(&sp(d)).unwrap();
        }
        let files = [
            ("Archives/vieux rapport final.pdf", 3_000),
            ("Archives/rapports finals.txt", 4_000),
            ("Compta/rapport_final.docx", 1_000),
            ("Compta/2024/prérapport final.pdf", 5_000),
            ("Compta/2024/Impôts.pdf", 1_700_000_000),
        ];
        for (p, mtime) in files {
            root.atomic_write(&sp(p), &mut &b"x"[..]).unwrap();
            let f = std::fs::File::options().write(true).open(t.path().join(p)).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(mtime)).unwrap();
        }
        let find = |q: &str, under: Option<&str>| {
            let mut q = Query::parse(q);
            q.under = under.map(sp);
            ix.search("u", &root, &q).unwrap()
        };
        assert_eq!(
            names(&find("RAPPORT final", None)),
            [
                "Compta/rapport_final.docx",
                "Archives/rapports finals.txt",
                "Archives/vieux rapport final.pdf",
                "Compta/2024/prérapport final.pdf"
            ]
        );
        assert_eq!(names(&find("impots", None)), ["Compta/2024/Impôts.pdf"]);
        assert_eq!(names(&find("IMPÔT", None)), ["Compta/2024/Impôts.pdf"]);
        // Scope: the folder and its subfolders; a missing folder, nothing.
        assert_eq!(
            names(&find("rapport", Some("Compta"))),
            ["Compta/rapport_final.docx", "Compta/2024/prérapport final.pdf"]
        );
        assert_eq!(
            names(&find("rapport", Some("Compta/2024"))),
            ["Compta/2024/prérapport final.pdf"]
        );
        assert!(find("rapport", Some("Nulle/part")).hits.is_empty());
        assert!(find("rapport", Some("Compta/rapport_final.docx")).hits.is_empty());
        // Filters alone: newest first.
        assert_eq!(
            names(&find("type:pdf", None)),
            [
                "Compta/2024/Impôts.pdf",
                "Compta/2024/prérapport final.pdf",
                "Archives/vieux rapport final.pdf"
            ]
        );
        assert_eq!(names(&find("type:pdf after:2020", None)), ["Compta/2024/Impôts.pdf"]);
        assert_eq!(names(&find("rapport before:1990", Some("Archives"))).len(), 2);
        assert_eq!(names(&find("type:folder compta", None)), ["Compta"]);
    }

    /// Multi-word queries can match across ancestor folders and the entry name (ranked after direct name matches),
    /// while requiring at least one query word in the entry name itself so a matching folder never floods results
    /// with unrelated children.
    #[test]
    fn multi_word_search_matches_ancestor_folders() {
        let (t, root) = tree();
        let ix = Indexes::default();
        for d in [
            "Photos",
            "Photos/2026",
            "Photos/Vacances",
            "Photos/Photos",
            "Photos_Vacances",
            "Été",
        ] {
            root.mkdir(&sp(d)).unwrap();
        }
        let files = [
            ("Photos/2026/IMG_001.jpg", 9_000),
            ("Photos/2026/photo_2026.jpg", 1_000),
            ("Photos/2026/myphoto_2026x.jpg", 2_000),
            ("Photos/Vacances/plage.jpg", 3_000),
            ("Photos/Photos/sejour.jpg", 4_000),
            ("Photos_Vacances/billet.pdf", 5_000),
            ("Été/rapport.pdf", 6_000),
        ];
        for (p, mtime) in files {
            root.atomic_write(&sp(p), &mut &b"x"[..]).unwrap();
            let f = std::fs::File::options().write(true).open(t.path().join(p)).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(mtime)).unwrap();
        }
        // Make Photos/2026 newer than the direct name matches so ranking (not mtime) decides order.
        std::fs::File::open(t.path().join("Photos/2026"))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(10_000))
            .unwrap();
        let find = |q: &str, under: Option<&str>| {
            let mut q = Query::parse(q);
            q.under = under.map(sp);
            ix.search("u", &root, &q).unwrap()
        };

        // Direct name matches (ranks 0 and 2) strictly beat ancestor+name match (rank 3); unrelated child excluded.
        let hits = find("photo 2026", None);
        assert_eq!(
            names(&hits),
            [
                "Photos/2026/photo_2026.jpg",
                "Photos/2026/myphoto_2026x.jpg",
                "Photos/2026",
            ]
        );
        // Reversed word order (second word in ancestor) works the same: rank 1 beats rank 2 beats rank 3.
        assert_eq!(
            names(&find("2026 photo", None)),
            [
                "Photos/2026/photo_2026.jpg",
                "Photos/2026/myphoto_2026x.jpg",
                "Photos/2026",
            ]
        );
        // Single-word query never floods children whose own name does not match.
        assert_eq!(names(&find("vacances", None)), ["Photos/Vacances", "Photos_Vacances"]);
        // Two distinct ancestor levels both contribute (anc | word_mask).
        assert_eq!(
            names(&find("photos vacances plage", None)),
            ["Photos/Vacances/plage.jpg"]
        );
        // One folder matching two words combines both bits (+= / |=).
        assert_eq!(
            names(&find("photos vacances billet", None)),
            ["Photos_Vacances/billet.pdf"]
        );
        // Repeated ancestor name keeps its bit set (kills `|` -> `^` in both DFS and scoped init_anc).
        assert_eq!(names(&find("photos sejour", None)), ["Photos/Photos/sejour.jpg"]);
        assert_eq!(
            names(&find("photos sejour", Some("Photos/Photos"))),
            ["Photos/Photos/sejour.jpg"]
        );
        // Scoped search inherits ancestor words from `under`.
        assert_eq!(
            names(&find("photo 2026", Some("Photos"))),
            [
                "Photos/2026/photo_2026.jpg",
                "Photos/2026/myphoto_2026x.jpg",
                "Photos/2026",
            ]
        );
        // Non-ASCII ancestor folder is folded.
        assert_eq!(names(&find("ete rapport", None)), ["Été/rapport.pdf"]);
        // Unmatched word 0 when word 1 is in ancestor (kills `&` -> `^` on ancestor bit check).
        assert!(find("absent photo", None).hits.is_empty());
        assert!(find("absent 2026", None).hits.is_empty());
    }

    /// WebDAV search filters (`dav::search`): dates, folders only, file type, and "newest first" which keeps the
    /// `LIMIT` newest of the whole space (not the first ones found).
    #[test]
    fn dav_filters_and_newest_first() {
        let (t, root) = tree();
        let ix = Indexes::default();
        root.mkdir(&sp("Photos")).unwrap();
        root.mkdir(&sp("lot")).unwrap();
        let mut files: Vec<(String, u64)> = vec![
            ("Photos/a.jpg".into(), 1_000),
            ("Photos/b.mp4".into(), 2_000),
            ("notes.txt".into(), 3_000),
            ("old.txt".into(), 500),
        ];
        files.extend((0..LIMIT as u64 + 50).map(|i| (format!("lot/f{i:03}.txt"), 10_000 + i)));
        for (p, mtime) in &files {
            root.atomic_write(&sp(p), &mut &b"x"[..]).unwrap();
            let f = std::fs::File::options().write(true).open(t.path().join(p)).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(*mtime)).unwrap();
        }
        // Folders dated too (otherwise "now", after their files): they count as entries.
        for d in ["Photos", "lot"] {
            std::fs::File::open(t.path().join(d))
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(100))
                .unwrap();
        }
        let q = |q: Query| ix.search("alice", &root, &q).unwrap();
        let newest = |after| Query {
            after: Some(after),
            newest: true,
            ..Query::default()
        };

        // More than LIMIT candidates: the LIMIT newest, from newest to oldest.
        let f = q(newest(0));
        assert_eq!((f.hits.len(), f.more), (LIMIT, true));
        assert_eq!(f.hits[0].path, format!("lot/f{:03}.txt", LIMIT + 49));
        assert!(f.hits.windows(2).all(|w| w[0].mtime >= w[1].mtime));
        assert!(!names(&f).contains(&"old.txt"));

        // Strict bounds, and filter by file name (never a folder).
        let f = q(Query {
            after: Some(1_000),
            before: Some(10_000),
            newest: true,
            ..Query::default()
        });
        assert_eq!(names(&f), ["notes.txt", "Photos/b.mp4"]);
        let media = |n: &str| n.ends_with(".jpg") || n.ends_with(".mp4") || n == "Photos";
        let f = q(Query {
            files_named: Some(media),
            newest: true,
            ..Query::default()
        });
        assert_eq!(names(&f), ["Photos/b.mp4", "Photos/a.jpg"]);

        // Folders only.
        let f = q(Query {
            words: vec!["o".into()],
            dirs_only: true,
            ..Query::default()
        });
        assert_eq!(names(&f), ["lot", "Photos"]);
        assert!(Query::default().is_empty() && !newest(0).is_empty());
    }

    #[test]
    fn search_follows_server_writes() {
        let (_t, root) = tree();
        let ix = Indexes::default();
        root.mkdir(&sp("Docs")).unwrap();
        root.mkdir(&sp("Docs/Impots")).unwrap();
        for p in ["Docs/Impots/facture-2024.pdf", "Docs/note.txt", "Facture-old.pdf"] {
            root.atomic_write(&sp(p), &mut &b"x"[..]).unwrap();
        }
        root.set_tags(Some(&sp("Docs/note.txt")), &["urgent".into()]).unwrap();
        let ok = |q: &str| ix.search("alice", &root, &Query::parse(q)).unwrap();
        assert_eq!(
            names(&ok("facture")),
            ["Docs/Impots/facture-2024.pdf", "Facture-old.pdf"]
        );
        assert_eq!(names(&ok("tag:urgent")), ["Docs/note.txt"]);
        assert_eq!(names(&ok("facture 2024")), ["Docs/Impots/facture-2024.pdf"]);
        root.set_favorite(Some(&sp("Docs")), true).unwrap();
        ix.refresh("alice", &root, &[None]);
        let fav = ix.search("alice", &root, &Query::favorites()).unwrap();
        assert_eq!((names(&fav), fav.hits[0].is_dir), (vec!["Docs"], true));
        let built = ix.entries();
        assert_eq!(built, 5);

        // Server writes, as `journaled` does them: operation, ETags renewed, then index refreshed.
        let write = |dirs: &[Option<&SafePath>], op: &dyn Fn()| {
            op();
            for d in dirs {
                root.renew_etags_lenient(*d).unwrap();
            }
            ix.refresh("alice", &root, dirs);
        };
        // Moving a folder: found again by its identity, path up to date.
        root.mkdir(&sp("Archives")).unwrap();
        root.renew_etags_lenient(None).unwrap();
        ix.refresh("alice", &root, &[None]);
        let (docs, archives) = (sp("Docs"), sp("Archives"));
        write(&[Some(&docs), Some(&archives)], &|| {
            root.rename(&sp("Docs/Impots"), &sp("Archives/Impots"), false, "alice")
                .unwrap();
        });
        assert_eq!(names(&ok("2024")), ["Archives/Impots/facture-2024.pdf"]);
        // Trash: disappears from the search.
        write(&[Some(&docs)], &|| root.trash(&sp("Docs/note.txt"), "alice").unwrap());
        assert!(ok("tag:urgent").hits.is_empty());
        write(&[Some(&archives)], &|| {
            root.trash(&sp("Archives/Impots"), "alice").unwrap()
        });
        assert!(ok("2024").hits.is_empty());
        assert!(!ok("Archives").hits.is_empty());
        // No hidden rebuild: the root's ETag tracked step by step (otherwise, `entries` would be recounted the same,
        // so we also check that a change outside the application is seen thanks to the safety net).
        std::fs::write(root_path(&_t).join("Docs/hors-appli.txt"), b"x").unwrap();
        assert!(ok("hors-appli").hits.is_empty(), "no disk watching");
        root.renew_etags_lenient(Some(&docs)).unwrap(); // what `rescan` does
        assert_eq!(names(&ok("hors-appli")), ["Docs/hors-appli.txt"]);
    }

    fn root_path(t: &tempfile::TempDir) -> std::path::PathBuf {
        t.path().to_path_buf()
    }

    #[test]
    fn bounded_and_evicted() {
        let (_t, root) = tree();
        for i in 0..(LIMIT + 10) {
            std::fs::write(_t.path().join(format!("f{i}.txt")), b"x").unwrap();
        }
        let ix = Indexes::default();
        let f = ix.search("bob", &root, &Query::parse("txt")).unwrap();
        assert_eq!((f.hits.len(), f.more, f.incomplete), (LIMIT, true, false));
        assert_eq!(ix.entries(), LIMIT + 10);
        ix.sweep(Duration::from_secs(3600)); // used just now: kept
        assert_eq!(ix.entries(), LIMIT + 10);
        assert!(ix.users().get("bob").unwrap().ix.read().unwrap().is_some());
        ix.sweep(Duration::ZERO);
        assert_eq!(ix.entries(), 0);
        // Cap: incomplete index flagged, no growth beyond it.
        let mut small = UserIndex::build(&root, 5).unwrap();
        assert!(small.truncated && small.entries == 5);
        // A truncated index says so, also when the folder searched in is not in it (maybe never indexed): "nothing
        // found" alone would mislead.
        assert!(small.search(&Query::parse("txt")).incomplete);
        let mut q = Query::parse("txt");
        q.under = Some(sp("Absent"));
        let f = small.search(&q);
        assert!(f.hits.is_empty() && f.incomplete);
        small.refresh(&root, &[None]).unwrap();
        assert_eq!(small.entries, 5);
    }

    /// A search on an up-to-date index takes the read lock only: it never waits for another search.
    #[test]
    fn searches_share_the_index() {
        let (_t, root) = tree();
        root.atomic_write(&sp("a.txt"), &mut &b"x"[..]).unwrap();
        let ix = Arc::new(Indexes::default());
        ix.search("alice", &root, &Query::parse("a")).unwrap();
        let slot = ix.slot("alice");
        let reading = slot.ix.read().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let ix2 = ix.clone();
        std::thread::spawn(move || {
            let n = ix2.search("alice", &root, &Query::parse("a")).map(|f| f.hits.len());
            let _ = tx.send(n.ok());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Some(1)));
        drop(reading);
    }

    /// The slot of the subfolder `name` of the folder `slot`.
    fn sub_slot(ui: &UserIndex, slot: u32, name: &str) -> u32 {
        let d = &ui.dirs[slot as usize];
        d.entries.iter().find(|e| &*e.name == name).unwrap().dir
    }

    /// Rereading a folder takes its known subfolders over (same slot), also moved within the batch; a subfolder whose
    /// old parent is not reread yet is indexed anew, the old place keeping its own.
    #[test]
    fn refresh_takes_known_subfolders_over() {
        let (_t, root) = tree();
        for p in ["A", "B", "A/x", "A/x/in"] {
            root.mkdir(&sp(p)).unwrap();
        }
        let mut ui = UserIndex::build(&root, 1000).unwrap();
        let (a, b) = (sub_slot(&ui, 0, "A"), sub_slot(&ui, 0, "B"));
        let x = sub_slot(&ui, a, "x");
        ui.refresh(&root, &[None]).unwrap();
        ui.refresh(&root, &[Some(&sp("A"))]).unwrap();
        assert_eq!(
            (sub_slot(&ui, 0, "A"), sub_slot(&ui, 0, "B"), sub_slot(&ui, a, "x")),
            (a, b, x)
        );
        // Moved within the batch: taken over.
        root.rename(&sp("A/x"), &sp("B/x"), false, "alice").unwrap();
        ui.refresh(&root, &[Some(&sp("A")), Some(&sp("B"))]).unwrap();
        assert_eq!((sub_slot(&ui, b, "x"), ui.dirs[x as usize].parent), (x, b));
        // Moved back, only the new parent reread.
        root.rename(&sp("B/x"), &sp("A/x"), false, "alice").unwrap();
        ui.refresh(&root, &[Some(&sp("A"))]).unwrap();
        assert_ne!(sub_slot(&ui, a, "x"), x);
        assert_eq!(ui.dirs[x as usize].parent, b);
        assert_eq!(ui.entries, 2 + 2 + 2);
    }

    /// An unreadable subfolder is kept, empty, and the rest is indexed; the folder asked for itself is an error.
    #[test]
    fn unreadable_folders() {
        use std::os::unix::fs::PermissionsExt;
        let (t, root) = tree();
        root.mkdir(&sp("closed")).unwrap();
        root.atomic_write(&sp("closed/in.txt"), &mut &b"x"[..]).unwrap();
        root.atomic_write(&sp("out.txt"), &mut &b"x"[..]).unwrap();
        // Readable but not searchable: its names are listed, its entries cannot be opened.
        let mode = |m| std::fs::set_permissions(t.path().join("closed"), PermissionsExt::from_mode(m)).unwrap();
        mode(0o400);
        let built = UserIndex::build(&root, 1000);
        let again = built.map(|mut ui| {
            let found = names(&ui.search(&Query::parse("txt"))).join(" ");
            (found, ui.refresh(&root, &[Some(&sp("closed"))]).is_err())
        });
        mode(0o700);
        assert_eq!(again.unwrap(), ("out.txt".to_owned(), true));
        // Folder gone: an error too, never an empty index.
        let mut ui = UserIndex::build(&root, 1000).unwrap();
        assert!(ui.fill(&root, 0, Some(&sp("gone")), &[], &mut Vec::new()).is_err());
    }

    /// Regression: `search` (rebuilding under `slot.ix` then reading `users`) and `sweep` (iterating `users` then
    /// clearing `slot.ix`) must never ABBA-deadlock, and `free_tree` must drop every deleted folder from `by_id`.
    #[test]
    fn sweep_and_rebuild_never_deadlock() {
        let (_t, root) = tree();
        root.mkdir(&sp("d")).unwrap();
        root.atomic_write(&sp("d/a.txt"), &mut &b"x"[..]).unwrap();
        let ix = Arc::new(Indexes::default());
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let ix_s = ix.clone();
        let r_s = root.try_clone().unwrap();
        let stop_s = stop.clone();
        std::thread::spawn(move || {
            let q = Query::parse("a");
            for _ in 0..80 {
                if stop_s.load(Ordering::Relaxed) {
                    break;
                }
                let _ = r_s.renew_etags_lenient(None);
                let _ = ix_s.search("alice", &r_s, &q);
            }
            let _ = done_tx.send(());
        });

        let ix_w = ix.clone();
        let stop_w = stop.clone();
        let sweeper = std::thread::spawn(move || {
            while !stop_w.load(Ordering::Relaxed) {
                ix_w.sweep(Duration::ZERO);
            }
        });

        let finished = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        stop.store(true, Ordering::Relaxed);
        assert!(finished, "deadlock between Indexes::search and Indexes::sweep");
        let _ = sweeper.join();

        // Deep chain: build and free_tree leave no stale `by_id` entries.
        let mut p = String::from("chain");
        root.mkdir(&sp(&p)).unwrap();
        for i in 0..40 {
            p.push_str(&format!("/n{i}"));
            root.mkdir(&sp(&p)).unwrap();
        }
        let mut ui = UserIndex::build(&root, 10_000).unwrap();
        assert!(ui.by_id.len() >= 41);
        let chain_slot = ui.dirs[0].entries.iter().find(|e| &*e.name == "chain").unwrap().dir;
        let before = ui.entries;
        ui.free_tree(chain_slot);
        assert_eq!(ui.entries, before - 40, "the chain's entries are counted out");
        assert!(ui.by_id.values().all(|&s| ui.dirs[s as usize].live));
        assert_eq!(ui.by_id.len(), 1); // only "d" left
    }

    /// `try_search`: never builds on a cold/stale/locked index, returns results when warm and up to date.
    #[test]
    fn try_search_is_non_blocking_and_respects_staleness() {
        let (_t, root) = tree();
        root.mkdir(&sp("Star")).unwrap();
        root.set_favorite(Some(&sp("Star")), true).unwrap();
        let ix = Indexes::default();

        // Empty query never builds.
        assert!(ix.try_search("alice", &root, &Query::default()).unwrap().is_some());
        assert_eq!(ix.entries(), 0);
        // Cold index: returns None without building.
        assert!(ix.try_search("alice", &root, &Query::favorites()).unwrap().is_none());
        assert_eq!(ix.entries(), 0);

        // Once built, try_search hits the warm index.
        let _ = ix.search("alice", &root, &Query::favorites()).unwrap();
        let found = ix.try_search("alice", &root, &Query::favorites()).unwrap().unwrap();
        assert_eq!(names(&found), ["Star"]);

        // Write lock held: try_search returns None immediately instead of blocking.
        let slot = ix.slot("alice");
        let _w = slot.ix.write().unwrap();
        assert!(ix.try_search("alice", &root, &Query::favorites()).unwrap().is_none());
        drop(_w);

        // External ETag change: stale index returns None without rebuilding.
        root.renew_etags_lenient(None).unwrap();
        assert!(ix.try_search("alice", &root, &Query::favorites()).unwrap().is_none());
    }

    /// Parallel `UserIndex::build`: wide/deep tree across > `BUILD_WORKERS` branches, exact cap boundaries,
    /// and unreadable subfolder skipped while siblings are indexed.
    #[test]
    fn parallel_build_deep_wide_and_capped() {
        use std::os::unix::fs::PermissionsExt;
        let (t, root) = tree();
        let mut total = 0usize;
        for b in 0..(BUILD_WORKERS * 2) {
            let d1 = format!("b{b:02}");
            let d2 = format!("{d1}/sub");
            let f = format!("{d2}/item_{b:02}.txt");
            root.mkdir(&sp(&d1)).unwrap();
            root.mkdir(&sp(&d2)).unwrap();
            root.atomic_write(&sp(&f), &mut &b"x"[..]).unwrap();
            if b % 3 == 0 {
                root.set_favorite(Some(&sp(&d1)), true).unwrap();
                root.set_tags(Some(&sp(&f)), &["batch".into()]).unwrap();
            }
            total += 3;
        }

        // Exact cap == total: complete, not truncated.
        let ui = UserIndex::build(&root, total).unwrap();
        assert_eq!((ui.entries, ui.truncated), (total, false));
        assert_eq!(ui.search(&Query::parse("item")).hits.len(), BUILD_WORKERS * 2);
        assert_eq!(
            ui.search(&Query::parse("tag:batch")).hits.len(),
            (BUILD_WORKERS * 2).div_ceil(3)
        );
        assert_eq!(
            ui.search(&Query::favorites()).hits.len(),
            (BUILD_WORKERS * 2).div_ceil(3)
        );
        assert_eq!(ui.by_id.len(), BUILD_WORKERS * 4);

        // Cap below total: never exceeds cap and flags truncated (also at cap == 0 and cap == 1).
        for cap in [0, 1, total / 2, total - 1] {
            let capped = UserIndex::build(&root, cap).unwrap();
            assert_eq!((capped.entries, capped.truncated), (cap, true), "cap={cap}");
        }

        // Unreadable subfolder during parallel walk: skipped cleanly (both `0o000` unreadable dir and `0o400`
        // non-searchable dir), while sibling folders are still indexed.
        root.mkdir(&sp("ro_branch")).unwrap();
        root.mkdir(&sp("ro_branch/locked")).unwrap();
        root.atomic_write(&sp("ro_branch/locked/secret.txt"), &mut &b"x"[..])
            .unwrap();
        root.mkdir(&sp("locked_ro")).unwrap();
        root.atomic_write(&sp("locked_ro/secret2.txt"), &mut &b"x"[..]).unwrap();
        std::fs::set_permissions(t.path().join("ro_branch/locked"), PermissionsExt::from_mode(0o000)).unwrap();
        std::fs::set_permissions(t.path().join("locked_ro"), PermissionsExt::from_mode(0o400)).unwrap();
        let ui = UserIndex::build(&root, total + 10);
        // Also exercise `read_folder` directly for `top = false` (must swallow errors) vs `top = true` (must error).
        let approx = AtomicUsize::new(0);
        let sub_000 = read_folder(&root, Some(&sp("ro_branch/locked")), false, &approx, 100);
        let sub_400 = read_folder(&root, Some(&sp("locked_ro")), false, &approx, 100);
        let top_000 = read_folder(&root, Some(&sp("ro_branch/locked")), true, &approx, 100);
        let top_400 = read_folder(&root, Some(&sp("locked_ro")), true, &approx, 100);
        std::fs::set_permissions(t.path().join("ro_branch/locked"), PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::set_permissions(t.path().join("locked_ro"), PermissionsExt::from_mode(0o700)).unwrap();
        assert!(sub_000.unwrap().is_empty() && sub_400.unwrap().is_empty());
        assert!(top_000.is_err() && top_400.is_err());
        let ui = ui.unwrap();
        assert_eq!(ui.search(&Query::parse("item")).hits.len(), BUILD_WORKERS * 2);
        assert!(ui.search(&Query::parse("secret")).hits.is_empty());

        // `others_entries` sums every other user's entries while excluding the caller's own slot.
        let (_t2, root2) = tree();
        for i in 0..5 {
            root2.atomic_write(&sp(&format!("f{i}.txt")), &mut &b"x"[..]).unwrap();
        }
        let ix = Indexes::default();
        ix.search("alice", &root, &Query::parse("item")).unwrap();
        assert_eq!(ix.others_entries(&ix.slot("alice")), 0);
        ix.search("bob", &root2, &Query::parse("txt")).unwrap();
        assert_eq!(ix.others_entries(&ix.slot("alice")), 5);
        assert_eq!(ix.others_entries(&ix.slot("bob")), ix.entries() - 5);
    }

    /// `warm` coalesces concurrent cold builds into a single disk walk, fast-paths once warm,
    /// and `refresh` updates `slot.last` so active writes prevent idle eviction.
    #[tokio::test]
    async fn warm_coalesces_concurrent_builds_and_refresh_keeps_alive() {
        let (_t, root) = tree();
        root.mkdir(&sp("Docs")).unwrap();
        root.atomic_write(&sp("Docs/a.txt"), &mut &b"x"[..]).unwrap();
        let ix = Arc::new(Indexes::default());
        let opens = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let ix = ix.clone();
            let opens = opens.clone();
            let r = root.try_clone().unwrap();
            tasks.push(tokio::spawn(async move {
                ix.warm("alice", move || {
                    opens.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(r)
                })
                .await
            }));
        }
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(opens.load(Ordering::SeqCst), 1, "concurrent warms must build once");
        assert_eq!(ix.entries(), 2);

        // Already warm: fast path runs zero blocking tasks and never calls `open_root`.
        let r = root.try_clone().unwrap();
        let opens2 = opens.clone();
        ix.warm("alice", move || {
            opens2.fetch_add(1, Ordering::SeqCst);
            Ok(r)
        })
        .await
        .unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 1);

        // `refresh` advances `slot.last`, keeping the index alive past an idle sweep.
        assert_eq!(IDLE, Duration::from_secs(60 * 60));
        std::thread::sleep(Duration::from_secs(1));
        ix.slot("alice").last.store(0, Ordering::Relaxed);
        root.atomic_write(&sp("Docs/b.txt"), &mut &b"y"[..]).unwrap();
        ix.refresh("alice", &root, &[Some(&sp("Docs"))]);
        assert!(ix.slot("alice").last.load(Ordering::Relaxed) >= 1);
        ix.sweep(Duration::from_secs(1));
        assert_eq!(ix.entries(), 3);
    }

    #[test]
    fn glob_helpers_and_query_bounds() {
        // Explicit glob helper accepts wildcards and plain names (folded, bounded length).
        assert_eq!(parse_glob("*.MD").as_deref(), Some("*.md"));
        assert_eq!(parse_glob("notes**?.txt").as_deref(), Some("notes*?.txt"));
        assert_eq!(parse_glob("README").as_deref(), Some("readme"));
        assert!(parse_glob("").is_none());
        assert!(parse_glob("   ").is_none());
        assert!(parse_glob("a/b.md").is_none());
        assert_eq!(
            parse_glob(&"a".repeat(GLOB_MAX)).as_deref(),
            Some("a".repeat(GLOB_MAX).as_str())
        );
        assert!(parse_glob(&"a".repeat(GLOB_MAX + 1)).is_none());
        assert!(parse_glob(&"a".repeat(10_000)).is_none());

        let pat = parse_glob("*.md").unwrap();
        assert!(matches_glob(&pat, "Été.MD"));
        assert!(!matches_glob(&pat, "notes.txt"));

        // `max_hits` allows returning > LIMIT entries (up to 1000) and `max_size` excludes oversized files
        // before the cap so smaller files are never evicted (files at exact `max_size` are included).
        let (_t, root) = tree();
        for i in 0..209 {
            root.atomic_write(&sp(&format!("s{i:03}.txt")), &mut &b"hi"[..])
                .unwrap();
        }
        root.atomic_write(&sp("exact.txt"), &mut &b"0123456789"[..]).unwrap();
        let big = vec![b'x'; 200];
        root.atomic_write(&sp("big.txt"), &mut big.as_slice()).unwrap();
        let ix = Indexes::default();
        let found = ix
            .search(
                "alice",
                &root,
                &Query {
                    files_named: Some(any_file),
                    max_hits: Some(250),
                    max_size: Some(10),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(found.hits.len(), 210);
        assert!(!found.more);
        assert_eq!(found.skipped_size, 1);
        assert!(found.hits.iter().any(|h| h.name == "exact.txt"));
        assert!(found.hits.iter().all(|h| h.name != "big.txt"));

        // Truncated index still reports `incomplete` when `under_any` resolves to no existing directory.
        let mut trunc = UserIndex::build(&root, 1).unwrap();
        trunc.truncated = true;
        let miss = trunc.search(&Query {
            files_named: Some(any_file),
            under_any: vec![sp("does-not-exist")],
            ..Default::default()
        });
        assert!(miss.hits.is_empty());
        assert!(miss.incomplete);

        // Multi-word search with `under_any` inherits ancestor folder words from each scope root.
        root.mkdir(&sp("reboot")).unwrap();
        root.mkdir(&sp("reboot/grub")).unwrap();
        root.atomic_write(&sp("reboot/grub/menu.cfg"), &mut &b"x"[..]).unwrap();
        let mut anc_q = Query::parse("reboot menu");
        anc_q.under_any = vec![sp("reboot/grub")];
        let anc_found = Indexes::default().search("alice", &root, &anc_q).unwrap();
        assert_eq!(anc_found.hits.len(), 1);
        assert_eq!(anc_found.hits[0].path, "reboot/grub/menu.cfg");

        // Smaller max_hits caps cleanly and sets `more`.
        let capped = ix
            .search(
                "alice",
                &root,
                &Query {
                    files_named: Some(any_file),
                    max_hits: Some(50),
                    max_size: Some(10),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(capped.hits.len(), 50);
        assert!(capped.more);
    }
}

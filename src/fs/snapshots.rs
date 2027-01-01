//! Read-only file versions in ZFS snapshots, and restore into the live tree.

use super::dir::kind_at;
use super::{AtomicWriter, FileId, Meta, Refused, Root, SafePath, cstr, is_refused, openat, read_dir_names};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::AsFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_MAX: usize = 64;
/// Folder entries read before the newest ones are picked: `readdir` gives them in ZAP hash order, so a dataset with
/// hourly, daily and weekly retention must be scanned past 64, then sorted, to keep its newest snapshots.
const SNAPSHOT_SCAN_MAX: usize = 1024;
const COPY_CHUNK: usize = 256 * 1024;
const COPY_ATTEMPTS: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotVersion {
    pub snapshot: String,
    /// File size in bytes; zero for a directory (listing never walks the tree).
    pub size: u64,
    pub mtime: SystemTime,
}

pub fn valid_snapshot_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn valid(snapshot: &str) -> io::Result<()> {
    if valid_snapshot_name(snapshot) {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::InvalidInput))
    }
}

fn unavailable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EPERM | libc::EACCES | libc::ENOENT | libc::ENOTDIR)
    )
}

fn skipped(e: &io::Error) -> bool {
    unavailable(e)
        || e.kind() == io::ErrorKind::IsADirectory
        || matches!(e.raw_os_error(), Some(libc::ELOOP | libc::EMLINK))
}

fn unix_time(secs: i64, nsec: i64) -> SystemTime {
    let nanos = u32::try_from(nsec).unwrap_or(0).min(999_999_999);
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(u64::try_from(secs).unwrap_or(0), nanos)
    } else {
        let seconds = secs.unsigned_abs();
        if nanos == 0 {
            UNIX_EPOCH - Duration::from_secs(seconds)
        } else {
            UNIX_EPOCH - Duration::new(seconds.saturating_sub(1), 1_000_000_000 - nanos)
        }
    }
}

fn mtime(m: &Meta) -> SystemTime {
    unix_time(m.mtime, m.mtime_nsec)
}

/// Effective modification time of a snapshot version in Unix seconds.
///
/// For a folder carrying a `beastbox.etag`, `renew_etags` updates `ctime` on every nested write while POSIX
/// `mtime` only follows direct children. Taking the newer of `mtime` and `ctime` surfaces nested changes
/// without altering files or folders that have no ETag.
pub fn version_mtime_secs(m: &Meta) -> i64 {
    if m.is_dir && m.dir_etag.is_some() {
        m.mtime.max(m.ctime)
    } else {
        m.mtime
    }
}

fn version_time(m: &Meta) -> SystemTime {
    let secs = version_mtime_secs(m);
    let nsec = if secs == m.mtime { m.mtime_nsec } else { 0 };
    unix_time(secs, nsec)
}

fn snapshot_root(snapshots: &Root, snapshot: &str) -> io::Result<Root> {
    Ok(Root {
        fd: openat(
            snapshots.fd.as_fd(),
            &cstr(snapshot)?,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )?,
        #[cfg(test)]
        fault: None,
    })
}

fn parent(root: &Root, path: &SafePath) -> io::Result<(Root, std::ffi::CString)> {
    let (parent, name) = path.split_parent();
    let dir = match parent {
        Some(p) => root.open_subdir(&p)?,
        None => root.try_clone()?,
    };
    Ok((dir, cstr(name)?))
}

fn same_kind(root: &Root, path: &SafePath, current: &Meta) -> io::Result<bool> {
    let (dir, name) = parent(root, path)?;
    let kind = kind_at(dir.fd.as_fd(), &name)?;
    Ok(if current.is_dir {
        kind == libc::S_IFDIR
    } else if current.is_file {
        kind == libc::S_IFREG
    } else {
        false
    })
}

fn version_size(m: &Meta) -> u64 {
    if m.is_file { m.size } else { 0 }
}

/// What makes two versions of the same item identical. A folder's mtime only follows its direct children, while the
/// server renews its ETag up to the root on every write (§6): without the ETag a change deeper down is invisible
/// (`dir_etag` is only ever set on folders). For regular files, the recorded SHA-1 xattr distinguishes two server
/// writes of the same size that carry the same client-announced `X-OC-Mtime`, at zero extra I/O cost.
fn dedup_key(m: &Meta) -> (u64, SystemTime, Option<[u8; 16]>, Option<String>) {
    (version_size(m), mtime(m), m.dir_etag, m.sha1.clone())
}

fn path_exists(root: &Root, path: &SafePath) -> io::Result<bool> {
    let (dir, name) = parent(root, path)?;
    match kind_at(dir.fd.as_fd(), &name) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

fn copy_path(path: &SafePath, stamp: &str, attempt: usize, is_dir: bool) -> io::Result<SafePath> {
    let (parent, name) = path.split_parent();
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !is_dir && !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    let name = if attempt == 1 {
        format!("{stem} ({stamp}){ext}")
    } else {
        format!("{stem} ({stamp}) ({attempt}){ext}")
    };
    let raw = match parent {
        Some(p) => format!("{}/{name}", p.as_str()),
        None => name,
    };
    SafePath::new(&raw).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn pump(source: &mut File, writer: &mut AtomicWriter) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = source.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        writer.write(buf.get(..n).unwrap_or_default())?;
    }
}

fn collision(e: &io::Error) -> bool {
    is_refused(e, Refused::Precondition)
        || matches!(e.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory)
        || matches!(e.raw_os_error(), Some(libc::EEXIST | libc::ELOOP | libc::EMLINK))
}

impl Root {
    fn snapshots_root(&self) -> io::Result<Root> {
        let zfs = openat(self.fd.as_fd(), c".zfs", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        Ok(Root {
            fd: openat(zfs.as_fd(), c"snapshot", libc::O_RDONLY | libc::O_DIRECTORY, 0)?,
            #[cfg(test)]
            fault: None,
        })
    }

    /// `(is_dir, is_file)` without opening the item or reading its xattrs.
    pub fn item_kind(&self, path: &SafePath) -> io::Result<(bool, bool)> {
        let (dir, name) = parent(self, path)?;
        let kind = kind_at(dir.fd.as_fd(), &name)?;
        Ok((kind == libc::S_IFDIR, kind == libc::S_IFREG))
    }

    pub fn list_versions(&self, path: &SafePath, current: &Meta) -> io::Result<Vec<SnapshotVersion>> {
        let snapshots = match self.snapshots_root() {
            Ok(s) => s,
            Err(e) if unavailable(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut names: Vec<String> = read_dir_names(snapshots.fd.as_fd(), SNAPSHOT_SCAN_MAX)?
            .iter()
            .filter_map(|n| n.to_str().ok())
            .filter(|n| valid_snapshot_name(n))
            .map(str::to_owned)
            .collect();
        names.sort_by(|a, b| b.cmp(a));
        names.truncate(SNAPSHOT_MAX);
        let mut seen = HashSet::from([dedup_key(current)]);
        let mut versions = Vec::new();
        for name in names {
            let result = snapshot_root(&snapshots, &name).and_then(|root| {
                if same_kind(&root, path, current)? {
                    root.meta(Some(path)).map(Some)
                } else {
                    Ok(None)
                }
            });
            match result {
                Ok(Some(m)) => {
                    if seen.insert(dedup_key(&m)) {
                        versions.push(SnapshotVersion {
                            snapshot: name,
                            size: version_size(&m),
                            mtime: version_time(&m),
                        });
                    }
                }
                Ok(None) => {}
                Err(e) if skipped(&e) => {}
                Err(e) => return Err(e),
            }
        }
        versions.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| b.snapshot.cmp(&a.snapshot)));
        Ok(versions)
    }

    pub fn open_snapshot(&self, snapshot: &str) -> io::Result<Root> {
        valid(snapshot)?;
        snapshot_root(&self.snapshots_root()?, snapshot)
    }

    pub fn open_snapshot_file(&self, snapshot: &str, path: &SafePath) -> io::Result<(File, Meta)> {
        self.open_snapshot(snapshot)?.open_file(path)
    }

    fn trashed_file_fd(&self, slot: &str) -> io::Result<std::os::fd::OwnedFd> {
        let (dir, name) = self.trash_item(slot)?;
        openat(dir.fd.as_fd(), &cstr(&name)?, libc::O_RDONLY | libc::O_NONBLOCK, 0)
    }

    fn set_trashed_id(&self, slot: &str, id: FileId) -> io::Result<()> {
        let fd = self.trashed_file_fd(slot)?;
        super::xattr_set(fd.as_fd(), super::XATTR_ID, &id.0)
    }

    /// Copies the old file's xattrs (identity, tags, favorite, any custom one) onto the restored file,
    /// keeping the freshly recorded checksum of the new content.
    fn copy_old_xattrs(&self, slot: &str, path: &SafePath, old_id: Option<FileId>) -> io::Result<()> {
        let source = self.trashed_file_fd(slot)?;
        let target = self.open_any(Some(path))?;
        for attr in super::xattr_list(source.as_fd())? {
            if attr.as_bytes().starts_with(super::XATTR_CKSUM_PREFIX) || attr.as_bytes() == super::XATTR_ID.to_bytes() {
                continue;
            }
            if let Some(v) = super::xattr_get(source.as_fd(), &attr)? {
                super::xattr_set(target.as_fd(), &attr, &v)?;
            }
        }
        if let Some(id) = old_id {
            super::xattr_set(target.as_fd(), super::XATTR_ID, &id.0)?;
        }
        Ok(())
    }

    /// Replaces the live file with the snapshot's content, moving the current file to the trash first.
    /// The live file keeps its identity, tags and favorite; the trashed copy gets a fresh identity so
    /// restoring it later never duplicates the live one.
    fn replace_snapshot_file(&self, path: &SafePath, source: &mut File) -> io::Result<()> {
        let old_id = self.file_id(path)?;
        let fresh_id = if old_id.is_some() {
            Some(FileId::random()?)
        } else {
            None
        };
        let mut writer = self.writer(path)?;
        pump(source, &mut writer)?;
        let slot = self.trash_to_slot(path, super::TRASH_BY_RESTORE)?;
        if let Some(fresh) = fresh_id
            && let Err(e) = self.set_trashed_id(&slot, fresh)
        {
            return match self.trash_restore(&slot) {
                Ok(_) => Err(e),
                Err(t) => Err(io::Error::other(format!("{e}; old file left in trash: {t}"))),
            };
        }
        if let Err(e) = writer.commit(None, None, |old| old.is_none()) {
            if let Some(id) = old_id
                && let Err(t) = self.set_trashed_id(&slot, id)
            {
                tracing::warn!("snapshot replace: old file identity not restored in trash: {t}");
            }
            return match self.trash_restore(&slot) {
                Ok(_) => Err(e),
                Err(t) => Err(io::Error::other(format!("{e}; old file left in trash: {t}"))),
            };
        }
        self.copy_old_xattrs(&slot, path, old_id)?;
        Ok(())
    }

    pub fn restore_snapshot_file(&self, snapshot: &str, path: &SafePath, as_copy: bool) -> io::Result<SafePath> {
        if !self.item_kind(path)?.1 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let (mut source, snapshot_meta) = self.open_snapshot(snapshot)?.open_file(path)?;
        let stamp = super::date_stamp(snapshot_meta.mtime);
        if !as_copy {
            self.replace_snapshot_file(path, &mut source)?;
            return Ok(path.clone());
        }
        for attempt in 1..=COPY_ATTEMPTS {
            let target = copy_path(path, &stamp, attempt, false)?;
            if path_exists(self, &target)? {
                continue;
            }
            source.rewind()?;
            let mut writer = self.writer(&target)?;
            pump(&mut source, &mut writer)?;
            match writer.commit(None, None, |old| old.is_none()) {
                Ok(_) => return Ok(target),
                Err(e) if collision(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::from(io::ErrorKind::AlreadyExists))
    }

    /// Restores a directory beside the live one, never over it. The recursive copy keeps
    /// `restore_from`'s new identities, collision checks and partial-copy cleanup.
    pub fn restore_snapshot_dir(&self, snapshot: &str, path: &SafePath) -> io::Result<SafePath> {
        if !self.item_kind(path)?.0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let source = self.open_snapshot(snapshot)?;
        if !source.item_kind(path)?.0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let stamp = super::date_stamp(version_mtime_secs(&source.meta(Some(path))?));
        for attempt in 1..=COPY_ATTEMPTS {
            let target = copy_path(path, &stamp, attempt, true)?;
            match self.restore_from(&source, path, &target) {
                Ok(_) => return Ok(target),
                Err(e) if collision(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::from(io::ErrorKind::AlreadyExists))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    fn setup() -> (tempfile::TempDir, Root) {
        let d = tempfile::tempdir().unwrap();
        let root = Root::open_dir(d.path()).unwrap();
        root.ensure_layout().unwrap();
        (d, root)
    }

    fn sp(s: &str) -> SafePath {
        SafePath::new(s).unwrap()
    }

    fn stamp(path: &std::path::Path, mtime: u64) {
        std::fs::File::open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
            .unwrap();
    }

    fn put(d: &std::path::Path, rel: &str, data: &[u8], mtime: u64) {
        let path = d.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, data).unwrap();
        stamp(&path, mtime);
    }

    fn snap(d: &std::path::Path, snapshot: &str, rel: &str, data: &[u8], mtime: u64) {
        put(d, &format!(".zfs/snapshot/{snapshot}/{rel}"), data, mtime);
    }

    fn fifo(path: &std::path::Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path and the mode contains only permission bits.
        let rc = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }

    fn socket(path: &std::path::Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        drop(std::os::unix::net::UnixListener::bind(path).unwrap());
    }

    #[test]
    fn snapshot_name_boundaries() {
        for valid in ["a", "daily-2026-12-28", "pre-0.16.0:a_b", &"a".repeat(128)] {
            assert!(valid_snapshot_name(valid), "{valid:?}");
        }
        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "%2e%2e",
            "é",
            &"a".repeat(129),
        ] {
            assert!(!valid_snapshot_name(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn snapshot_name_property() {
        use proptest::prelude::*;
        proptest!(|(s in any::<String>())| {
            if s.is_empty()
                || s.len() > 128
                || s.starts_with('.')
                || s.bytes().any(|b| {
                    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
                })
            {
                prop_assert!(!valid_snapshot_name(&s), "{s:?}");
            }
        });
    }

    #[test]
    fn list_is_empty_without_snapshots() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 400);
        let current = root.meta(Some(&sp("doc.txt"))).unwrap();
        assert!(root.list_versions(&sp("doc.txt"), &current).unwrap().is_empty());
    }

    #[test]
    fn list_deduplicates_sorts_and_skips_non_files() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 400);
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);
        snap(d.path(), "daily-2", "doc.txt", b"same", 300);
        snap(d.path(), "daily-3", "doc.txt", b"same", 300);
        snap(d.path(), "daily-4", "doc.txt", b"middle", 200);
        snap(d.path(), "daily-5", "doc.txt", b"current", 400);
        snap(d.path(), "daily-6", "other.txt", b"missing", 500);
        std::fs::create_dir_all(d.path().join(".zfs/snapshot/daily-7/doc.txt")).unwrap();
        std::fs::create_dir_all(d.path().join(".zfs/snapshot/daily-8")).unwrap();
        std::os::unix::fs::symlink("../../../doc.txt", d.path().join(".zfs/snapshot/daily-8/doc.txt")).unwrap();
        socket(&d.path().join(".zfs/snapshot/daily-9/doc.txt"));
        fifo(&d.path().join(".zfs/snapshot/daily-10/doc.txt"));
        let current = root.meta(Some(&sp("doc.txt"))).unwrap();
        let versions = root.list_versions(&sp("doc.txt"), &current).unwrap();
        let names: Vec<&str> = versions.iter().map(|v| v.snapshot.as_str()).collect();
        assert_eq!(names, ["daily-3", "daily-4", "daily-1"]);
        assert_eq!(versions[0].size, 4);
        assert_eq!(versions[0].mtime, UNIX_EPOCH + Duration::from_secs(300));
    }

    #[test]
    fn list_skips_an_unreadable_snapshot() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 400);
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);
        snap(d.path(), "daily-2", "doc.txt", b"older", 200);
        let blocked = d.path().join(".zfs/snapshot/daily-2");
        std::fs::set_permissions(&blocked, PermissionsExt::from_mode(0o000)).unwrap();
        let current = root.meta(Some(&sp("doc.txt"))).unwrap();
        let result = root.list_versions(&sp("doc.txt"), &current);
        std::fs::set_permissions(&blocked, PermissionsExt::from_mode(0o700)).unwrap();
        // Root can still read mode 000: the permission case is meaningful as the unprivileged daemon.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let versions = result.unwrap();
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].snapshot, "daily-1");
        }
    }

    #[test]
    fn list_inspects_at_most_64_snapshots() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 1_000);
        for i in 0..70 {
            snap(
                d.path(),
                &format!("daily-{i:02}"),
                "doc.txt",
                &vec![b'x'; i + 1],
                i as u64,
            );
        }
        let current = root.meta(Some(&sp("doc.txt"))).unwrap();
        let versions = root.list_versions(&sp("doc.txt"), &current).unwrap();
        let names: Vec<&str> = versions.iter().map(|v| v.snapshot.as_str()).collect();
        let expected: Vec<String> = (6..70).rev().map(|i| format!("daily-{i:02}")).collect();
        assert_eq!(names, expected, "the newest ones are the ones kept");
    }

    /// A folder's mtime only follows its direct children: a change deeper down shows only in its ETag, which the
    /// server renews up to the root on every write (§6).
    #[test]
    fn list_keeps_a_directory_whose_nested_item_changed() {
        let (d, root) = setup();
        let docs = sp("Docs");
        put(d.path(), "Docs/sub/notes.txt", b"new", 400);
        root.renew_etags(Some(&docs)).unwrap();
        let live = root.meta(Some(&docs)).unwrap().dir_etag.unwrap();
        for (snapshot, notes) in [("daily-1", b"old"), ("daily-2", b"new")] {
            snap(d.path(), snapshot, "Docs/sub/notes.txt", notes, 400);
        }
        // Same top-level mtime everywhere (a nested change does not touch it): only the ETag tells them apart.
        for dir in ["Docs".to_owned(), "Docs/sub".to_owned()] {
            stamp(&d.path().join(&dir), 400);
            for snapshot in ["daily-1", "daily-2"] {
                stamp(&d.path().join(".zfs/snapshot").join(snapshot).join(&dir), 400);
            }
        }
        crate::fs::set_dir_etag(&d.path().join(".zfs/snapshot/daily-1/Docs"), [1; 16]).unwrap();
        crate::fs::set_dir_etag(&d.path().join(".zfs/snapshot/daily-2/Docs"), live).unwrap();
        let current = root.meta(Some(&docs)).unwrap();
        let versions = root.list_versions(&docs, &current).unwrap();
        let names: Vec<&str> = versions.iter().map(|v| v.snapshot.as_str()).collect();
        assert_eq!(names, ["daily-1"], "the older tree kept, the identical one dropped");
        let snap_meta = root.open_snapshot("daily-1").unwrap().meta(Some(&docs)).unwrap();
        assert_eq!(versions[0].mtime, version_time(&snap_meta));
        assert!(
            versions[0].mtime > UNIX_EPOCH + Duration::from_secs(400),
            "nested change uses ctime rather than stale folder mtime"
        );
        let restored = root.restore_snapshot_dir("daily-1", &docs).unwrap();
        let expected_stamp = crate::fs::date_stamp(version_mtime_secs(&snap_meta));
        assert_eq!(restored, sp(&format!("Docs ({expected_stamp})")));
    }

    #[test]
    fn list_directories_deduplicates_and_skips_other_types() {
        let (d, root) = setup();
        put(d.path(), "Docs/current.txt", b"current", 400);
        stamp(&d.path().join("Docs"), 400);
        root.renew_etags(Some(&sp("Docs"))).unwrap();
        let live = root.meta(Some(&sp("Docs"))).unwrap().dir_etag.unwrap();
        snap(d.path(), "daily-1", "Docs/old.txt", b"old", 100);
        stamp(&d.path().join(".zfs/snapshot/daily-1/Docs"), 100);
        snap(d.path(), "daily-2", "Docs/old.txt", b"old", 100);
        stamp(&d.path().join(".zfs/snapshot/daily-2/Docs"), 100);
        snap(d.path(), "daily-3", "Docs/current.txt", b"current", 400);
        stamp(&d.path().join(".zfs/snapshot/daily-3/Docs"), 400);
        crate::fs::set_dir_etag(&d.path().join(".zfs/snapshot/daily-3/Docs"), live).unwrap();
        snap(d.path(), "daily-4", "Docs", b"not a directory", 500);
        let current = root.meta(Some(&sp("Docs"))).unwrap();
        let versions = root.list_versions(&sp("Docs"), &current).unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].snapshot, "daily-2");
        assert_eq!(versions[0].size, 0);
    }

    #[test]
    fn open_reads_only_a_valid_regular_snapshot_file() {
        let (d, root) = setup();
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);
        let (mut file, meta) = root.open_snapshot_file("daily-1", &sp("doc.txt")).unwrap();
        let mut body = String::new();
        file.read_to_string(&mut body).unwrap();
        assert_eq!(body, "old");
        assert!(meta.is_file);
        assert_eq!(
            root.open_snapshot_file("../daily-1", &sp("doc.txt"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            root.open_snapshot_file("daily-1", &sp("missing.txt"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        std::fs::create_dir_all(d.path().join(".zfs/snapshot/daily-1/folder")).unwrap();
        assert_eq!(
            root.open_snapshot_file("daily-1", &sp("folder")).unwrap_err().kind(),
            io::ErrorKind::IsADirectory
        );
        std::os::unix::fs::symlink("doc.txt", d.path().join(".zfs/snapshot/daily-1/link")).unwrap();
        assert!(matches!(
            root.open_snapshot_file("daily-1", &sp("link"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ELOOP | libc::EMLINK)
        ));
    }

    #[test]
    fn restore_replace_preserves_identity_tags_and_favorite_and_trashes_the_old_file() {
        let (d, root) = setup();
        let path = sp("doc.txt");
        let id = root.atomic_write(&path, &mut &b"current"[..]).unwrap();
        root.set_tags(Some(&path), &["urgent".into()]).unwrap();
        root.set_favorite(Some(&path), true).unwrap();
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);

        assert_eq!(root.restore_snapshot_file("daily-1", &path, false).unwrap(), path);
        assert_eq!(std::fs::read(d.path().join("doc.txt")).unwrap(), b"old");
        assert_eq!(root.file_id(&path).unwrap(), Some(id));
        assert_eq!(root.labels(Some(&path)).unwrap(), (vec!["urgent".to_owned()], true));
        let trashed = root.trash_list().unwrap();
        assert_eq!(trashed.len(), 1);
        assert_eq!(trashed[0].name, "doc.txt");
        assert_eq!(trashed[0].origin, Some(path.clone()));
        let (slot, name) = root.trash_item(&trashed[0].slot).unwrap();
        let old = sp(&name);
        let (mut f, _) = slot.open_file(&old).unwrap();
        let mut body = String::new();
        f.read_to_string(&mut body).unwrap();
        assert_eq!(body, "current");
        assert_eq!(trashed[0].by, crate::fs::TRASH_BY_RESTORE);
        assert_ne!(slot.file_id(&old).unwrap(), Some(id));
        assert_eq!(slot.labels(Some(&old)).unwrap(), (vec!["urgent".to_owned()], true));
        assert!(root.meta(Some(&path)).unwrap().sha1.is_some(), "new checksum recorded");
        assert_eq!(root.clean_tmp().unwrap(), 0);
    }

    #[test]
    fn replace_without_live_identity_and_custom_xattr() {
        let (d, root) = setup();
        let path = sp("plain.txt");
        put(d.path(), "plain.txt", b"current", 50);
        assert_eq!(root.file_id(&path).unwrap(), None);
        {
            let f = std::fs::File::open(d.path().join("plain.txt")).unwrap();
            super::super::xattr_set(f.as_fd(), c"beastbox.custom", b"keep").unwrap();
        }
        snap(d.path(), "daily-1", "plain.txt", b"old", 100);
        assert_eq!(root.restore_snapshot_file("daily-1", &path, false).unwrap(), path);
        assert_eq!(std::fs::read(d.path().join("plain.txt")).unwrap(), b"old");
        assert!(root.file_id(&path).unwrap().is_some());
        assert_eq!(
            crate::fs::xattrs_of(&d.path().join("plain.txt"))
                .iter()
                .find(|(k, _)| k == "beastbox.custom")
                .map(|(_, v)| v.as_slice()),
            Some(&b"keep"[..])
        );
        let trashed = root.trash_list().unwrap();
        assert_eq!(trashed.len(), 1);
        assert_eq!(trashed[0].by, crate::fs::TRASH_BY_RESTORE);
        let (slot, name) = root.trash_item(&trashed[0].slot).unwrap();
        let old = sp(&name);
        assert_eq!(slot.file_id(&old).unwrap(), None);
    }

    #[test]
    fn restore_copy_uses_a_free_sibling_and_keeps_the_live_file() {
        let (d, root) = setup();
        let path = sp("doc.txt");
        let id = root.atomic_write(&path, &mut &b"current"[..]).unwrap();
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);
        let label = crate::fs::date_stamp(100);
        put(d.path(), &format!("doc ({label}).txt"), b"keep", 200);

        let copy = root.restore_snapshot_file("daily-1", &path, true).unwrap();
        assert_eq!(copy, sp(&format!("doc ({label}) (2).txt")));
        assert!(!copy.as_str().contains("daily-1"));
        assert_eq!(std::fs::read(d.path().join("doc.txt")).unwrap(), b"current");
        assert_eq!(root.file_id(&path).unwrap(), Some(id));
        assert_eq!(
            std::fs::read(d.path().join(format!("doc ({label}).txt"))).unwrap(),
            b"keep"
        );
        assert_eq!(
            std::fs::read(d.path().join(format!("doc ({label}) (2).txt"))).unwrap(),
            b"old"
        );
        assert_ne!(root.file_id(&copy).unwrap(), Some(id));
        assert_eq!(root.clean_tmp().unwrap(), 0);

        std::os::unix::fs::symlink("doc.txt", d.path().join(format!("doc ({label}) (3).txt"))).unwrap();
        fifo(&d.path().join(format!("doc ({label}) (4).txt")));
        socket(&d.path().join(format!("doc ({label}) (5).txt")));
        let second = root.restore_snapshot_file("daily-1", &path, true).unwrap();
        assert_eq!(second, sp(&format!("doc ({label}) (6).txt")));
        assert_eq!(
            std::fs::read(d.path().join(format!("doc ({label}) (6).txt"))).unwrap(),
            b"old"
        );
        assert_eq!(root.clean_tmp().unwrap(), 0);

        root.atomic_write(&sp(".env"), &mut &b"current"[..]).unwrap();
        snap(d.path(), "daily-1", ".env", b"secret", 100);
        let hidden = root.restore_snapshot_file("daily-1", &sp(".env"), true).unwrap();
        assert_eq!(hidden, sp(&format!(".env ({label})")));
        assert_eq!(
            root.restore_snapshot_file("daily-1", &sp("missing"), true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn restore_directory_copies_without_touching_live_or_collisions() {
        let (d, root) = setup();
        let path = sp("Docs");
        root.mkdir(&path).unwrap();
        root.atomic_write(&sp("Docs/current.txt"), &mut &b"current"[..])
            .unwrap();
        snap(d.path(), "daily-1", "Docs/old.txt", b"old", 100);
        stamp(&d.path().join(".zfs/snapshot/daily-1/Docs"), 100);
        let label = crate::fs::date_stamp(100);
        std::fs::create_dir(d.path().join(format!("Docs ({label})"))).unwrap();
        std::fs::write(d.path().join(format!("Docs ({label})/keep.txt")), b"keep").unwrap();

        let copy = root.restore_snapshot_dir("daily-1", &path).unwrap();
        assert_eq!(copy, sp(&format!("Docs ({label}) (2)")));
        assert!(!copy.as_str().contains("daily-1"));
        assert_eq!(
            std::fs::read(d.path().join(format!("Docs ({label}) (2)/old.txt"))).unwrap(),
            b"old"
        );
        assert_eq!(std::fs::read(d.path().join("Docs/current.txt")).unwrap(), b"current");
        assert_eq!(
            std::fs::read(d.path().join(format!("Docs ({label})/keep.txt"))).unwrap(),
            b"keep"
        );
        assert!(!d.path().join(format!("Docs ({label}) (2)/current.txt")).exists());

        snap(d.path(), "daily-2", "Docs", b"not a directory", 100);
        assert_eq!(
            root.restore_snapshot_dir("daily-2", &path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            root.restore_snapshot_dir("daily-1", &sp("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            root.restore_snapshot_file("daily-1", &path, true).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            root.restore_snapshot_dir("daily-1", &sp("Docs/current.txt"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn error_policy_skips_only_unavailable_or_retryable_entries() {
        for raw in [libc::EPERM, libc::EACCES, libc::ENOENT, libc::ENOTDIR] {
            assert!(unavailable(&io::Error::from_raw_os_error(raw)));
        }
        assert!(!unavailable(&io::Error::from_raw_os_error(libc::EIO)));
        assert!(skipped(&io::Error::from(io::ErrorKind::IsADirectory)));
        for raw in [libc::ELOOP, libc::EMLINK] {
            assert!(skipped(&io::Error::from_raw_os_error(raw)));
            assert!(collision(&io::Error::from_raw_os_error(raw)));
        }
        assert!(!skipped(&io::Error::from_raw_os_error(libc::EIO)));
        assert!(collision(&io::Error::other(Refused::Precondition)));
        assert!(collision(&io::Error::from(io::ErrorKind::IsADirectory)));
        assert!(collision(&io::Error::from_raw_os_error(libc::EEXIST)));
        assert!(!collision(&io::Error::other("disk failed")));
    }

    #[test]
    fn mtime_roundtrips_before_the_unix_epoch() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 400);
        for when in [
            UNIX_EPOCH - Duration::from_secs(2),
            UNIX_EPOCH - Duration::new(1, 500_000_000),
        ] {
            std::fs::File::options()
                .write(true)
                .open(d.path().join("doc.txt"))
                .unwrap()
                .set_modified(when)
                .unwrap();
            let meta = root.meta(Some(&sp("doc.txt"))).unwrap();
            assert_eq!(mtime(&meta), when);
        }
    }

    #[test]
    fn list_refuses_a_symlinked_snapshot_root() {
        let (d, root) = setup();
        put(d.path(), "doc.txt", b"current", 400);
        std::os::unix::fs::symlink("elsewhere", d.path().join(".zfs")).unwrap();
        let current = root.meta(Some(&sp("doc.txt"))).unwrap();
        assert!(matches!(
            root.list_versions(&sp("doc.txt"), &current).unwrap_err().raw_os_error(),
            Some(libc::ELOOP | libc::EMLINK)
        ));
    }

    #[test]
    fn restore_copy_supports_nested_paths_and_rejects_long_names() {
        let (d, root) = setup();
        root.mkdir(&sp("sub")).unwrap();
        let nested = sp("sub/doc.txt");
        root.atomic_write(&nested, &mut &b"current"[..]).unwrap();
        snap(d.path(), "daily-1", "sub/doc.txt", b"old", 100);
        let label = crate::fs::date_stamp(100);
        let copy = root.restore_snapshot_file("daily-1", &nested, true).unwrap();
        assert_eq!(copy, sp(&format!("sub/doc ({label}).txt")));
        assert_eq!(
            std::fs::read(d.path().join(format!("sub/doc ({label}).txt"))).unwrap(),
            b"old"
        );

        let long = format!("{}.txt", "a".repeat(245));
        let path = sp(&long);
        root.atomic_write(&path, &mut &b"current"[..]).unwrap();
        snap(d.path(), "daily-1", &long, b"old", 100);
        assert_eq!(
            root.restore_snapshot_file("daily-1", &path, true).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(root.clean_tmp().unwrap(), 0);
    }

    #[test]
    fn date_stamp_is_local_and_filename_safe() {
        for ts in [-2, 0, 100, 1_798_372_800, 2_000_000_000] {
            assert_eq!(
                crate::fs::date_stamp(ts),
                crate::web::render::date(ts).replace(':', "-"),
                "{ts}"
            );
        }
        let stamp = crate::fs::date_stamp(100);
        assert!(!stamp.contains(':') && stamp.len() == 16, "{stamp}");
    }

    #[test]
    fn restored_snapshot_copy_loops_keep_clean_names() {
        let (d, root) = setup();
        let path = sp("doc.txt");
        root.atomic_write(&path, &mut &b"current"[..]).unwrap();
        snap(d.path(), "daily-1", "doc.txt", b"old", 100);
        let label = crate::fs::date_stamp(100);
        let base = format!("doc ({label}).txt");
        let copy = root.restore_snapshot_file("daily-1", &path, true).unwrap();
        assert_eq!(copy.as_str(), base);
        root.trash(&copy, "alice").unwrap();
        root.atomic_write(&copy, &mut &b"other"[..]).unwrap();
        let slot = |name: &str| {
            root.trash_list()
                .unwrap()
                .into_iter()
                .find(|t| t.name == name)
                .unwrap()
                .slot
        };
        let restored = root.trash_restore(&slot(&base)).unwrap();
        let restored_name = format!("doc ({label}) (restored).txt");
        assert_eq!(restored.as_str(), restored_name);
        root.trash(&restored, "alice").unwrap();
        root.atomic_write(&restored, &mut &b"other2"[..]).unwrap();
        let again = root.trash_restore(&slot(&restored_name)).unwrap();
        assert_eq!(again.as_str(), format!("doc ({label}) (restored 2).txt"));
    }

    #[test]
    fn list_keeps_a_file_whose_recorded_sha1_changed() {
        let (d, root) = setup();
        let path = sp("doc.txt");
        let write_with_mtime = |target_root: &Root, data: &[u8]| {
            let mut w = target_root.writer(&path).unwrap();
            w.write(data).unwrap();
            w.commit(Some(400), None, |_| true).unwrap();
        };
        write_with_mtime(&root, b"live-1");
        let snap1_dir = d.path().join(".zfs/snapshot/daily-1");
        let snap2_dir = d.path().join(".zfs/snapshot/daily-2");
        std::fs::create_dir_all(&snap1_dir).unwrap();
        std::fs::create_dir_all(&snap2_dir).unwrap();
        let s1 = Root::open_dir(&snap1_dir).unwrap();
        s1.ensure_layout().unwrap();
        write_with_mtime(&s1, b"old--1");
        let s2 = Root::open_dir(&snap2_dir).unwrap();
        s2.ensure_layout().unwrap();
        write_with_mtime(&s2, b"live-1");

        let current = root.meta(Some(&path)).unwrap();
        assert!(current.sha1.is_some());
        let versions = root.list_versions(&path, &current).unwrap();
        let names: Vec<&str> = versions.iter().map(|v| v.snapshot.as_str()).collect();
        assert_eq!(names, ["daily-1"]);
    }

    #[test]
    fn version_mtime_uses_ctime_for_etag_folders_only() {
        let mk = |is_dir: bool, dir_etag: Option<[u8; 16]>, mtime: i64, ctime: i64| Meta {
            is_dir,
            is_file: !is_dir,
            size: 0,
            mtime,
            mtime_nsec: 500_000_000,
            ctime,
            ino: 1,
            dev: 1,
            id: None,
            dir_etag,
            sha1: None,
            favorite: false,
        };
        let older_mtime = mk(true, Some([1; 16]), 100, 200);
        assert_eq!(version_mtime_secs(&older_mtime), 200);
        assert_eq!(version_time(&older_mtime), UNIX_EPOCH + Duration::from_secs(200));

        let newer_mtime = mk(true, Some([1; 16]), 200, 100);
        assert_eq!(version_mtime_secs(&newer_mtime), 200);
        assert_eq!(version_time(&newer_mtime), UNIX_EPOCH + Duration::new(200, 500_000_000));

        let equal = mk(true, Some([1; 16]), 200, 200);
        assert_eq!(version_mtime_secs(&equal), 200);
        assert_eq!(version_time(&equal), UNIX_EPOCH + Duration::new(200, 500_000_000));

        let no_etag = mk(true, None, 100, 200);
        assert_eq!(version_mtime_secs(&no_etag), 100);
        assert_eq!(version_time(&no_etag), UNIX_EPOCH + Duration::new(100, 500_000_000));

        let file = mk(false, Some([1; 16]), 100, 200);
        assert_eq!(version_mtime_secs(&file), 100);
        assert_eq!(version_time(&file), UNIX_EPOCH + Duration::new(100, 500_000_000));
    }

    #[test]
    fn version_mtime_property() {
        use proptest::prelude::*;
        proptest!(|(
            is_dir in any::<bool>(),
            has_etag in any::<bool>(),
            mtime in -10_000_000i64..=4_000_000_000i64,
            ctime in -10_000_000i64..=4_000_000_000i64,
            mtime_nsec in 0i64..=999_999_999i64,
        )| {
            let m = Meta {
                is_dir,
                is_file: !is_dir,
                size: 0,
                mtime,
                mtime_nsec,
                ctime,
                ino: 1,
                dev: 1,
                id: None,
                dir_etag: has_etag.then_some([7; 16]),
                sha1: None,
                favorite: false,
            };
            let expected_secs = if is_dir && has_etag { mtime.max(ctime) } else { mtime };
            prop_assert_eq!(version_mtime_secs(&m), expected_secs);
            let expected_nsec = if expected_secs == mtime { mtime_nsec } else { 0 };
            prop_assert_eq!(version_time(&m), unix_time(expected_secs, expected_nsec));
        });
    }
}

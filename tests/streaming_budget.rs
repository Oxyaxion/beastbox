//! Streaming memory-budget regression test (§0.4).
//!
//! Lives in `tests/` (not `src/` `--lib`) so `cargo mutants -- --lib` does not re-run it on every mutant.

use beastbox::fs::{Root, SafePath};
use std::io::Read;

fn rss_kib() -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
}

#[test]
fn directory_listing_and_file_read_stream_within_memory_budget() {
    let d = tempfile::tempdir().unwrap();
    let root = Root::open_dir(d.path()).unwrap();
    root.ensure_layout().unwrap();

    // Create 2,000 small files and one 12 MiB file directly on disk.
    for i in 0..2_000 {
        std::fs::write(d.path().join(format!("item-{i:04}.txt")), b"x").unwrap();
    }
    let big_name = SafePath::new("large.bin").unwrap();
    {
        let mut w = root.writer(&big_name).unwrap();
        let chunk = vec![0x5Au8; 64 * 1024];
        for _ in 0..192 {
            w.write(&chunk).unwrap();
        }
        w.commit(None, None, |_| true).unwrap();
    }

    let before = rss_kib().expect("ps -o rss= available on FreeBSD");

    // Stream the 2,000-entry folder without collecting all entries in memory.
    let mut count = 0usize;
    for entry in root.read_dir(None).unwrap() {
        let (_name, _meta) = entry.unwrap();
        count += 1;
    }
    assert_eq!(count, 2_001);

    // Stream the 12 MiB file in 64 KiB chunks.
    let (mut f, meta) = root.open_file(&big_name).unwrap();
    assert_eq!(meta.size, 12 * 1024 * 1024);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        total += n as u64;
    }
    assert_eq!(total, 12 * 1024 * 1024);

    let after = rss_kib().expect("ps -o rss= available on FreeBSD");
    let growth_kib = after.saturating_sub(before);
    assert!(
        growth_kib < 32 * 1024,
        "unexpected RSS growth during streaming: before={before} KiB, after={after} KiB (+{growth_kib} KiB)"
    );
}

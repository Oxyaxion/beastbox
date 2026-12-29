//! `SafePath`: the only path type accepted by `fs/` (§9). Built by validation, never by concatenation.

use unicode_normalization::UnicodeNormalization;

const MAX_PATH: usize = 4096;
const MAX_NAME: usize = 255;
pub const MAX_DEPTH: usize = 64;

/// Validated relative path, in NFC: non-empty components, no `.` or `..`, no NUL, no control character, no `\`,
/// first component different from the reserved names (`.beastbox-tmp`, `.trash`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafePath(String);

impl SafePath {
    pub fn new(raw: &str) -> crate::Result<Self> {
        Self::exact(raw.nfc().collect())
    }

    /// Same checks, without the NFC conversion: names exactly as on a disk Beastbox did not write (a snapshot of
    /// files put there over SSH, a restored backup), to **read** them. Never for a path written by the server.
    pub(super) fn exact(s: String) -> crate::Result<Self> {
        if s.is_empty() || s.len() > MAX_PATH {
            return Err(crate::Error::InvalidPath);
        }
        for (i, c) in s.split('/').enumerate() {
            let bad = i >= MAX_DEPTH
                || c.is_empty()
                || c == "."
                || c == ".."
                || c.len() > MAX_NAME
                || c.chars().any(|ch| ch.is_control() || ch == '\\')
                || (i == 0 && super::RESERVED.contains(&c));
            if bad {
                return Err(crate::Error::InvalidPath);
            }
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Number of path components (at least 1).
    pub fn depth(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'/').count() + 1
    }

    /// (optional parent folder, last component).
    pub fn split_parent(&self) -> (Option<SafePath>, &str) {
        match self.0.rsplit_once('/') {
            Some((p, n)) => (Some(Self(p.to_owned())), n),
            None => (None, &self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SafePath;

    #[test]
    fn rejects_hostile_paths() {
        for p in [
            "",
            "/",
            "/etc/passwd",
            "a/../b",
            "..",
            ".",
            "a//b",
            "a/",
            "a\0b",
            "a\\..\\b",
            ".trash",
            ".trash/x",
            ".beastbox-tmp/x",
            ".zfs",
            ".zfs/snapshot/daily-1",
            "a\nb",
            "%2e%2e/x/..",
        ] {
            assert!(SafePath::new(p).is_err(), "{p:?} accepted");
        }
        assert!(SafePath::new(&"a".repeat(256)).is_err());
        assert!(SafePath::new(&"a/".repeat(2100)).is_err());
        // Depth bound: 64 components accepted, 65 refused.
        let at = (0..64).map(|_| "a").collect::<Vec<_>>().join("/");
        let over = (0..65).map(|_| "a").collect::<Vec<_>>().join("/");
        assert_eq!(SafePath::new(&at).unwrap().depth(), 64);
        assert!(SafePath::new(&over).is_err());
    }

    #[test]
    fn accepts_and_normalizes() {
        // No URL decoding here: "%2e%2e" is a literal name (decoding happens once, upstream).
        assert_eq!(SafePath::new("%2e%2e").unwrap().as_str(), "%2e%2e");
        assert_eq!(SafePath::new("sub/.trash").unwrap().as_str(), "sub/.trash");
        // NFD -> NFC
        assert_eq!(SafePath::new("e\u{301}t\u{e9}").unwrap().as_str(), "\u{e9}t\u{e9}");
        let p = SafePath::new("a/b/c.txt").unwrap();
        let (parent, name) = p.split_parent();
        assert_eq!((parent.unwrap().as_str(), name), ("a/b", "c.txt"));
    }

    proptest::proptest! {
        #[test]
        fn safepath_invariants_hold(raw in ".{0,256}") {
            if let Ok(p) = SafePath::new(&raw) {
                proptest::prop_assert_eq!(SafePath::new(p.as_str()).ok(), Some(p.clone()));
                proptest::prop_assert!((1..=super::MAX_DEPTH).contains(&p.depth()));
                let parts: Vec<&str> = p.as_str().split('/').collect();
                proptest::prop_assert_eq!(parts.len(), p.depth());
                proptest::prop_assert!(!crate::fs::RESERVED.contains(&parts[0]));
                for seg in &parts {
                    proptest::prop_assert!(!seg.is_empty() && *seg != "." && *seg != "..");
                    proptest::prop_assert!(seg.len() <= 255);
                    proptest::prop_assert!(!seg.chars().any(|c| c == '\\' || c == '\0' || c.is_control()));
                }
                let (parent, name) = p.split_parent();
                let rebuilt = match parent {
                    Some(par) => format!("{}/{name}", par.as_str()),
                    None => name.to_owned(),
                };
                proptest::prop_assert_eq!(rebuilt, p.as_str());
            }
        }
    }
}

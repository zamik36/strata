use std::fs::{self, Metadata};
use std::path::Path;
use std::time::Duration;

use crate::{PARTS_SCHEMA_VERSION, is_put_temp};
use rusqlite::{OpenFlags, Statement};

use super::{
    CATALOG_FILE, Error, GENERATIONS_DIR, JOURNAL, SHM, WAL, check_catalog_version, check_kind,
    checked_root, invalid_data, lock_existing_store, open_existing_catalog, open_file,
    optional_file, require_dir, require_file, sync_dir, verify_generation,
    visit_catalog_generations,
};

/// Totals for eligible files in a dry run or files removed by a successful apply.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub candidates: u64,
    /// Sum of file lengths on disk, which may differ from filesystem space reclaimed.
    pub bytes: u64,
}

/// Checks a closed store and optionally removes unreachable internal files.
///
/// The existing writer lock covers validation and removal. The source must be
/// operator-controlled, with all concurrent access honoring the store lock.
/// Dry run leaves the generation directory untouched. SQLite read access can
/// use its normal WAL and SHM files. Apply syncs the generation directory per
/// the store's platform policy. An I/O error or interruption during apply can
/// leave a subset removed. A new run validates the store again before resuming.
pub fn gc(source: &Path, apply: bool) -> Result<GcReport, Error> {
    let source = checked_root(source)?;
    let _lock = lock_existing_store(&source)?;
    let generations = source.join(GENERATIONS_DIR);
    require_dir(&generations)?;
    let catalog_path = source.join(CATALOG_FILE);
    require_file(&catalog_path)?;
    for name in [WAL, SHM, JOURNAL] {
        optional_file(&source.join(name))?;
    }

    let mut catalog = open_existing_catalog(&catalog_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    catalog.busy_timeout(Duration::ZERO)?;
    let snapshot = catalog.transaction()?;
    let version = check_catalog_version(&snapshot)?;
    visit_catalog_generations(&snapshot, version, |generation| {
        let mut input = open_file(&generations.join(generation.file_name()))?;
        verify_generation(&generation, &mut input)
    })?;

    let mut reference = snapshot.prepare(if version >= PARTS_SCHEMA_VERSION {
        "SELECT EXISTS(SELECT 1 FROM objects WHERE generation = ?1)
             OR EXISTS(SELECT 1 FROM multipart_parts WHERE generation = ?1)"
    } else {
        "SELECT EXISTS(SELECT 1 FROM objects WHERE generation = ?1)"
    })?;
    let mut report = GcReport::default();
    visit_candidates(&generations, &mut reference, |_, len| {
        report.candidates = report
            .candidates
            .checked_add(1)
            .ok_or_else(|| invalid_data("GC candidate count overflow"))?;
        report.bytes = report
            .bytes
            .checked_add(len)
            .ok_or_else(|| invalid_data("GC candidate byte total overflow"))?;
        Ok(())
    })?;

    if apply {
        let swept = sweep(&generations, &mut reference, report.candidates);
        // Sync partial progress too, and sync an empty retry after interruption.
        let synced = sync_dir(&generations);
        swept?;
        synced?;
    }
    Ok(report)
}

fn sweep(dir: &Path, reference: &mut Statement<'_>, mut remaining: u64) -> Result<(), Error> {
    while remaining > 0 {
        let before = remaining;
        visit_candidates(dir, reference, |path, _| {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| invalid_data("GC inventory changed during apply"))?;
            fs::remove_file(path)?;
            Ok(())
        })?;
        // Directory iteration may skip entries when the directory is modified.
        if remaining == before {
            return Err(invalid_data("GC inventory changed during apply"));
        }
    }
    Ok(())
}

fn visit_candidates(
    dir: &Path,
    reference: &mut Statement<'_>,
    mut visit: impl FnMut(&Path, u64) -> Result<(), Error>,
) -> Result<(), Error> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(id) = generation_id(name) {
            if reference.query_row([id.as_slice()], |row| row.get::<_, bool>(0))? {
                continue;
            }
        } else if !is_put_temp(name) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        check_kind(&path, &metadata, Metadata::is_file, "regular file")?;
        visit(&path, metadata.len())?;
    }
    Ok(())
}

fn generation_id(name: &str) -> Option<[u8; 16]> {
    let hex = name.strip_suffix(".gen")?;
    if hex.len() != 32 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(u128::from_str_radix(hex, 16).ok()?.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn collects_overwritten_and_deleted_generations_and_interrupted_puts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = Store::open(root).unwrap();
        store.create_bucket("bucket").unwrap();
        store.put("bucket", "keep", &b"old"[..], None).unwrap();
        store.put("bucket", "delete", &b"gone"[..], None).unwrap();
        let generations = root.join(GENERATIONS_DIR);
        let orphan_bytes: u64 = fs::read_dir(&generations)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum();
        store.put("bucket", "keep", &b"new"[..], None).unwrap();
        store.delete("bucket", "delete").unwrap();
        drop(store);

        let temp = tempfile::Builder::new()
            .prefix(".put-")
            .tempfile_in(&generations)
            .unwrap()
            .into_temp_path()
            .keep()
            .unwrap();
        fs::write(&temp, b"partial").unwrap();
        for name in [
            "notes.txt",
            ".put-short",
            ".put-abcdef.bak",
            ".put-ab_cd1",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.gen",
        ] {
            fs::write(generations.join(name), b"keep").unwrap();
        }
        fs::create_dir(generations.join("unrelated")).unwrap();

        let expected = GcReport {
            candidates: 3,
            bytes: orphan_bytes + 7,
        };
        assert_eq!(gc(root, false).unwrap(), expected);
        assert_eq!(gc(root, false).unwrap(), expected);
        assert_eq!(gc(root, true).unwrap(), expected);
        assert!(!temp.exists());
        assert_eq!(fs::read_dir(&generations).unwrap().count(), 7);
        assert_eq!(gc(root, true).unwrap(), GcReport::default());
        assert_eq!(gc(root, false).unwrap(), GcReport::default());

        let store = Store::open(root).unwrap();
        let mut object = store.get("bucket", "keep").unwrap();
        let mut bytes = Vec::new();
        object.copy_range(0..3, &mut bytes).unwrap();
        assert_eq!(bytes, b"new");
    }

    #[test]
    fn requires_an_existing_unlocked_store() {
        let dir = tempfile::tempdir().unwrap();
        assert!(gc(dir.path(), true).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let _store = Store::open(dir.path()).unwrap();
        for apply in [false, true] {
            assert!(matches!(gc(dir.path(), apply), Err(Error::AlreadyOpen)));
        }
    }

    #[test]
    fn damaged_active_generation_or_schema_prevents_removal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = Store::open(root).unwrap();
        store.create_bucket("bucket").unwrap();
        store.put("bucket", "key", &b"active"[..], None).unwrap();
        drop(store);
        let generations = root.join(GENERATIONS_DIR);
        let active = fs::read_dir(&generations)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let original = fs::read(&active).unwrap();
        let orphan = generations.join(".put-Ab12Cd");
        fs::write(&orphan, b"partial").unwrap();

        fs::remove_file(&active).unwrap();
        assert!(gc(root, true).is_err());
        assert!(orphan.exists());
        fs::write(&active, b"corrupt").unwrap();
        assert!(gc(root, true).is_err());
        assert!(orphan.exists());
        fs::write(&active, original).unwrap();

        rusqlite::Connection::open(root.join(CATALOG_FILE))
            .unwrap()
            .execute_batch("CREATE TABLE multipart (id INTEGER PRIMARY KEY)")
            .unwrap();
        assert!(matches!(gc(root, true), Err(Error::IncompatibleCatalog)));
        assert!(orphan.exists());
    }

    #[test]
    fn unexpected_type_at_reserved_name_prevents_removal() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::open(dir.path()).unwrap());
        let generations = dir.path().join(GENERATIONS_DIR);
        let candidate = generations.join(".put-Ab12Cd");
        fs::write(&candidate, b"partial").unwrap();
        let reserved = generations.join("00000000000000000000000000000000.gen");
        fs::create_dir(&reserved).unwrap();
        assert!(gc(dir.path(), true).is_err());
        assert!(candidate.is_file());
        assert!(reserved.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn leaves_unrelated_links_and_rejects_reserved_links() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        drop(Store::open(dir.path()).unwrap());
        let generations = dir.path().join(GENERATIONS_DIR);
        let outside = dir.path().join("outside");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, generations.join("unrelated")).unwrap();
        assert_eq!(gc(dir.path(), true).unwrap(), GcReport::default());
        let reserved = generations.join(".put-Ab12Cd");
        symlink(&outside, &reserved).unwrap();
        assert!(gc(dir.path(), true).is_err());
        assert!(fs::symlink_metadata(reserved).unwrap().is_symlink());
        assert_eq!(fs::read(outside).unwrap(), b"outside");
    }
}

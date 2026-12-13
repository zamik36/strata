//! Offline snapshot export, restore and garbage collection for catalogs v1–v8.
//!
//! An input and the destination's parent are local, operator-controlled
//! directories. Keep the snapshot unchanged during restore. Store writers
//! and maintenance operations must respect `writer.lock`.
//!
//! # Snapshot versions
//!
//! A snapshot directory contains `catalog.sqlite3`, `generations/` and
//! `manifest`. The catalog is the checkpointed SQLite database. Generation
//! names and contents use the store's on-disk format. The binary manifest starts
//! with the ASCII bytes `STS` and the catalog version byte (1 through 8),
//! followed by the catalog's encoded byte length (u64 little-endian) and
//! 32-byte unkeyed BLAKE3 digest.
//! Each reachable generation has one record, in ascending byte order of its
//! 16-byte ID. A record is the ID followed by the encoded byte length and
//! BLAKE3 digest, in the same format as the catalog entry. The catalog defines
//! the number of records. The manifest contains no paths.
//! Export writes v8. When upgrading a private catalog copy it takes publication
//! times from generation mtimes for v1/v2 and preserves catalog times for v3.
//! Restore validates all supported
//! versions and publishes a v8 catalog without modifying the snapshot. V1 and v2
//! snapshots store no timestamp. Restore records the observable snapshot
//! generation mtimes, which may date from the old copy rather than the upload.
//! V3 and later timestamps are covered by the catalog digest and independent of
//! file mtimes. V4 added optional generation CRCs to the catalog. V5 adds empty
//! multipart sessions to the catalog without adding any generation records. V6
//! adds generation records for active multipart parts, ordered together with
//! the published object generations. V7 stores part boundaries and composite
//! ETags for completed objects in the catalog. V8 adds active part checksums
//! and validates completed multipart CRC32 against the stored part boundaries.
//!
//! # Publication
//!
//! Files and directories are prepared under a private sibling of the final
//! path. After validation and syncing the files and staging directories, one
//! same-filesystem, no-replace rename publishes the completed directory. The
//! destination is absent until that rename, including when interrupted during
//! copying. An interruption may leave the sibling staging directory behind.
//! After the rename we sync the parent, so an error at that point can leave a
//! complete destination. Directory sync follows the store's platform policy.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crc_fast::{CrcAlgorithm, Digest};
use rusqlite::{Connection, OpenFlags, config::DbConfig};
use strata_generation::Generation;
use tempfile::TempDir;

use crate::{
    ADD_CHECKSUM, ADD_CONTENT_ENCODING, ADD_LAST_MODIFIED, ADD_MULTIPART_LAYOUT, APPLICATION_ID,
    CATALOG_FILE, CHECKSUM_SCHEMA_VERSION, COMPLETE_SCHEMA_VERSION,
    CONTENT_ENCODING_SCHEMA_VERSION, Error, GENERATIONS_DIR, GenerationId,
    LAST_MODIFIED_SCHEMA_VERSION, LEGACY_SCHEMA_VERSION, LOCK_FILE,
    MULTIPART_CHECKSUM_SCHEMA_VERSION, MULTIPART_SCHEMA_VERSION, ObjectChecksum,
    PARTS_SCHEMA_VERSION, SCHEMA_VERSION, catalog_checksum, catalog_content_encoding,
    catalog_last_modified, generation_file_name, multipart, object_etag, space::SpaceBudget,
    sync_dir,
};

mod gc;
pub use gc::{GcReport, gc};

const MANIFEST: &str = "manifest";
const LEGACY_MAGIC: [u8; 4] = *b"STS\x01";
const CONTENT_ENCODING_MAGIC: [u8; 4] = *b"STS\x02";
const LAST_MODIFIED_MAGIC: [u8; 4] = *b"STS\x03";
const CHECKSUM_MAGIC: [u8; 4] = *b"STS\x04";
const MULTIPART_MAGIC: [u8; 4] = *b"STS\x05";
const PARTS_MAGIC: [u8; 4] = *b"STS\x06";
const COMPLETE_MAGIC: [u8; 4] = *b"STS\x07";
const MAGIC: [u8; 4] = *b"STS\x08";
const WAL: &str = "catalog.sqlite3-wal";
const SHM: &str = "catalog.sqlite3-shm";
const JOURNAL: &str = "catalog.sqlite3-journal";

/// Exports a closed store to a new snapshot directory, with the source writer
/// lock held until publication. SQLite checkpoints the source catalog in place.
///
/// Staging uses the free-space reserve of the destination filesystem. On Linux
/// this accounts for blocks and available inodes. On Windows it uses the
/// destination volume's available bytes and allocation granularity. A separate
/// destination volume can accept the export even when the source has reached
/// its reserve, provided the source checkpoint succeeds.
pub fn export(source: &Path, new_dest: &Path) -> Result<(), Error> {
    let source = checked_root(source)?;
    let _lock = lock_existing_store(&source)?;

    let input_generations = source.join(GENERATIONS_DIR);
    require_dir(&input_generations)?;
    let dest = resolve_destination(&source, new_dest)?;
    let version = checkpoint(&source)?;

    let budget = SpaceBudget::new();
    let stage = stage_destination(&dest, Some(&budget))?;
    let root = stage.path();
    let catalog_path = root.join(CATALOG_FILE);
    let catalog_digest = copy_file(
        open_file(&source.join(CATALOG_FILE))?,
        &catalog_path,
        None,
        Some(&budget),
    )?;
    let catalog_digest = if version < SCHEMA_VERSION {
        upgrade_staged_catalog(&catalog_path, &input_generations, version, Some(&budget))?;
        let file = open_file(&catalog_path)?;
        let len = file.metadata()?.len();
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(file)?;
        FileDigest {
            len,
            hash: *hasher.finalize().as_bytes(),
        }
    } else {
        catalog_digest
    };
    write_staged_file(&root.join(MANIFEST), Some(&budget), |file| {
        let mut manifest = BufWriter::new(file);
        manifest.write_all(&MAGIC)?;
        catalog_digest.write(&mut manifest)?;

        let output_generations = root.join(GENERATIONS_DIR);
        budget.with_metadata(root, || fs::create_dir(&output_generations))?;
        // SQLite can create WAL/SHM sidecars while reading the staging catalog.
        budget.with_metadata(root, || Ok(()))?;
        visit_catalog(&catalog_path, SCHEMA_VERSION, |generation| {
            let name = generation.file_name();
            let digest = copy_generation(
                &generation,
                &input_generations.join(&name),
                &output_generations.join(&name),
                None,
                Some(&budget),
            )?;
            manifest.write_all(&generation.id)?;
            digest.write(&mut manifest)?;
            Ok(())
        })?;
        manifest.flush()?;
        Ok(())
    })?;
    publish(stage, &dest, Some(&budget))
}

fn lock_existing_store(root: &Path) -> Result<crate::WriterLock, Error> {
    let path = root.join(LOCK_FILE);
    require_file(&path)?;
    let lock = OpenOptions::new().read(true).write(true).open(path)?;
    crate::WriterLock::acquire(lock)
}

/// Verifies a snapshot and publishes a new, directly openable store directory.
pub fn restore(snapshot: &Path, new_dest: &Path) -> Result<(), Error> {
    let snapshot = checked_root(snapshot)?;
    for entry in fs::read_dir(&snapshot)? {
        let entry = entry?;
        if !matches!(
            entry.file_name().to_str(),
            Some(CATALOG_FILE | GENERATIONS_DIR | MANIFEST)
        ) {
            return Err(invalid_data("unexpected file in snapshot directory"));
        }
    }
    let input_generations = snapshot.join(GENERATIONS_DIR);
    require_dir(&input_generations)?;
    let mut manifest = BufReader::new(open_file(&snapshot.join(MANIFEST))?);
    let version = match read_array(&mut manifest)? {
        LEGACY_MAGIC => LEGACY_SCHEMA_VERSION,
        CONTENT_ENCODING_MAGIC => CONTENT_ENCODING_SCHEMA_VERSION,
        LAST_MODIFIED_MAGIC => LAST_MODIFIED_SCHEMA_VERSION,
        CHECKSUM_MAGIC => CHECKSUM_SCHEMA_VERSION,
        MULTIPART_MAGIC => MULTIPART_SCHEMA_VERSION,
        PARTS_MAGIC => PARTS_SCHEMA_VERSION,
        COMPLETE_MAGIC => COMPLETE_SCHEMA_VERSION,
        MAGIC => MULTIPART_CHECKSUM_SCHEMA_VERSION,
        _ => return Err(invalid_data("unsupported snapshot manifest format")),
    };

    let dest = resolve_destination(&snapshot, new_dest)?;
    let stage = stage_destination(&dest, None)?;
    let catalog_path = stage.path().join(CATALOG_FILE);
    copy_file(
        open_file(&snapshot.join(CATALOG_FILE))?,
        &catalog_path,
        Some(FileDigest::read(&mut manifest)?),
        None,
    )?;

    let output_generations = stage.path().join(GENERATIONS_DIR);
    fs::create_dir(&output_generations)?;
    let mut remaining = visit_catalog(&catalog_path, version, |generation| {
        if read_array(&mut manifest)? != generation.id {
            return Err(invalid_data("manifest generation ID differs from catalog"));
        }
        let name = generation.file_name();
        copy_generation(
            &generation,
            &input_generations.join(&name),
            &output_generations.join(&name),
            Some(FileDigest::read(&mut manifest)?),
            None,
        )?;
        Ok(())
    })?;
    if manifest.read(&mut [0])? != 0 {
        return Err(invalid_data("trailing bytes in snapshot manifest"));
    }
    for entry in fs::read_dir(&input_generations)? {
        let name = entry?.file_name();
        let id = name.to_str().and_then(|name| name.strip_suffix(".gen"));
        if !id.is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err(invalid_data("invalid snapshot generation filename"));
        }
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid_data("unreferenced snapshot generation"))?;
    }
    if remaining != 0 {
        return Err(invalid_data("missing snapshot generations"));
    }

    if version < SCHEMA_VERSION {
        upgrade_staged_catalog(&catalog_path, &input_generations, version, None)?;
    } else {
        let catalog = open_existing_catalog(&catalog_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        finish_staged_catalog(&catalog_path, catalog)?;
    }
    File::create_new(stage.path().join(LOCK_FILE))?.sync_all()?;
    publish(stage, &dest, None)
}

fn checkpoint(root: &Path) -> Result<i32, Error> {
    let path = root.join(CATALOG_FILE);
    require_file(&path)?;
    for name in [WAL, SHM, JOURNAL] {
        optional_file(&root.join(name))?;
    }
    let catalog = open_existing_catalog(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    catalog.busy_timeout(Duration::ZERO)?;
    catalog.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let version = check_catalog_version(&catalog)?;
    catalog.pragma_update(None, "synchronous", "FULL")?;
    let checkpoint: (i32, i32, i32) =
        catalog.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    match checkpoint {
        (0, 0, 0) => require_empty_wal(root)?,
        (1, _, _) => {
            return Err(
                io::Error::new(io::ErrorKind::WouldBlock, "SQLite checkpoint is busy").into(),
            );
        }
        _ => return Err(invalid_data("SQLite WAL checkpoint did not complete")),
    }
    catalog.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
    catalog.close().map_err(|(_, error)| error)?;
    Ok(version)
}

fn require_empty_wal(root: &Path) -> Result<(), Error> {
    if optional_file(&root.join(WAL))?.is_some_and(|metadata| metadata.len() != 0) {
        return Err(invalid_data("SQLite WAL is not empty after checkpoint"));
    }
    Ok(())
}

fn open_existing_catalog(path: &Path, flags: OpenFlags) -> Result<Connection, Error> {
    let catalog = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    catalog.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    Ok(catalog)
}

fn check_catalog_version(catalog: &Connection) -> Result<i32, Error> {
    let id: i32 = catalog.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = catalog.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if id != APPLICATION_ID || !(LEGACY_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&version) {
        return Err(Error::IncompatibleCatalog);
    }
    Ok(version)
}

pub(super) fn check_catalog_schema(catalog: &Connection, version: i32) -> Result<(), Error> {
    // Generate the reference from the same SQL as Store::open. Ignore ASCII
    // whitespace differences, including line endings in different checkouts.
    const SCHEMA: &str = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name";
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(include_str!("schema.sql"))?;
    if version >= CONTENT_ENCODING_SCHEMA_VERSION {
        reference.execute(ADD_CONTENT_ENCODING, [])?;
    }
    if version >= LAST_MODIFIED_SCHEMA_VERSION {
        reference.execute(ADD_LAST_MODIFIED, [])?;
    }
    if version >= CHECKSUM_SCHEMA_VERSION {
        reference.execute(ADD_CHECKSUM, [])?;
    }
    if version >= MULTIPART_SCHEMA_VERSION {
        reference.execute_batch(multipart::SCHEMA)?;
    }
    if version >= PARTS_SCHEMA_VERSION {
        reference.execute_batch(multipart::PARTS_SCHEMA)?;
    }
    if version >= COMPLETE_SCHEMA_VERSION {
        reference.execute(ADD_MULTIPART_LAYOUT, [])?;
    }
    if version >= MULTIPART_CHECKSUM_SCHEMA_VERSION {
        reference.execute_batch(multipart::CHECKSUM_SCHEMA)?;
    }
    let mut expected = reference.prepare(SCHEMA)?;
    let mut actual = catalog.prepare(SCHEMA)?;
    let mut expected = expected.query([])?;
    let mut actual = actual.query([])?;
    while let Some(expected) = expected.next()? {
        let Some(actual) = actual.next()? else {
            return Err(Error::IncompatibleCatalog);
        };
        for column in 0..3 {
            if expected.get_ref(column)? != actual.get_ref(column)? {
                return Err(Error::IncompatibleCatalog);
            }
        }
        let expected_sql = catalog_text(expected, 3)?;
        let actual_sql = catalog_text(actual, 3)?;
        let matches = match (expected_sql, actual_sql) {
            (None, None) => true,
            (Some(expected), Some(actual)) => expected
                .split_ascii_whitespace()
                .eq(actual.split_ascii_whitespace()),
            _ => false,
        };
        if !matches {
            return Err(Error::IncompatibleCatalog);
        }
    }
    if actual.next()?.is_some() {
        return Err(Error::IncompatibleCatalog);
    }
    // V7 only wrote CRCs for ordinary PUTs. Promoting a CRC32 on a multipart
    // row would silently change its meaning from full-object to composite.
    if version == COMPLETE_SCHEMA_VERSION
        && catalog.query_row(
            "SELECT EXISTS(SELECT 1 FROM objects
             WHERE multipart_layout IS NOT NULL AND checksum IS NOT NULL)",
            [],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(Error::IncompatibleCatalog);
    }
    Ok(())
}

struct CatalogGeneration<'a> {
    id: GenerationId,
    is_part: bool,
    len: u64,
    etag: [u8; 16],
    checksum: Option<ObjectChecksum>,
    composite_crc32: bool,
    multipart_layout: Option<&'a [u8]>,
}

impl CatalogGeneration<'_> {
    fn file_name(&self) -> String {
        generation_file_name(self.id)
    }
}

fn upgrade_staged_catalog(
    path: &Path,
    input_generations: &Path,
    version: i32,
    budget: Option<&SpaceBudget>,
) -> Result<(), Error> {
    let root = path.parent().expect("catalog in staging directory");
    // The checkpointed copy may open an empty WAL during the mode switch.
    // Exclusive locking uses a heap WAL index, and MEMORY keeps the header
    // change's rollback journal off disk.
    staging_metadata(root, budget, || Ok(()))?;
    let mut catalog = open_existing_catalog(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    catalog.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    let mode: String =
        catalog.pragma_update_and_check(None, "journal_mode", "MEMORY", |r| r.get(0))?;
    if mode != "memory" {
        return Err(invalid_data("could not leave WAL mode in staging catalog"));
    }
    if check_catalog_version(&catalog)? != version {
        return Err(Error::IncompatibleCatalog);
    }
    check_catalog_schema(&catalog, version)?;
    catalog.pragma_update(None, "temp_store", "MEMORY")?;
    catalog.pragma_update(None, "synchronous", "FULL")?;
    // A failed migration discards the entire private directory. Turn off
    // journaling so the only file that can grow is the page-limited catalog.
    let mode: String =
        catalog.pragma_update_and_check(None, "journal_mode", "OFF", |r| r.get(0))?;
    if mode != "off" {
        return Err(invalid_data(
            "could not disable journaling in staging catalog",
        ));
    }
    if let Some(budget) = budget {
        let growth = budget.file_growth_limit(root)?;
        let page_size: u64 = catalog.pragma_query_value(None, "page_size", |r| r.get(0))?;
        let pages: u64 = catalog.pragma_query_value(None, "page_count", |r| r.get(0))?;
        let limit = pages
            .saturating_add(growth / page_size)
            .min(u64::from(u32::MAX - 1));
        let actual: u64 =
            catalog.pragma_update_and_check(None, "max_page_count", limit, |r| r.get(0))?;
        if actual > limit {
            return Err(invalid_data("could not limit staging catalog page count"));
        }
    }
    let transaction = catalog.transaction()?;
    crate::upgrade_catalog(&transaction, version, Some(input_generations))?;
    transaction.commit()?;
    finish_staged_catalog(path, catalog)
}

fn finish_staged_catalog(path: &Path, catalog: Connection) -> Result<(), Error> {
    // Offline export can run immediately after restore, before Store::open.
    // Its checkpoint requires the catalog header to advertise WAL mode.
    let mode: String =
        catalog.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    if mode != "wal" {
        return Err(invalid_data(
            "could not restore WAL mode in staging catalog",
        ));
    }
    catalog.close().map_err(|(_, error)| error)?;
    clear_catalog_sidecars(path)?;
    OpenOptions::new().write(true).open(path)?.sync_all()?;
    Ok(())
}

// Read the actual checkpointed image from the private staging directory.
// Opening a WAL-mode database read-only may still create empty WAL/SHM files.
fn visit_catalog(
    path: &Path,
    version: i32,
    visit: impl FnMut(CatalogGeneration<'_>) -> Result<(), Error>,
) -> Result<u64, Error> {
    let catalog = open_existing_catalog(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    if check_catalog_version(&catalog)? != version {
        return Err(invalid_data(
            "snapshot manifest version differs from catalog",
        ));
    }
    let count = visit_catalog_generations(&catalog, version, visit)?;
    catalog.close().map_err(|(_, error)| error)?;
    clear_catalog_sidecars(path)?;
    Ok(count)
}

fn clear_catalog_sidecars(path: &Path) -> Result<(), Error> {
    let root = path.parent().expect("catalog in staging directory");
    require_empty_wal(root)?;
    for name in [WAL, SHM] {
        if optional_file(&root.join(name))?.is_some() {
            fs::remove_file(root.join(name))?;
        }
    }
    Ok(())
}

fn visit_catalog_generations(
    catalog: &Connection,
    version: i32,
    mut visit: impl FnMut(CatalogGeneration<'_>) -> Result<(), Error>,
) -> Result<u64, Error> {
    check_catalog_schema(catalog, version)?;
    let integrity: String =
        catalog.query_row("PRAGMA main.integrity_check(1)", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(invalid_data(format!(
            "SQLite integrity check failed: {integrity}"
        )));
    }
    if version >= MULTIPART_SCHEMA_VERSION {
        multipart::check_catalog_uploads(catalog)?;
    }
    if version >= PARTS_SCHEMA_VERSION {
        multipart::check_catalog_parts(catalog)?;
    }
    if version >= MULTIPART_CHECKSUM_SCHEMA_VERSION {
        multipart::check_catalog_checksums(catalog)?;
    }
    if catalog
        .prepare("PRAGMA main.foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return Err(invalid_data("catalog contains an invalid foreign key"));
    }
    let mut count = 0;
    {
        let mut buckets = catalog.prepare("SELECT name FROM buckets")?;
        let mut buckets = buckets.query([])?;
        while let Some(row) = buckets.next()? {
            check_utf8(row.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?;
        }

        // Both generation columns have unique indexes, so SQLite can merge
        // the object and part scans in manifest order without sorting the catalog.
        let mut generations = catalog.prepare(match version {
            LEGACY_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, NULL, NULL, NULL, NULL FROM objects ORDER BY generation",
            CONTENT_ENCODING_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, content_encoding, NULL, NULL, NULL FROM objects ORDER BY generation",
            LAST_MODIFIED_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, content_encoding, last_modified, NULL, NULL FROM objects ORDER BY generation",
            PARTS_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, content_encoding, last_modified, checksum, NULL FROM objects
                 UNION ALL
                 SELECT NULL, NULL, generation, len, etag, NULL, last_modified, NULL, NULL FROM multipart_parts
                 ORDER BY generation",
            COMPLETE_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, content_encoding, last_modified, checksum, multipart_layout FROM objects
                 UNION ALL
                 SELECT NULL, NULL, generation, len, etag, NULL, last_modified, NULL, NULL FROM multipart_parts
                 ORDER BY generation",
            MULTIPART_CHECKSUM_SCHEMA_VERSION =>
                "SELECT key, content_type, generation, len, etag, content_encoding, last_modified, checksum, multipart_layout FROM objects
                 UNION ALL
                 SELECT NULL, NULL, generation, len, etag, NULL, last_modified, checksum, NULL FROM multipart_parts
                 ORDER BY generation",
            _ =>
                "SELECT key, content_type, generation, len, etag, content_encoding, last_modified, checksum, NULL FROM objects ORDER BY generation",
        })?;
        let mut generations = generations.query([])?;
        while let Some(row) = generations.next()? {
            // The part catalog has already been checked above. A NULL key
            // identifies a part, because object keys are NOT NULL.
            let key = row.get_ref(0)?;
            let is_part = key == rusqlite::types::ValueRef::Null;
            if !is_part {
                check_utf8(key.as_blob().map_err(rusqlite::Error::from)?)?;
                catalog_text(row, 1)?;
                catalog_content_encoding(row, 5)?;
                if version >= LAST_MODIFIED_SCHEMA_VERSION {
                    catalog_last_modified(row, 6)?;
                }
            }
            let len = row.get::<_, i64>(3)?;
            if !(0..=strata_generation::MAX_OBJECT_LEN as i64).contains(&len) {
                return Err(invalid_data(
                    "catalog contains an invalid generation length",
                ));
            }
            let etag = row.get(4)?;
            let multipart_layout = row
                .get_ref(8)?
                .as_blob_or_null()
                .map_err(rusqlite::Error::from)?;
            if multipart_layout.is_some() {
                object_etag(etag, multipart_layout, len as u64)?;
            }
            visit(CatalogGeneration {
                id: row.get(2)?,
                is_part,
                len: len as u64,
                etag,
                checksum: catalog_checksum(row, 7)?,
                composite_crc32: version >= MULTIPART_CHECKSUM_SCHEMA_VERSION
                    && multipart_layout.is_some(),
                multipart_layout,
            })?;
            count += 1;
        }
    }
    Ok(count)
}

fn check_utf8(bytes: &[u8]) -> Result<(), Error> {
    std::str::from_utf8(bytes).map_err(|_| invalid_data("invalid UTF-8 in catalog metadata"))?;
    Ok(())
}

fn catalog_text<'a>(row: &'a rusqlite::Row<'_>, column: usize) -> Result<Option<&'a str>, Error> {
    Ok(row
        .get_ref(column)?
        .as_str_or_null()
        .map_err(rusqlite::Error::from)?)
}

fn copy_generation(
    object: &CatalogGeneration<'_>,
    source: &Path,
    dest: &Path,
    expected: Option<FileDigest>,
    budget: Option<&SpaceBudget>,
) -> Result<FileDigest, Error> {
    let mut input = open_file(source)?;
    verify_generation(object, &mut input)?;
    input.rewind()?;
    copy_file(input, dest, expected, budget)
}

fn verify_generation(object: &CatalogGeneration<'_>, input: &mut File) -> Result<(), Error> {
    let mut generation = Generation::open(input)?;
    // Only objects migrated from older stores can predate sealed IDs.
    if generation
        .id()
        .map_or(object.is_part || object.multipart_layout.is_some(), |id| {
            id != object.id
        })
    {
        return Err(invalid_data("generation ID differs from catalog"));
    }
    if generation.len() != object.len {
        return Err(invalid_data("generation length differs from catalog"));
    }
    let (composite_crc32, full_crc) = match object.checksum {
        Some(ObjectChecksum::Crc32(bytes)) if object.composite_crc32 => {
            (Some(u32::from_be_bytes(bytes)), None)
        }
        checksum => (None, checksum),
    };
    let crc = full_crc.map(|checksum| match checksum {
        ObjectChecksum::Crc32(bytes) => (
            Digest::new(CrcAlgorithm::Crc32IsoHdlc),
            u64::from(u32::from_be_bytes(bytes)),
        ),
        ObjectChecksum::Crc64Nvme(bytes) => (
            Digest::new(CrcAlgorithm::Crc64Nvme),
            u64::from_be_bytes(bytes),
        ),
    });
    let mut digest = GenerationDigest {
        etag: md5::Context::new(),
        crc,
        multipart: object
            .multipart_layout
            .map(|layout| MultipartDigest::new(layout, composite_crc32)),
    };
    generation.copy_range(0..object.len, &mut digest)?;
    if digest.etag.finalize().0 != object.etag {
        return Err(invalid_data("generation ETag differs from catalog"));
    }
    if let Some(multipart) = digest.multipart {
        multipart.verify()?;
    }
    if digest
        .crc
        .is_some_and(|(crc, expected)| crc.finalize() != expected)
    {
        return Err(invalid_data("generation CRC differs from catalog"));
    }
    Ok(())
}

struct GenerationDigest<'a> {
    etag: md5::Context,
    crc: Option<(Digest, u64)>,
    multipart: Option<MultipartDigest<'a>>,
}

impl Write for GenerationDigest<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.etag.consume(data);
        if let Some((crc, _)) = &mut self.crc {
            crc.update(data);
        }
        if let Some(multipart) = &mut self.multipart {
            multipart.update(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct MultipartDigest<'a> {
    expected: &'a [u8; 16],
    lengths: std::slice::Iter<'a, [u8; 4]>,
    remaining: Option<usize>,
    part: md5::Context,
    composite: md5::Context,
    crc32: Option<MultipartCrc32>,
}

struct MultipartCrc32 {
    part: Digest,
    composite: Digest,
    expected: u32,
}

impl<'a> MultipartDigest<'a> {
    fn new(layout: &'a [u8], crc32: Option<u32>) -> Self {
        // The catalog scan validates the size, each part length and the sum.
        let (expected, lengths) = layout
            .split_first_chunk()
            .expect("validated multipart layout");
        let mut digest = Self {
            expected,
            lengths: lengths.as_chunks::<4>().0.iter(),
            remaining: None,
            part: md5::Context::new(),
            composite: md5::Context::new(),
            crc32: crc32.map(|expected| MultipartCrc32 {
                part: Digest::new(CrcAlgorithm::Crc32IsoHdlc),
                composite: Digest::new(CrcAlgorithm::Crc32IsoHdlc),
                expected,
            }),
        };
        digest.advance();
        digest
    }

    fn advance(&mut self) {
        self.remaining = self
            .lengths
            .next()
            .map(|length| u32::from_le_bytes(*length) as usize);
    }

    fn update(&mut self, mut data: &[u8]) {
        while let Some(remaining) = self.remaining {
            if remaining > data.len() {
                self.part.consume(data);
                if let Some(crc32) = &mut self.crc32 {
                    crc32.part.update(data);
                }
                self.remaining = Some(remaining - data.len());
                break;
            }
            let (part, rest) = data.split_at(remaining);
            self.part.consume(part);
            self.composite
                .consume(std::mem::take(&mut self.part).finalize().0);
            if let Some(crc32) = &mut self.crc32 {
                crc32.part.update(part);
                let part = (crc32.part.finalize_reset() as u32).to_be_bytes();
                crc32.composite.update(&part);
            }
            self.advance();
            data = rest;
        }
    }

    fn verify(mut self) -> Result<(), Error> {
        // The copy of a zero-length generation never invokes Write::write.
        self.update(&[]);
        if self.remaining.is_some() || self.composite.finalize().0 != *self.expected {
            return Err(invalid_data(
                "generation multipart ETag differs from catalog",
            ));
        }
        if self
            .crc32
            .is_some_and(|crc32| crc32.composite.finalize() != u64::from(crc32.expected))
        {
            return Err(invalid_data("generation CRC differs from catalog"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileDigest {
    len: u64,
    hash: [u8; blake3::OUT_LEN],
}

impl FileDigest {
    fn read(input: &mut impl Read) -> io::Result<Self> {
        let len = u64::from_le_bytes(read_array(input)?);
        let hash = read_array(input)?;
        Ok(Self { len, hash })
    }

    fn write(self, output: &mut impl Write) -> io::Result<()> {
        output.write_all(&self.len.to_le_bytes())?;
        output.write_all(&self.hash)
    }
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn copy_file(
    mut input: File,
    dest: &Path,
    expected: Option<FileDigest>,
    budget: Option<&SpaceBudget>,
) -> Result<FileDigest, Error> {
    let len = input.metadata()?.len();
    if expected.is_some_and(|digest| digest.len != len) {
        return Err(invalid_data(format!(
            "snapshot size mismatch for {}",
            dest.display()
        )));
    }
    write_staged_file(dest, budget, |output| {
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0; 64 * 1024];
        let mut remaining = len;
        while remaining != 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            input.read_exact(&mut buffer[..chunk])?;
            output.write_all(&buffer[..chunk])?;
            hasher.update(&buffer[..chunk]);
            remaining -= chunk as u64;
        }
        if input.read(&mut [0])? != 0 {
            return Err(invalid_data("input grew while copying the snapshot"));
        }
        let digest = FileDigest {
            len,
            hash: *hasher.finalize().as_bytes(),
        };
        if expected.is_some_and(|expected| expected != digest) {
            return Err(invalid_data(format!(
                "snapshot hash mismatch for {}",
                dest.display()
            )));
        }
        Ok(digest)
    })
}

fn write_staged_file<T>(
    path: &Path,
    budget: Option<&SpaceBudget>,
    write: impl FnOnce(&mut dyn Write) -> Result<T, Error>,
) -> Result<T, Error> {
    let dir = path.parent().expect("staging file has a parent");
    let mut file = staging_metadata(dir, budget, || File::create_new(path))?;
    let result = match budget {
        Some(budget) => write(&mut budget.writer(dir, &mut file))?,
        None => write(&mut file)?,
    };
    file.sync_all()?;
    Ok(result)
}

fn checked_root(path: &Path) -> io::Result<PathBuf> {
    // Strip a trailing separator or dot before checking for links.
    let path: PathBuf = path.components().collect();
    require_dir(&path)?;
    path.canonicalize()
}

fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_symlink()
    }
}

pub(super) fn require_dir(path: &Path) -> io::Result<()> {
    check_kind(
        path,
        &fs::symlink_metadata(path)?,
        Metadata::is_dir,
        "directory",
    )
}

fn require_file(path: &Path) -> io::Result<()> {
    regular_file_metadata(path).map(|_| ())
}

pub(super) fn regular_file_metadata(path: &Path) -> io::Result<Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    check_kind(path, &metadata, Metadata::is_file, "regular file")?;
    Ok(metadata)
}

fn optional_file(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            check_kind(path, &metadata, Metadata::is_file, "regular file")?;
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_kind(
    path: &Path,
    metadata: &Metadata,
    is_expected: impl FnOnce(&Metadata) -> bool,
    kind: &str,
) -> io::Result<()> {
    if is_link(metadata) || !is_expected(metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected a {kind} at {}", path.display()),
        ));
    }
    Ok(())
}

fn open_file(path: &Path) -> io::Result<File> {
    require_file(path)?;
    File::open(path)
}

fn resolve_destination(source: &Path, dest: &Path) -> io::Result<PathBuf> {
    let name = dest.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination must name a new directory",
        )
    })?;
    let parent = dest.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new(".")).canonicalize()?;
    if parent.starts_with(source) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination is inside the input directory",
        ));
    }
    let dest = parent.join(name);
    match fs::symlink_metadata(&dest) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(dest)
}

fn stage_destination(dest: &Path, budget: Option<&SpaceBudget>) -> io::Result<TempDir> {
    let parent = dest.parent().expect("destination has a parent");
    let name = dest.file_name().expect("destination has a name");
    // Use a prefix that cannot produce the requested destination name.
    let prefix = if name.as_encoded_bytes().starts_with(b".") {
        "strata-stage-"
    } else {
        ".strata-stage-"
    };
    staging_metadata(parent, budget, || {
        tempfile::Builder::new().prefix(prefix).tempdir_in(parent)
    })
}

fn staging_metadata<T>(
    dir: &Path,
    budget: Option<&SpaceBudget>,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    match budget {
        Some(budget) => budget.with_metadata(dir, operation),
        None => operation(),
    }
}

fn publish(mut stage: TempDir, dest: &Path, budget: Option<&SpaceBudget>) -> Result<(), Error> {
    sync_dir(&stage.path().join(GENERATIONS_DIR))?;
    sync_dir(stage.path())?;
    let parent = dest.parent().expect("destination has a parent");
    staging_metadata(parent, budget, || rename_no_replace(stage.path(), dest))?;
    stage.disable_cleanup(true);
    sync_dir(parent)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    Ok(renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)?)
}

#[cfg(windows)]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    // TempPath uses MoveFileExW without MOVEFILE_REPLACE_EXISTING on Windows.
    // TempDir remains responsible for cleanup if the move fails.
    let mut path = tempfile::TempPath::try_from_path(from)?;
    path.disable_cleanup(true);
    path.persist_noclobber(to).map_err(|error| error.error)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_no_replace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace directory rename is unavailable",
    ))
}

fn invalid_data(message: impl Into<String>) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}

#[cfg(test)]
mod tests;

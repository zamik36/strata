//! Persistent object storage for Strata on a local filesystem.
//!
//! # Disk format and durability
//!
//! The root contains a permanent `writer.lock`, the SQLite database
//! `catalog.sqlite3` (including its SQLite-managed sidecars), and a
//! `generations/` directory. Do not remove or replace the lock file while
//! accessing the store. Only one open store may hold the exclusive OS lock.
//!
//! Catalog version 1 has SQLite application ID `0x53545241` and user version
//! `1`. Its schema is in `schema.sql`. Bucket names and object keys are exact
//! UTF-8 bytes stored as BLOBs. Each object row refers to a 16-byte
//! generation ID. The lowercase hex ID followed by `.gen` is the basename of
//! a [strata-generation] file. The ETag column stores the raw 16-byte MD5 of
//! the plaintext. The generation format limits each object to 4 GiB. Opening
//! rejects unknown catalog IDs or schema versions, and GET rejects unsupported
//! generation headers or indexes.
//!
//! PUT creates a fresh file exclusively, streams the generation, synchronizes
//! the file and its directory, and commits the catalog reference in SQLite
//! WAL mode with synchronous=FULL. The reference is what makes the file visible
//! to GET. DELETE commits the removal of the reference. Replaced, deleted and
//! unpublished files stay on disk for offline collection. A failed PUT before
//! the catalog statement leaves the old reference intact. A failure during
//! commit or loss of the response can leave the request outcome unknown.
//! Subsequent GET calls observe the current catalog reference.
//!
//! Linux uses directory fsync and requires a local filesystem and storage that
//! honor these sync operations. Windows is for development: file sync and
//! SQLite FULL are used, while directory sync is skipped. Power-loss
//! durability is unverified on target storage. The root is an operator-owned
//! directory, and concurrent access must use the store lock.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, params};
use strata_generation::{Generation, write_sealed_generation};

pub mod listing;
pub mod maintenance;
mod space;

const APPLICATION_ID: i32 = 0x5354_5241;
const SCHEMA_VERSION: i32 = 1;
const CATALOG_FILE: &str = "catalog.sqlite3";
const LOCK_FILE: &str = "writer.lock";
const GENERATIONS_DIR: &str = "generations";

type GenerationId = [u8; 16];

// Only the unit-test binary can interrupt a mutation at these boundaries.
macro_rules! storage_boundary {
    ($point:literal) => {
        #[cfg(test)]
        tests::at_boundary($point)?;
    };
}

/// Errors from the catalog, generation files, or named objects.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    NoSuchBucket,
    NoSuchKey,
    BucketAlreadyExists,
    AlreadyOpen,
    IncompatibleCatalog,
    Io(io::Error),
    Sqlite(rusqlite::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchBucket => f.write_str("bucket does not exist"),
            Self::NoSuchKey => f.write_str("object key does not exist"),
            Self::BucketAlreadyExists => f.write_str("bucket already exists"),
            Self::AlreadyOpen => f.write_str("store writer lock is held"),
            Self::IncompatibleCatalog => f.write_str("unsupported store catalog format"),
            Self::Io(error) => write!(f, "store I/O: {error}"),
            Self::Sqlite(error) => write!(f, "store catalog: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Sqlite(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

/// Metadata of a single immutable generation.
#[derive(Clone, Debug)]
pub struct ObjectMeta {
    pub len: u64,
    /// Lowercase MD5 hex without quotes.
    pub etag: String,
    pub content_type: Option<String>,
}

/// An open generation, independent of subsequent PUT or DELETE calls.
pub struct ObjectReader {
    pub meta: ObjectMeta,
    generation: Generation<File>,
}

impl fmt::Debug for ObjectReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectReader")
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

impl ObjectReader {
    /// Copies the given half-open plaintext byte range.
    ///
    /// An invalid range returns an error. On read or write failure, the
    /// output may already contain part of the range.
    pub fn copy_range(&mut self, range: Range<u64>, out: impl Write) -> Result<(), Error> {
        Ok(self.generation.copy_range(range, out)?)
    }
}

/// A thread-safe handle to one open store.
#[derive(Debug)]
pub struct Store {
    catalog: Mutex<Connection>,
    generations: PathBuf,
    space: space::SpaceBudget,
    legacy_verify: Mutex<()>,
    // Drop the SQLite connection before releasing the process lock.
    _writer_lock: File,
}

impl Store {
    /// Opens or initializes the store, creating missing directories.
    pub fn open(root: &Path) -> Result<Store, Error> {
        let root = std::path::absolute(root)?;
        ensure_dir_tree(&root)?;
        let root = root.canonicalize()?;
        let writer_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(LOCK_FILE))?;
        match writer_lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::AlreadyOpen),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }

        let generations = root.join(GENERATIONS_DIR);
        let catalog = open_catalog(&root.join(CATALOG_FILE), &generations)?;
        remove_interrupted_uploads(&generations)?;
        sync_dir(&root)?;

        Ok(Self {
            catalog: Mutex::new(catalog),
            generations,
            space: space::SpaceBudget::new(),
            legacy_verify: Mutex::new(()),
            _writer_lock: writer_lock,
        })
    }

    /// Creates a bucket, returning [Error::BucketAlreadyExists] on conflict.
    pub fn create_bucket(&self, bucket: &str) -> Result<(), Error> {
        let changed = self.catalog()?.execute(
            "INSERT INTO buckets (name) VALUES (?1) ON CONFLICT(name) DO NOTHING",
            [bucket.as_bytes()],
        )?;
        if changed == 0 {
            return Err(Error::BucketAlreadyExists);
        }
        Ok(())
    }

    /// Checks that a bucket exists.
    pub fn head_bucket(&self, bucket: &str) -> Result<(), Error> {
        let catalog = self.catalog()?;
        require_bucket(&catalog, bucket.as_bytes())
    }

    /// Streams and publishes a new generation, replacing any previous one.
    pub fn put(
        &self,
        bucket: &str,
        key: &str,
        input: impl Read,
        content_type: Option<&str>,
    ) -> Result<ObjectMeta, Error> {
        self.head_bucket(bucket)?;

        let mut file = self.space.with_metadata(&self.generations, || {
            tempfile::Builder::new()
                .prefix(".put-")
                .rand_bytes(6)
                .tempfile_in(&self.generations)
        })?;
        let mut input = HashingReader {
            input,
            context: md5::Context::new(),
        };
        let (len, id) = write_sealed_generation(
            &mut input,
            self.space.writer(&self.generations, file.as_file_mut()),
        )?;
        let etag = input.context.finalize();
        storage_boundary!("put.file_sync");
        file.as_file().sync_all()?;
        drop(self.space.with_metadata(&self.generations, || {
            file.persist_noclobber(self.generation_path(id))
                .map_err(|error| error.error)
        })?);
        storage_boundary!("put.dir_sync");
        sync_dir(&self.generations)?;

        storage_boundary!("put.before_commit");
        self.catalog()?.execute(
            "INSERT INTO objects (bucket, key, generation, len, etag, content_type)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(bucket, key) DO UPDATE SET generation = excluded.generation,
                 len = excluded.len, etag = excluded.etag, content_type = excluded.content_type",
            params![
                bucket.as_bytes(),
                key.as_bytes(),
                id,
                len,
                etag.0,
                content_type
            ],
        )?;

        storage_boundary!("put.after_commit");
        Ok(ObjectMeta {
            len,
            etag: format!("{etag:x}"),
            content_type: content_type.map(str::to_owned),
        })
    }

    /// Opens the currently published generation.
    pub fn get(&self, bucket: &str, key: &str) -> Result<ObjectReader, Error> {
        let (id, len, etag, content_type) = {
            let catalog = self.catalog()?;
            let object = catalog
                .query_row(
                    "SELECT generation, len, etag, content_type FROM objects
                     WHERE bucket = ?1 AND key = ?2",
                    params![bucket.as_bytes(), key.as_bytes()],
                    |row| {
                        Ok((
                            row.get::<_, GenerationId>(0)?,
                            row.get::<_, u64>(1)?,
                            row.get::<_, [u8; 16]>(2)?,
                            row.get::<_, Option<String>>(3)?,
                        ))
                    },
                )
                .optional()?;
            match object {
                Some(object) => object,
                None => {
                    require_bucket(&catalog, bucket.as_bytes())?;
                    return Err(Error::NoSuchKey);
                }
            }
        };

        // Files cannot disappear due to a concurrent PUT or DELETE.
        let mut generation = Generation::open(File::open(self.generation_path(id))?)?;
        if generation.len() != len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "generation length differs from catalog",
            )
            .into());
        }
        match generation.id() {
            Some(actual) if actual != id => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "generation ID differs from catalog",
                )
                .into());
            }
            None => {
                // Legacy v1 lacks an ordered frame commitment. Verify the whole
                // plaintext against its catalog ETag before returning any range.
                let _verify_slot = self
                    .legacy_verify
                    .lock()
                    .map_err(|_| io::Error::other("legacy verification mutex is poisoned"))?;
                let mut digest = md5::Context::new();
                generation.copy_range(0..len, &mut digest)?;
                if digest.finalize().0 != etag {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "legacy generation ETag differs from catalog",
                    )
                    .into());
                }
            }
            Some(_) => {}
        }
        let meta = ObjectMeta {
            len,
            etag: format!("{:x}", md5::Digest(etag)),
            content_type,
        };
        Ok(ObjectReader { meta, generation })
    }

    /// Removes the catalog reference. A missing key in an existing bucket
    /// is already deleted.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<(), Error> {
        let catalog = self.catalog()?;
        require_bucket(&catalog, bucket.as_bytes())?;
        storage_boundary!("delete.before_commit");
        catalog.execute(
            "DELETE FROM objects WHERE bucket = ?1 AND key = ?2",
            params![bucket.as_bytes(), key.as_bytes()],
        )?;
        storage_boundary!("delete.after_commit");
        Ok(())
    }

    fn catalog(&self) -> Result<MutexGuard<'_, Connection>, Error> {
        self.catalog
            .lock()
            .map_err(|_| io::Error::other("store catalog mutex is poisoned").into())
    }

    fn generation_path(&self, id: GenerationId) -> PathBuf {
        self.generations
            .join(format!("{:032x}.gen", u128::from_be_bytes(id)))
    }
}

fn is_put_temp(name: &str) -> bool {
    name.strip_prefix(".put-").is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

// Called only after validating the catalog and taking its exclusive writer lock.
// Catalog references always use hexadecimal generation IDs with a .gen suffix.
fn remove_interrupted_uploads(dir: &Path) -> io::Result<()> {
    maintenance::require_dir(dir)?;
    let mut removed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_put_temp) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_dir(dir)?;
    }
    Ok(())
}

fn open_catalog(path: &Path, generations: &Path) -> Result<Connection, Error> {
    let mut catalog = Connection::open(path)?;
    let application_id: i32 = catalog.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i32 = catalog.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let initialize = match (application_id, version) {
        (APPLICATION_ID, SCHEMA_VERSION) => {
            if !fs::metadata(generations)?.is_dir() {
                return Err(Error::IncompatibleCatalog);
            }
            catalog.prepare("SELECT name FROM buckets LIMIT 0")?;
            catalog.prepare(
                "SELECT bucket, key, generation, len, etag, content_type FROM objects LIMIT 0",
            )?;
            false
        }
        (0, 0) => {
            let has_schema: bool =
                catalog.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_schema)", [], |r| {
                    r.get(0)
                })?;
            if has_schema {
                return Err(Error::IncompatibleCatalog);
            }
            ensure_dir(generations)?;
            if fs::read_dir(generations)?.next().transpose()?.is_some() {
                return Err(Error::IncompatibleCatalog);
            }
            true
        }
        _ => return Err(Error::IncompatibleCatalog),
    };

    let mode: String =
        catalog.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    catalog.pragma_update(None, "synchronous", "FULL")?;
    catalog.pragma_update(None, "foreign_keys", true)?;
    let sync: u32 = catalog.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let foreign_keys: bool = catalog.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") || sync != 2 || !foreign_keys {
        return Err(
            io::Error::other("SQLite requires WAL, synchronous=FULL and foreign keys").into(),
        );
    }

    if initialize {
        let transaction = catalog.transaction()?;
        transaction.execute_batch(include_str!("schema.sql"))?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        transaction.commit()?;
    }
    Ok(catalog)
}

fn require_bucket(catalog: &Connection, bucket: &[u8]) -> Result<(), Error> {
    let found = catalog.query_row(
        "SELECT EXISTS (SELECT 1 FROM buckets WHERE name = ?1)",
        [bucket],
        |r| r.get::<_, bool>(0),
    )?;
    if !found {
        return Err(Error::NoSuchBucket);
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if fs::metadata(path)?.is_dir() {
                Ok(())
            } else {
                Err(error)
            }
        }
        result => result,
    }
}

fn ensure_dir_tree(path: &Path) -> io::Result<()> {
    match ensure_dir(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            ensure_dir_tree(parent)?;
            ensure_dir(path)?;
        }
        result => result?,
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

struct HashingReader<R> {
    input: R,
    context: md5::Context,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(buffer)?;
        self.context.consume(&buffer[..read]);
        Ok(read)
    }
}

#[cfg(test)]
mod tests;

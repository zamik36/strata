//! Persistent object storage for Strata on a local filesystem.
//!
//! # Disk format and durability
//!
//! The root contains a permanent `writer.lock`, the SQLite database
//! `catalog.sqlite3` (including its SQLite-managed sidecars), and a
//! `generations/` directory. Do not remove or replace the lock file while
//! accessing the store. Only one open store may hold the exclusive OS lock.
//!
//! Catalog versions 1 and 2 have SQLite application ID `0x53545241` and user
//! versions `1` and `2`. `schema.sql` defines v1. V2 adds optional HTTP
//! Content-Encoding metadata to each object. Bucket names and object keys are exact
//! UTF-8 bytes stored as BLOBs. Each object row refers to a 16-byte
//! generation ID. The lowercase hex ID followed by `.gen` is the basename of
//! a [strata-generation] file. The ETag column stores the raw 16-byte MD5 of
//! the input bytes. The generation format limits each object to 4 GiB. Opening
//! rejects unknown catalog IDs or schema versions, and GET rejects unsupported
//! generation headers or indexes.
//!
//! Opening v1 adds the nullable column and sets the version in one SQLite
//! transaction under the writer lock. To retain a v1 rollback copy, export
//! the closed v1 store and restore to a fresh directory, then open that copy.
//! A v1 binary rejects the resulting v2 catalog.
//!
//! PUT creates a fresh file exclusively, streams the generation, synchronizes
//! the file and its directory, and commits the catalog reference in SQLite
//! WAL mode with synchronous=FULL. The reference is what makes the file visible
//! to GET. DELETE commits the removal of the reference. Offline collection
//! reclaims replaced and deleted generations and files left by failed PUTs.
//! A failed PUT before commit leaves the old reference intact. A failure
//! during commit or loss of the response can leave the request outcome unknown.
//! Subsequent GET calls observe the current catalog reference.
//!
//! Linux uses directory fsync and requires a local filesystem and storage that
//! honor these sync operations. Windows is for development: file sync and
//! SQLite FULL are used, while directory sync is skipped. Power-loss
//! durability is unverified on target storage. The root is an operator-owned
//! directory, and concurrent access must use the store lock.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::types::{Type, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use strata_generation::{Generation, write_sealed_generation};
use tempfile::{NamedTempFile, TempPath};

mod conditional;
pub mod listing;
pub mod maintenance;
mod space;

pub use conditional::{CreateUpload, PutCondition};
use conditional::{DeleteWatches, PublicationCondition};

const APPLICATION_ID: i32 = 0x5354_5241;
const LEGACY_SCHEMA_VERSION: i32 = 1;
const SCHEMA_VERSION: i32 = 2;
const ADD_CONTENT_ENCODING: &str = "ALTER TABLE objects ADD COLUMN content_encoding TEXT";
const CATALOG_FILE: &str = "catalog.sqlite3";
const LOCK_FILE: &str = "writer.lock";
const GENERATIONS_DIR: &str = "generations";

type GenerationId = [u8; 16];

#[derive(Debug)]
struct WriterLock(File);

impl WriterLock {
    fn acquire(file: File) -> Result<Self, Error> {
        match file.try_lock() {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => Err(Error::AlreadyOpen),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // On Linux a concurrent fork can retain this open-file description
        // until exec. Release the lock even while such a duplicate exists.
        let _ = self.0.unlock();
    }
}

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
    BucketNotEmpty,
    BucketUploadInProgress,
    PreconditionFailed,
    ConditionalRequestConflict,
    AlreadyOpen,
    IncompatibleCatalog,
    InvalidContentEncoding,
    AwsChunkedContentEncoding,
    Io(io::Error),
    Sqlite(rusqlite::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchBucket => f.write_str("bucket does not exist"),
            Self::NoSuchKey => f.write_str("object key does not exist"),
            Self::BucketAlreadyExists => f.write_str("bucket already exists"),
            Self::BucketNotEmpty => f.write_str("bucket contains objects"),
            Self::BucketUploadInProgress => f.write_str("bucket has an active upload; retry later"),
            Self::PreconditionFailed => f.write_str("object does not satisfy the PUT condition"),
            Self::ConditionalRequestConflict => {
                f.write_str("object deleted during conditional PUT")
            }
            Self::AlreadyOpen => f.write_str("store writer lock is held"),
            Self::IncompatibleCatalog => f.write_str("unsupported store catalog format"),
            Self::InvalidContentEncoding => f.write_str("invalid Content-Encoding"),
            Self::AwsChunkedContentEncoding => {
                f.write_str("Content-Encoding aws-chunked is unsupported")
            }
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
    content_encoding: Option<String>,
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
    /// Returns the optional HTTP content codings recorded with this generation.
    pub fn content_encoding(&self) -> Option<&str> {
        self.content_encoding.as_deref()
    }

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
    active_uploads: Arc<ActiveUploads>,
    delete_watches: Arc<DeleteWatches>,
    legacy_verify: Mutex<()>,
    // Drop the SQLite connection before releasing the process lock.
    _writer_lock: WriterLock,
}

// Registration and bucket deletion take the catalog lock before this lock.
// Dropping a registration needs only this lock, including from async callers.
#[derive(Debug, Default)]
struct ActiveUploads(Mutex<HashMap<Arc<str>, usize>>);

impl ActiveUploads {
    fn lock(&self) -> MutexGuard<'_, HashMap<Arc<str>, usize>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct RegisteredPut {
    condition: Option<PublicationCondition>,
    active: ActiveUpload,
}

struct ActiveUpload {
    uploads: Arc<ActiveUploads>,
    bucket: Arc<str>,
}

impl Drop for ActiveUpload {
    fn drop(&mut self) {
        let mut active = self.uploads.lock();
        let count = active
            .get_mut(self.bucket.as_ref())
            .expect("registered upload");
        *count -= 1;
        if *count == 0 {
            active.remove(self.bucket.as_ref());
        }
    }
}

/// A PUT registered before its body is received. Dropping this handle
/// cancels the upload and releases its bucket registration.
pub struct PutUpload {
    put: RegisteredPut,
    key: String,
    store: Arc<Store>,
}

impl PutUpload {
    /// Publishes the body under the bucket, key and condition fixed at registration.
    pub fn finish(self, input: impl Read, content_type: Option<&str>) -> Result<ObjectMeta, Error> {
        self.finish_with_content_encoding(input, content_type, None)
    }

    /// Publishes an object with optional validated HTTP Content-Encoding metadata.
    /// The input bytes and ETag are independent of this metadata.
    pub fn finish_with_content_encoding(
        self,
        input: impl Read,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Result<ObjectMeta, Error> {
        self.store
            .put_inner(self.put, &self.key, input, content_type, content_encoding)
    }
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
        let writer_lock = WriterLock::acquire(writer_lock)?;

        let generations = root.join(GENERATIONS_DIR);
        let catalog = open_catalog(&root.join(CATALOG_FILE), &generations)?;
        remove_interrupted_uploads(&generations)?;
        sync_dir(&root)?;

        Ok(Self {
            catalog: Mutex::new(catalog),
            generations,
            space: space::SpaceBudget::new(),
            active_uploads: Arc::default(),
            delete_watches: Arc::default(),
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

    /// Commits removal of an existing empty bucket, allowing immediate name reuse.
    /// A bucket with objects returns [Error::BucketNotEmpty]. An empty bucket
    /// with a registered PUT returns [Error::BucketUploadInProgress]; retry
    /// after the upload finishes or is cancelled. A commit error can leave the
    /// outcome unknown. Unreferenced generations are reclaimed by offline GC.
    pub fn delete_bucket(&self, bucket: &str) -> Result<(), Error> {
        let mut catalog = self.catalog()?;
        let tx = catalog.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let nonempty: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE bucket = ?1)
                 FROM buckets WHERE name = ?1",
                [bucket.as_bytes()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::NoSuchBucket)?;
        if nonempty {
            return Err(Error::BucketNotEmpty);
        }
        if self.active_uploads.lock().contains_key(bucket) {
            return Err(Error::BucketUploadInProgress);
        }
        tx.execute("DELETE FROM buckets WHERE name = ?1", [bucket.as_bytes()])?;
        storage_boundary!("delete_bucket.before_commit");
        tx.commit()?;
        storage_boundary!("delete_bucket.after_commit");
        Ok(())
    }

    /// Streams and publishes a new generation, replacing any previous one.
    pub fn put(
        &self,
        bucket: &str,
        key: &str,
        input: impl Read,
        content_type: Option<&str>,
    ) -> Result<ObjectMeta, Error> {
        let put = self.register_put(bucket, key, None)?;
        self.put_inner(put, key, input, content_type, None)
    }

    /// Streams a new generation and publishes it only if `condition` holds
    /// in the publication transaction. A missing bucket returns [Error::NoSuchBucket].
    /// A rejected condition leaves the catalog unchanged and discards the
    /// staged upload. A commit error can leave the outcome unknown.
    pub fn put_conditional(
        &self,
        bucket: &str,
        key: &str,
        input: impl Read,
        content_type: Option<&str>,
        condition: PutCondition<'_>,
    ) -> Result<ObjectMeta, Error> {
        let put = self.register_put(bucket, key, Some(condition))?;
        self.put_inner(put, key, input, content_type, None)
    }

    /// Starts observing committed deletes before receiving a create-only upload.
    /// The returned handle holds no catalog lock while waiting for input.
    pub fn begin_create(self: &Arc<Self>, bucket: &str, key: &str) -> Result<CreateUpload, Error> {
        self.begin_put(bucket, key, Some(PutCondition::IfAbsent))
            .map(CreateUpload)
    }

    /// Checks the bucket and registers a PUT before the caller reads its body.
    /// The bucket cannot be removed while the returned handle is active.
    pub fn begin_put(
        self: &Arc<Self>,
        bucket: &str,
        key: &str,
        condition: Option<PutCondition<'_>>,
    ) -> Result<PutUpload, Error> {
        Ok(PutUpload {
            put: self.register_put(bucket, key, condition)?,
            key: key.to_owned(),
            store: Arc::clone(self),
        })
    }

    fn register_put(
        &self,
        bucket: &str,
        key: &str,
        condition: Option<PutCondition<'_>>,
    ) -> Result<RegisteredPut, Error> {
        let catalog = self.catalog()?;
        require_bucket(&catalog, bucket.as_bytes())?;
        let condition = condition.map(|condition| match condition {
            PutCondition::IfAbsent => {
                PublicationCondition::IfAbsent(self.delete_watches.watch(bucket, key))
            }
            PutCondition::IfMatch(etag) => PublicationCondition::IfMatch(etag.to_owned()),
        });
        let bucket: Arc<str> = Arc::from(bucket);
        *self
            .active_uploads
            .lock()
            .entry(Arc::clone(&bucket))
            .or_default() += 1;
        Ok(RegisteredPut {
            condition,
            active: ActiveUpload {
                uploads: Arc::clone(&self.active_uploads),
                bucket,
            },
        })
    }

    fn put_inner(
        &self,
        put: RegisteredPut,
        key: &str,
        input: impl Read,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Result<ObjectMeta, Error> {
        if let Some(value) = content_encoding {
            validate_content_encoding(value.as_bytes())?;
        }
        let bucket = put.active.bucket.as_ref();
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

        let publish = |catalog: &Connection| -> Result<(), Error> {
            catalog.execute(
                "INSERT INTO objects (bucket, key, generation, len, etag, content_type, content_encoding)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(bucket, key) DO UPDATE SET generation = excluded.generation,
                 len = excluded.len, etag = excluded.etag, content_type = excluded.content_type,
                 content_encoding = excluded.content_encoding",
                params![
                    bucket.as_bytes(),
                    key.as_bytes(),
                    id,
                    len,
                    etag.0,
                    content_type,
                    content_encoding
                ],
            )?;
            Ok(())
        };

        // Finish filesystem staging before acquiring the catalog for publication.
        let generation = self.persist_generation(file, id)?;
        if let Some(condition) = &put.condition {
            let mut unpublished = TempPath::try_from_path(generation)?;
            self.sync_generation_dir()?;
            let mut catalog = self.catalog()?;
            let tx = catalog.transaction_with_behavior(TransactionBehavior::Immediate)?;
            condition.check(&tx, bucket, key)?;
            publish(&tx)?;
            storage_boundary!("put.before_commit");
            // A commit error can be ambiguous. GC reconciles retained files with the catalog.
            unpublished.disable_cleanup(true);
            tx.commit()?;
        } else {
            self.sync_generation_dir()?;
            let catalog = self.catalog()?;
            storage_boundary!("put.before_commit");
            publish(&catalog)?;
        }

        storage_boundary!("put.after_commit");
        Ok(ObjectMeta {
            len,
            etag: format!("{etag:x}"),
            content_type: content_type.map(str::to_owned),
        })
    }

    /// Opens the currently published generation.
    pub fn get(&self, bucket: &str, key: &str) -> Result<ObjectReader, Error> {
        let (id, len, etag, content_type, content_encoding) = {
            let catalog = self.catalog()?;
            let object = catalog
                .query_row(
                    "SELECT generation, len, etag, content_type, content_encoding FROM objects
                     WHERE bucket = ?1 AND key = ?2",
                    params![bucket.as_bytes(), key.as_bytes()],
                    |row| {
                        Ok((
                            row.get::<_, GenerationId>(0)?,
                            row.get::<_, u64>(1)?,
                            row.get::<_, [u8; 16]>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            catalog_content_encoding(row, 4)?.map(str::to_owned),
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
        Ok(ObjectReader {
            meta,
            content_encoding,
            generation,
        })
    }

    /// Removes the catalog reference. A missing key in an existing bucket
    /// is already deleted.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<(), Error> {
        let catalog = self.catalog()?;
        require_bucket(&catalog, bucket.as_bytes())?;
        storage_boundary!("delete.before_commit");
        let changed = catalog.execute(
            "DELETE FROM objects WHERE bucket = ?1 AND key = ?2",
            params![bucket.as_bytes(), key.as_bytes()],
        )?;
        if changed != 0 {
            self.delete_watches.mark_deleted(bucket, key);
        }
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

    fn persist_generation(&self, file: NamedTempFile, id: GenerationId) -> Result<PathBuf, Error> {
        let path = self.generation_path(id);
        drop(self.space.with_metadata(&self.generations, || {
            file.persist_noclobber(&path).map_err(|error| error.error)
        })?);
        Ok(path)
    }

    fn sync_generation_dir(&self) -> Result<(), Error> {
        storage_boundary!("put.dir_sync");
        Ok(sync_dir(&self.generations)?)
    }
}

/// Checks a Content-Encoding field value up to 256 bytes. A single field can
/// contain comma-separated HTTP tokens with optional space or tab around them.
/// Empty entries and the AWS transport coding are rejected.
pub fn validate_content_encoding(value: &[u8]) -> Result<&str, Error> {
    if value.len() > 256 {
        return Err(Error::InvalidContentEncoding);
    }
    let value = std::str::from_utf8(value).map_err(|_| Error::InvalidContentEncoding)?;
    for coding in value.split(',') {
        let coding = coding.trim_matches([' ', '\t']);
        if coding.is_empty()
            || !coding
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(Error::InvalidContentEncoding);
        }
        if coding.eq_ignore_ascii_case("aws-chunked") {
            return Err(Error::AwsChunkedContentEncoding);
        }
    }
    Ok(value)
}

fn catalog_content_encoding<'a>(
    row: &'a rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<&'a str>> {
    match row.get_ref(column)? {
        ValueRef::Null => Ok(None),
        ValueRef::Text(value) => validate_content_encoding(value).map(Some).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(column, Type::Text, Box::new(error))
        }),
        value => Err(rusqlite::Error::InvalidColumnType(
            column,
            "content_encoding".to_owned(),
            value.data_type(),
        )),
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
    let mut catalog =
        Connection::open_with_flags(path, OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    let application_id: i32 = catalog.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i32 = catalog.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let initialize = match (application_id, version) {
        (APPLICATION_ID, LEGACY_SCHEMA_VERSION | SCHEMA_VERSION) => {
            maintenance::require_dir(generations)?;
            maintenance::check_catalog_schema(&catalog, version)?;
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
            maintenance::require_dir(generations)?;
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

    if initialize || version == LEGACY_SCHEMA_VERSION {
        let transaction = catalog.transaction()?;
        if initialize {
            transaction.execute_batch(include_str!("schema.sql"))?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        }
        transaction.execute(ADD_CONTENT_ENCODING, [])?;
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        storage_boundary!("catalog.before_upgrade_commit");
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

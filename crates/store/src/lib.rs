//! Persistent object storage for Strata on a local filesystem.
//!
//! # Disk format and durability
//!
//! The root contains a permanent `writer.lock`, the SQLite database
//! `catalog.sqlite3` (including its SQLite-managed sidecars), and a
//! `generations/` directory. Do not remove or replace the lock file while
//! accessing the store. Only one open store may hold the exclusive OS lock.
//!
//! Catalog versions 1 through 8 have SQLite application ID `0x53545241` and
//! matching user versions. `schema.sql` defines v1. V2 adds optional HTTP
//! Content-Encoding metadata to each object. V3 adds `last_modified`, a
//! non-null signed integer of whole seconds since the Unix epoch (UTC years
//! 1601 through 9999). V4 adds a nullable `checksum` BLOB containing a
//! verified CRC in big-endian byte order (4 bytes for CRC32 or
//! 8 bytes for CRC64NVME). V5 adds the `multipart_uploads` table for durable
//! sessions. V6 adds `multipart_parts` with one sealed generation per
//! committed part. V7 adds the nullable `multipart_layout` BLOB for completed
//! objects, with a raw composite MD5 followed by little-endian u32 lengths
//! for the selected parts. V8 adds a nullable session checksum algorithm and
//! nullable part CRCs. Completed objects store composite CRC32 over the
//! concatenated big-endian part CRCs or full CRC64NVME over the plaintext.
//! Bucket names and object keys are exact
//! UTF-8 bytes stored as BLOBs. Each object row refers to a 16-byte
//! generation ID. The lowercase hex ID followed by `.gen` is the basename of
//! a [strata-generation] file. The ETag column stores the raw 16-byte MD5 of
//! the input bytes. The generation format limits each object to 4 GiB. Opening
//! rejects unknown catalog IDs or schema versions, and GET rejects unsupported
//! generation headers or indexes.
//!
//! Opening an older catalog applies the schema changes and sets the version in
//! one SQLite transaction under the writer lock. Versions 1 and 2 use the
//! observable generation file mtimes rounded down to whole seconds. Rows
//! from versions 1 through 3 receive a NULL checksum during migration.
//!
//! PUT creates a fresh file exclusively, streams the generation, synchronizes
//! the file and its directory, and commits the catalog reference in SQLite
//! WAL mode with synchronous=FULL. The reference is what makes the file visible
//! to GET. The same catalog write records the wall clock at publication to
//! whole-second precision. DELETE commits the removal of the reference. Offline collection
//! reclaims replaced and deleted generations and files left by failed PUTs.
//! A failed PUT before commit leaves the old reference intact. A failure
//! during commit or loss of the response can leave the request outcome unknown.
//! Subsequent GET calls observe the current catalog reference.
//! Complete uses the same durable publication sequence and deletes its upload
//! session and part references in the same transaction that publishes the object.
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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::types::{Type, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use strata_generation::{Generation, write_sealed_generation};
use tempfile::{NamedTempFile, TempPath};

// Only the unit-test binary can interrupt a mutation at these boundaries.
macro_rules! storage_boundary {
    ($point:literal) => {
        #[cfg(test)]
        crate::tests::at_boundary($point)?;
    };
}

mod conditional;
pub mod listing;
pub mod maintenance;
mod multipart;
mod space;

pub use conditional::{CreateUpload, PutCondition};
use conditional::{DeleteWatches, PublicationCondition};
pub use multipart::{
    CompletedPart, MAX_MULTIPART_UPLOADS, MAX_PART_BYTES, MAX_PARTS, MultipartAlgorithm,
    MultipartPart, MultipartUploadInfo,
};

const APPLICATION_ID: i32 = 0x5354_5241;
const LEGACY_SCHEMA_VERSION: i32 = 1;
const CONTENT_ENCODING_SCHEMA_VERSION: i32 = 2;
const LAST_MODIFIED_SCHEMA_VERSION: i32 = 3;
const CHECKSUM_SCHEMA_VERSION: i32 = 4;
const MULTIPART_SCHEMA_VERSION: i32 = 5;
const PARTS_SCHEMA_VERSION: i32 = 6;
const COMPLETE_SCHEMA_VERSION: i32 = 7;
const MULTIPART_CHECKSUM_SCHEMA_VERSION: i32 = 8;
const SCHEMA_VERSION: i32 = MULTIPART_CHECKSUM_SCHEMA_VERSION;
const ADD_CONTENT_ENCODING: &str = "ALTER TABLE objects ADD COLUMN content_encoding TEXT";
// SQLite requires a default when adding a NOT NULL column to an existing table.
// The migration fills every row and all PUTs set this column explicitly.
const ADD_LAST_MODIFIED: &str = "ALTER TABLE objects ADD COLUMN last_modified INTEGER NOT NULL
    DEFAULT 0 CHECK (last_modified BETWEEN -11644473600 AND 253402300799)";
const ADD_CHECKSUM: &str = "ALTER TABLE objects ADD COLUMN checksum BLOB
    CHECK (checksum IS NULL OR (typeof(checksum) = 'blob' AND length(checksum) IN (4, 8)))";
const ADD_MULTIPART_LAYOUT: &str = "ALTER TABLE objects ADD COLUMN multipart_layout BLOB";
const LAST_MODIFIED_SECONDS: std::ops::RangeInclusive<i64> = -11_644_473_600..=253_402_300_799;
const CATALOG_FILE: &str = "catalog.sqlite3";
const LOCK_FILE: &str = "writer.lock";
const GENERATIONS_DIR: &str = "generations";

type GenerationId = [u8; 16];

/// A multipart layout starts with the 16 raw bytes of the composite MD5,
/// followed by the selected plaintext part lengths as little-endian u32s.
pub(crate) fn object_etag(
    etag: [u8; 16],
    layout: Option<&[u8]>,
    len: u64,
) -> rusqlite::Result<String> {
    let Some(layout) = layout else {
        return Ok(format!("{:x}", md5::Digest(etag)));
    };
    let invalid = || {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            Type::Blob,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid multipart object layout",
            )
            .into(),
        )
    };
    let (composite, lengths) = layout.split_first_chunk::<16>().ok_or_else(invalid)?;
    let (lengths, remainder) = lengths.as_chunks::<4>();
    let count = lengths.len();
    if !remainder.is_empty()
        || !(1..=usize::from(MAX_PARTS)).contains(&count)
        || len > multipart::MAX_UPLOAD_BYTES
    {
        return Err(invalid());
    }
    let mut total = 0;
    for (index, bytes) in lengths.iter().enumerate() {
        let part_len = u32::from_le_bytes(*bytes) as usize;
        if part_len > MAX_PART_BYTES || (index + 1 < count && part_len < multipart::MIN_PART_BYTES)
        {
            return Err(invalid());
        }
        total += part_len as u64;
    }
    if total != len {
        return Err(invalid());
    }
    Ok(format!("{:x}-{count}", md5::Digest(*composite)))
}

struct StagedGeneration {
    file: NamedTempFile,
    id: GenerationId,
    len: u64,
    etag: md5::Digest,
}

fn generation_file_name(id: GenerationId) -> String {
    format!("{:032x}.gen", u128::from_be_bytes(id))
}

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

/// Errors from the catalog, generation files, or named objects.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    NoSuchBucket,
    NoSuchKey,
    NoSuchUpload,
    TooManyUploads,
    InvalidPartNumber,
    InvalidPart,
    InvalidPartOrder,
    EntityTooSmall,
    CompletionBusy,
    EntityTooLarge,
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
            Self::NoSuchUpload => f.write_str("multipart upload does not exist"),
            Self::TooManyUploads => f.write_str("active multipart upload limit reached"),
            Self::InvalidPartNumber => f.write_str("part number is outside the supported range"),
            Self::InvalidPart => f.write_str("selected multipart part is missing or changed"),
            Self::InvalidPartOrder => f.write_str("selected part numbers must increase"),
            Self::EntityTooSmall => f.write_str("a nonfinal multipart part is smaller than 5 MiB"),
            Self::CompletionBusy => f.write_str("another multipart completion is in progress"),
            Self::EntityTooLarge => f.write_str("multipart size exceeds the supported limit"),
            Self::BucketAlreadyExists => f.write_str("bucket already exists"),
            Self::BucketNotEmpty => f.write_str("bucket contains objects or multipart uploads"),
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
    /// Unquoted lowercase MD5 hex, with a `-N` part-count suffix for multipart objects.
    pub etag: String,
    pub content_type: Option<String>,
}

/// A CRC in big-endian byte order. For completed multipart objects, CRC32
/// covers the concatenated part CRCs and CRC64NVME covers the plaintext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectChecksum {
    Crc32([u8; 4]),
    Crc64Nvme([u8; 8]),
}

impl ObjectChecksum {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Crc32(bytes) => bytes,
            Self::Crc64Nvme(bytes) => bytes,
        }
    }
}

/// An open generation, independent of subsequent PUT or DELETE calls.
pub struct ObjectReader {
    pub meta: ObjectMeta,
    last_modified: SystemTime,
    content_encoding: Option<String>,
    checksum: Option<ObjectChecksum>,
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
    /// Publication time at whole-second precision, or the migrated generation's mtime.
    pub fn last_modified(&self) -> SystemTime {
        self.last_modified
    }

    /// Returns the optional HTTP content codings recorded with this generation.
    pub fn content_encoding(&self) -> Option<&str> {
        self.content_encoding.as_deref()
    }

    /// Returns the CRC recorded with this generation, if present. A
    /// multipart object's CRC32 is composite.
    pub fn checksum(&self) -> Option<ObjectChecksum> {
        self.checksum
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
    completion: Mutex<()>,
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
        self.finish_with_checksum(input, content_type, content_encoding, None)
    }

    /// Publishes an object with optional Content-Encoding and full-object CRC.
    /// The caller must verify the CRC against the exact input bytes.
    pub fn finish_with_checksum(
        self,
        input: impl Read,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        checksum: Option<ObjectChecksum>,
    ) -> Result<ObjectMeta, Error> {
        self.store.put_inner(
            self.put,
            &self.key,
            input,
            content_type,
            content_encoding,
            checksum,
        )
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
        let catalog = open_catalog(&root, &generations)?;

        Ok(Self {
            catalog: Mutex::new(catalog),
            generations,
            space: space::SpaceBudget::new(),
            active_uploads: Arc::default(),
            delete_watches: Arc::default(),
            legacy_verify: Mutex::new(()),
            completion: Mutex::new(()),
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
    /// A bucket with objects or multipart uploads returns [Error::BucketNotEmpty]. An empty bucket
    /// with a registered PUT returns [Error::BucketUploadInProgress]; retry
    /// after the upload finishes or is cancelled. A commit error can leave the
    /// outcome unknown. Unreferenced generations are reclaimed by offline GC.
    pub fn delete_bucket(&self, bucket: &str) -> Result<(), Error> {
        let mut catalog = self.catalog()?;
        let tx = catalog.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let nonempty: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE bucket = ?1)
                     OR EXISTS(SELECT 1 FROM multipart_uploads WHERE bucket = ?1)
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
        self.put_inner(put, key, input, content_type, None, None)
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
        self.put_inner(put, key, input, content_type, None, None)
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
        checksum: Option<ObjectChecksum>,
    ) -> Result<ObjectMeta, Error> {
        if let Some(value) = content_encoding {
            validate_content_encoding(value.as_bytes())?;
        }
        let bucket = put.active.bucket.as_ref();
        let StagedGeneration {
            file,
            id,
            len,
            etag,
        } = self.stage_generation(input)?;
        storage_boundary!("put.file_sync");
        file.as_file().sync_all()?;

        let publish = |catalog: &Connection| -> Result<(), Error> {
            let seconds = unix_seconds(SystemTime::now())?;
            catalog.execute(
                "INSERT INTO objects (bucket, key, generation, len, etag, content_type, content_encoding, last_modified, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(bucket, key) DO UPDATE SET generation = excluded.generation,
                 len = excluded.len, etag = excluded.etag, content_type = excluded.content_type,
                 content_encoding = excluded.content_encoding, last_modified = excluded.last_modified,
                 checksum = excluded.checksum, multipart_layout = NULL",
                params![
                    bucket.as_bytes(),
                    key.as_bytes(),
                    id,
                    len,
                    etag.0,
                    content_type,
                    content_encoding,
                    seconds,
                    checksum.as_ref().map(ObjectChecksum::as_bytes)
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
        let (
            id,
            len,
            legacy_md5,
            client_etag,
            content_type,
            content_encoding,
            last_modified,
            checksum,
        ) = {
            let catalog = self.catalog()?;
            let object = catalog
                .query_row(
                    "SELECT generation, len, etag, content_type, content_encoding, last_modified,
                            checksum, multipart_layout FROM objects
                     WHERE bucket = ?1 AND key = ?2",
                    params![bucket.as_bytes(), key.as_bytes()],
                    |row| {
                        let len = row.get(1)?;
                        let etag = row.get(2)?;
                        let layout = row.get_ref(7)?.as_blob_or_null()?;
                        Ok((
                            row.get::<_, GenerationId>(0)?,
                            len,
                            layout.is_none().then_some(etag),
                            object_etag(etag, layout, len)?,
                            row.get::<_, Option<String>>(3)?,
                            catalog_content_encoding(row, 4)?.map(str::to_owned),
                            catalog_last_modified(row, 5)?,
                            catalog_checksum(row, 6)?,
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
                let expected = legacy_md5.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "multipart generation lacks an ID",
                    )
                })?;
                // Legacy v1 lacks an ordered frame commitment. Verify the whole
                // plaintext against its catalog ETag before returning any range.
                let _verify_slot = self
                    .legacy_verify
                    .lock()
                    .map_err(|_| io::Error::other("legacy verification mutex is poisoned"))?;
                let mut digest = md5::Context::new();
                generation.copy_range(0..len, &mut digest)?;
                if digest.finalize().0 != expected {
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
            etag: client_etag,
            content_type,
        };
        Ok(ObjectReader {
            meta,
            last_modified,
            content_encoding,
            checksum,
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
        self.generations.join(generation_file_name(id))
    }

    fn stage_generation(&self, input: impl Read) -> Result<StagedGeneration, Error> {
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
        Ok(StagedGeneration {
            file,
            id,
            len,
            etag: input.context.finalize(),
        })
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

fn catalog_checksum(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<ObjectChecksum>> {
    match row.get_ref(column)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) => match bytes.len() {
            4 => Ok(Some(ObjectChecksum::Crc32(row.get(column)?))),
            8 => Ok(Some(ObjectChecksum::Crc64Nvme(row.get(column)?))),
            len => Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                Type::Blob,
                Box::new(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid CRC length {len}"),
                )),
            )),
        },
        value => Err(rusqlite::Error::InvalidColumnType(
            column,
            "checksum".to_owned(),
            value.data_type(),
        )),
    }
}

fn unix_seconds(time: SystemTime) -> io::Result<i64> {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::from(duration.as_secs()),
        Err(error) => {
            let duration = error.duration();
            -i128::from(duration.as_secs()) - i128::from(duration.subsec_nanos() != 0)
        }
    };
    i64::try_from(seconds)
        .ok()
        .filter(|seconds| LAST_MODIFIED_SECONDS.contains(seconds))
        .ok_or_else(invalid_last_modified)
}

fn last_modified_time(seconds: i64) -> io::Result<SystemTime> {
    if !LAST_MODIFIED_SECONDS.contains(&seconds) {
        return Err(invalid_last_modified());
    }
    let duration = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        UNIX_EPOCH.checked_sub(duration)
    } else {
        UNIX_EPOCH.checked_add(duration)
    }
    .ok_or_else(invalid_last_modified)
}

fn invalid_last_modified() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Last-Modified timestamp",
    )
}

fn catalog_last_modified(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<SystemTime> {
    last_modified_time(row.get(column)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(column, Type::Integer, Box::new(error))
    })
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
            storage_boundary!("catalog.before_stale_upload_remove");
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_dir(dir)?;
    }
    Ok(())
}

fn open_catalog(root: &Path, generations: &Path) -> Result<Connection, Error> {
    let mut catalog = Connection::open_with_flags(
        root.join(CATALOG_FILE),
        OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let application_id: i32 = catalog.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i32 = catalog.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let initialize = match (application_id, version) {
        (APPLICATION_ID, LEGACY_SCHEMA_VERSION..=SCHEMA_VERSION) => {
            maintenance::require_dir(generations)?;
            maintenance::check_catalog_schema(&catalog, version)?;
            if version >= MULTIPART_SCHEMA_VERSION {
                multipart::check_catalog_uploads(&catalog)?;
            }
            if version >= PARTS_SCHEMA_VERSION {
                multipart::check_catalog_parts(&catalog)?;
            }
            if version >= MULTIPART_CHECKSUM_SCHEMA_VERSION {
                multipart::check_catalog_checksums(&catalog)?;
            }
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

    let finish_startup = || -> io::Result<()> {
        remove_interrupted_uploads(generations)?;
        sync_dir(root)
    };
    if version < SCHEMA_VERSION {
        let transaction = catalog.transaction()?;
        if initialize {
            transaction.execute_batch(include_str!("schema.sql"))?;
            transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        }
        upgrade_catalog(&transaction, version, (!initialize).then_some(generations))?;
        finish_startup()?;
        storage_boundary!("catalog.before_upgrade_commit");
        transaction.commit()?;
    } else {
        finish_startup()?;
    }
    Ok(catalog)
}

fn upgrade_catalog(
    transaction: &rusqlite::Transaction<'_>,
    version: i32,
    generations: Option<&Path>,
) -> Result<(), Error> {
    if version < CONTENT_ENCODING_SCHEMA_VERSION {
        transaction.execute(ADD_CONTENT_ENCODING, [])?;
    }
    if version < LAST_MODIFIED_SCHEMA_VERSION {
        transaction.execute(ADD_LAST_MODIFIED, [])?;
        if let Some(generations) = generations {
            backfill_last_modified(transaction, generations)?;
        }
    }
    if version < CHECKSUM_SCHEMA_VERSION {
        transaction.execute(ADD_CHECKSUM, [])?;
    }
    if version < MULTIPART_SCHEMA_VERSION {
        transaction.execute_batch(multipart::SCHEMA)?;
    }
    if version < PARTS_SCHEMA_VERSION {
        transaction.execute_batch(multipart::PARTS_SCHEMA)?;
    }
    if version < COMPLETE_SCHEMA_VERSION {
        transaction.execute(ADD_MULTIPART_LAYOUT, [])?;
    }
    if version < MULTIPART_CHECKSUM_SCHEMA_VERSION {
        transaction.execute_batch(multipart::CHECKSUM_SCHEMA)?;
    }
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

fn backfill_last_modified(catalog: &Connection, generations: &Path) -> Result<(), Error> {
    // Seek by the unique generation index. Reset the read cursor before each
    // update so it never scans a table that is being modified under it.
    let mut next = catalog.prepare(
        "SELECT generation FROM objects WHERE generation > ?1 ORDER BY generation LIMIT 1",
    )?;
    let mut update =
        catalog.prepare("UPDATE objects SET last_modified = ?1 WHERE generation = ?2")?;
    let mut after: &[u8] = &[];
    let mut previous: GenerationId;
    while let Some(id) = next
        .query_row([after], |row| row.get::<_, GenerationId>(0))
        .optional()?
    {
        let path = generations.join(generation_file_name(id));
        let modified = maintenance::regular_file_metadata(&path)?.modified()?;
        update.execute(params![unix_seconds(modified)?, id])?;
        previous = id;
        after = &previous;
    }
    Ok(())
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

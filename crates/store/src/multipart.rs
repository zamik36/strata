//! Catalog-backed multipart sessions. Each row owns an initiation timestamp
//! and metadata, and refers to a bucket through a restrictive foreign key.

use std::{io, time::SystemTime};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tempfile::TempPath;

use crate::{
    Error, ObjectChecksum, StagedGeneration, Store, catalog_checksum, catalog_content_encoding,
    catalog_last_modified, last_modified_time,
    listing::{MAX_BUCKET_BYTES, MAX_KEY_BYTES},
    require_bucket, sync_dir, unix_seconds, validate_content_encoding,
};

mod complete;
pub use complete::CompletedPart;

/// Maximum number of active multipart uploads on a node.
pub const MAX_MULTIPART_UPLOADS: usize = 32;
/// Largest accepted part number in a multipart upload.
pub const MAX_PARTS: u16 = 128;
/// Maximum plaintext length of one multipart part.
pub const MAX_PART_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;
pub(super) const MIN_PART_BYTES: usize = 5 * 1024 * 1024;
const MAX_INITIATOR_BYTES: usize = 1024;
const MAX_CONTENT_TYPE_BYTES: usize = 8192;

pub(super) const SCHEMA: &str = "
CREATE TABLE multipart_uploads (
    upload_id BLOB PRIMARY KEY CHECK (length(upload_id) = 16),
    bucket BLOB NOT NULL REFERENCES buckets(name),
    key BLOB NOT NULL,
    initiator TEXT NOT NULL,
    initiated INTEGER NOT NULL,
    content_type TEXT,
    content_encoding TEXT
) STRICT, WITHOUT ROWID;";

// Keep the SQL bounds in sync with MAX_PARTS, MAX_PART_BYTES and
// LAST_MODIFIED_SECONDS. The primary key also bounds the parts per upload.
pub(super) const PARTS_SCHEMA: &str = "
CREATE TABLE multipart_parts (
    upload_id BLOB NOT NULL REFERENCES multipart_uploads(upload_id) ON DELETE CASCADE,
    part_number INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 128),
    generation BLOB NOT NULL UNIQUE CHECK (length(generation) = 16),
    len INTEGER NOT NULL CHECK (len BETWEEN 0 AND 16777216),
    etag BLOB NOT NULL CHECK (length(etag) = 16),
    last_modified INTEGER NOT NULL CHECK (last_modified BETWEEN -11644473600 AND 253402300799),
    PRIMARY KEY (upload_id, part_number)
) STRICT, WITHOUT ROWID;";

pub(super) const CHECKSUM_SCHEMA: &str = "
ALTER TABLE multipart_uploads ADD COLUMN checksum_algorithm INTEGER
    CHECK (checksum_algorithm IS NULL OR checksum_algorithm IN (32, 64));
ALTER TABLE multipart_parts ADD COLUMN checksum BLOB
    CHECK (checksum IS NULL OR (typeof(checksum) = 'blob' AND length(checksum) IN (4, 8)));";

/// Checksum algorithm selected for a multipart session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum MultipartAlgorithm {
    /// Composite CRC32 over the big-endian CRC32 of each selected part.
    Crc32 = 32,
    /// Full-object CRC64NVME over the plaintext.
    Crc64Nvme = 64,
}

fn checksum_algorithm(checksum: ObjectChecksum) -> MultipartAlgorithm {
    match checksum {
        ObjectChecksum::Crc32(_) => MultipartAlgorithm::Crc32,
        ObjectChecksum::Crc64Nvme(_) => MultipartAlgorithm::Crc64Nvme,
    }
}

fn catalog_algorithm(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<MultipartAlgorithm>> {
    match row.get::<_, Option<i64>>(column)? {
        None => Ok(None),
        Some(32) => Ok(Some(MultipartAlgorithm::Crc32)),
        Some(64) => Ok(Some(MultipartAlgorithm::Crc64Nvme)),
        Some(value) => Err(rusqlite::Error::IntegralValueOutOfRange(column, value)),
    }
}

/// One committed part. Its ETag is the raw MD5 of its plaintext and its
/// last-modified time has whole-second precision.
#[derive(Debug, PartialEq, Eq)]
pub struct MultipartPart {
    pub number: u16,
    pub len: u64,
    pub etag: [u8; 16],
    pub last_modified: SystemTime,
    /// Verified plaintext CRC supplied at part publication.
    pub checksum: Option<ObjectChecksum>,
}

/// One active multipart session. The ID is 32 lowercase hexadecimal digits
/// encoding 16 random bytes, and the timestamp has whole-second precision.
#[derive(Debug, PartialEq, Eq)]
pub struct MultipartUploadInfo {
    pub key: String,
    pub upload_id: String,
    pub initiated: SystemTime,
    pub algorithm: Option<MultipartAlgorithm>,
}

impl Store {
    /// Commits an empty session. The node-wide limit includes every bucket
    /// and initiator. Initiation does not publish an object.
    pub fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        initiator: &str,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Result<String, Error> {
        self.create_multipart_upload_with_checksum(
            bucket,
            key,
            initiator,
            content_type,
            content_encoding,
            None,
        )
    }

    /// Commits a session with an optional checksum algorithm for all parts.
    pub fn create_multipart_upload_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        initiator: &str,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        algorithm: Option<MultipartAlgorithm>,
    ) -> Result<String, Error> {
        validate_metadata(
            bucket,
            key,
            initiator,
            content_type,
            io::ErrorKind::InvalidInput,
        )?;
        if let Some(value) = content_encoding {
            validate_content_encoding(value.as_bytes())?;
        }
        let mut catalog = self.catalog()?;
        let transaction =
            catalog.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        require_bucket(&transaction, bucket.as_bytes())?;
        let count: usize =
            transaction.query_row("SELECT count(*) FROM multipart_uploads", [], |row| {
                row.get(0)
            })?;
        if count >= MAX_MULTIPART_UPLOADS {
            return Err(Error::TooManyUploads);
        }
        let mut id = [0_u8; 16];
        getrandom::fill(&mut id).map_err(io::Error::other)?;
        let seconds = unix_seconds(SystemTime::now())?;
        self.space.with_metadata(&self.generations, || {
            Ok(transaction
                .execute(
                    "INSERT INTO multipart_uploads
                         (upload_id, bucket, key, initiator, initiated, content_type, content_encoding, checksum_algorithm)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        id,
                        bucket.as_bytes(),
                        key.as_bytes(),
                        initiator,
                        seconds,
                        content_type,
                        content_encoding,
                        algorithm.map(|algorithm| algorithm as i64),
                    ],
                )
                .and_then(|_| transaction.commit()))
        })??;
        Ok(display_id(id))
    }

    /// Removes a matching session and its catalog references to parts. An
    /// operator can pass `None` to skip the initiator check. A missing session
    /// or a mismatch returns NoSuchUpload.
    pub fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
    ) -> Result<(), Error> {
        let id = parse_id(id).ok_or(Error::NoSuchUpload)?;
        let changed = self.catalog()?.execute(
            "DELETE FROM multipart_uploads
             WHERE upload_id = ?1 AND bucket = ?2 AND key = ?3
             AND (?4 IS NULL OR initiator = ?4)",
            params![id, bucket.as_bytes(), key.as_bytes(), initiator],
        )?;
        if changed == 0 {
            return Err(Error::NoSuchUpload);
        }
        Ok(())
    }

    /// Publishes a part or replaces the current part of the same number. An
    /// operator can pass `None` to skip the initiator check. The session and
    /// size limit are checked again in the publication transaction.
    pub fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
        number: u16,
        body: &[u8],
    ) -> Result<MultipartPart, Error> {
        self.upload_part_with_checksum(bucket, key, id, initiator, number, body, None)
    }

    /// Publishes a part with its caller-verified plaintext checksum. The
    /// presence and algorithm must match the session.
    #[allow(clippy::too_many_arguments)]
    pub fn upload_part_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
        number: u16,
        body: &[u8],
        checksum: Option<ObjectChecksum>,
    ) -> Result<MultipartPart, Error> {
        if !(1..=MAX_PARTS).contains(&number) {
            return Err(Error::InvalidPartNumber);
        }
        if body.len() > MAX_PART_BYTES {
            return Err(Error::EntityTooLarge);
        }
        let upload_id = parse_id(id).ok_or(Error::NoSuchUpload)?;
        {
            let catalog = self.catalog()?;
            let algorithm = require_upload(&catalog, bucket, key, upload_id, initiator)?;
            if algorithm != checksum.map(checksum_algorithm) {
                return Err(Error::InvalidPart);
            }
            check_upload_size(&catalog, upload_id, number, body.len() as u64)?;
        }

        let StagedGeneration {
            file,
            id: generation,
            len,
            etag,
        } = self.stage_generation(body)?;
        storage_boundary!("upload_part.file_sync");
        file.as_file().sync_all()?;
        let path = self.persist_generation(file, generation)?;
        let mut unpublished = TempPath::try_from_path(path)?;
        storage_boundary!("upload_part.dir_sync");
        sync_dir(&self.generations)?;
        storage_boundary!("upload_part.after_dir_sync");

        let mut catalog = self.catalog()?;
        let transaction = catalog.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let algorithm = require_upload(&transaction, bucket, key, upload_id, initiator)?;
        if algorithm != checksum.map(checksum_algorithm) {
            return Err(Error::InvalidPart);
        }
        check_upload_size(&transaction, upload_id, number, len)?;
        let seconds = unix_seconds(SystemTime::now())?;
        let part = MultipartPart {
            number,
            len,
            etag: etag.0,
            last_modified: last_modified_time(seconds)?,
            checksum,
        };
        transaction.execute(
            "INSERT INTO multipart_parts
                 (upload_id, part_number, generation, len, etag, last_modified, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(upload_id, part_number) DO UPDATE SET
                 generation = excluded.generation, len = excluded.len,
                 etag = excluded.etag, last_modified = excluded.last_modified, checksum = excluded.checksum",
            params![upload_id, number, generation, len, etag.0, seconds, checksum.as_ref().map(ObjectChecksum::as_bytes)],
        )?;
        // A commit error can be ambiguous. GC reconciles retained files with the catalog.
        unpublished.disable_cleanup(true);
        storage_boundary!("upload_part.before_commit");
        transaction.commit()?;
        storage_boundary!("upload_part.after_commit");
        Ok(part)
    }

    /// Lists the committed parts in ascending part-number order. An operator
    /// can pass `None` to skip the initiator check.
    pub fn list_parts(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
    ) -> Result<Vec<MultipartPart>, Error> {
        self.list_parts_with_checksum(bucket, key, id, initiator)
            .map(|(_, parts)| parts)
    }

    /// Lists the negotiated algorithm and committed parts under the same
    /// catalog lock, including the algorithm for a session with no parts.
    pub fn list_parts_with_checksum(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
    ) -> Result<(Option<MultipartAlgorithm>, Vec<MultipartPart>), Error> {
        let upload_id = parse_id(id).ok_or(Error::NoSuchUpload)?;
        let catalog = self.catalog()?;
        let algorithm = require_upload(&catalog, bucket, key, upload_id, initiator)?;
        let mut query = catalog.prepare(
            "SELECT part_number, len, etag, last_modified, checksum FROM multipart_parts
             WHERE upload_id = ?1 ORDER BY part_number",
        )?;
        let parts = query
            .query_map([upload_id], |row| {
                Ok(MultipartPart {
                    number: row.get(0)?,
                    len: row.get(1)?,
                    etag: row.get(2)?,
                    last_modified: catalog_last_modified(row, 3)?,
                    checksum: catalog_checksum(row, 4)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok((algorithm, parts))
    }

    /// Lists active sessions ordered by key bytes, initiation time, and
    /// upload ID. An operator can pass `None` to include all initiators.
    pub fn list_multipart_uploads(
        &self,
        bucket: &str,
        initiator: Option<&str>,
    ) -> Result<Vec<MultipartUploadInfo>, Error> {
        let catalog = self.catalog()?;
        require_bucket(&catalog, bucket.as_bytes())?;
        let mut query = catalog.prepare(
            "SELECT key, upload_id, initiated, checksum_algorithm FROM multipart_uploads
             WHERE bucket = ?1 AND (?2 IS NULL OR initiator = ?2)
             ORDER BY key, initiated, upload_id",
        )?;
        let mut rows = query.query(params![bucket.as_bytes(), initiator])?;
        let mut uploads = Vec::new();
        while let Some(row) = rows.next()? {
            uploads.push(MultipartUploadInfo {
                key: db_text(row.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?.to_owned(),
                upload_id: display_id(row.get(1)?),
                initiated: last_modified_time(row.get(2)?)?,
                algorithm: catalog_algorithm(row, 3)?,
            });
        }
        Ok(uploads)
    }
}

fn require_upload(
    catalog: &Connection,
    bucket: &str,
    key: &str,
    id: [u8; 16],
    initiator: Option<&str>,
) -> Result<Option<MultipartAlgorithm>, Error> {
    catalog
        .query_row(
            "SELECT checksum_algorithm FROM multipart_uploads
         WHERE upload_id = ?1 AND bucket = ?2 AND key = ?3
         AND (?4 IS NULL OR initiator = ?4)",
            params![id, bucket.as_bytes(), key.as_bytes(), initiator],
            |row| catalog_algorithm(row, 0),
        )
        .optional()?
        .ok_or(Error::NoSuchUpload)
}

fn check_upload_size(
    catalog: &Connection,
    upload_id: [u8; 16],
    number: u16,
    len: u64,
) -> Result<(), Error> {
    let other_bytes: u64 = catalog.query_row(
        "SELECT COALESCE(SUM(len), 0) FROM multipart_parts
         WHERE upload_id = ?1 AND part_number != ?2",
        params![upload_id, number],
        |row| row.get(0),
    )?;
    if other_bytes + len > MAX_UPLOAD_BYTES {
        return Err(Error::EntityTooLarge);
    }
    Ok(())
}

pub(super) fn check_catalog_parts(catalog: &Connection) -> Result<(), Error> {
    let mut statement = catalog.prepare(
        "SELECT p.upload_id, p.part_number, p.generation, p.len, p.etag, p.last_modified,
                u.upload_id IS NOT NULL, o.generation IS NOT NULL
         FROM multipart_parts p
         LEFT JOIN multipart_uploads u ON u.upload_id = p.upload_id
         LEFT JOIN objects o ON o.generation = p.generation
         ORDER BY p.upload_id, p.part_number",
    )?;
    let mut rows = statement.query([])?;
    let mut previous_upload = None;
    let mut total_bytes = 0;
    while let Some(row) = rows.next()? {
        let upload_id: [u8; 16] = row.get(0)?;
        let number: u16 = row.get(1)?;
        let _: [u8; 16] = row.get(2)?;
        let len: u64 = row.get(3)?;
        let _: [u8; 16] = row.get(4)?;
        catalog_last_modified(row, 5)?;
        if !row.get::<_, bool>(6)? {
            return Err(invalid_catalog("multipart part refers to a missing upload"));
        }
        if row.get::<_, bool>(7)? {
            return Err(invalid_catalog(
                "multipart part generation is also an object",
            ));
        }
        if !(1..=MAX_PARTS).contains(&number) || len > MAX_PART_BYTES as u64 {
            return Err(invalid_catalog("invalid multipart part number or length"));
        }
        if previous_upload != Some(upload_id) {
            previous_upload = Some(upload_id);
            total_bytes = 0;
        }
        total_bytes += len;
        if total_bytes > MAX_UPLOAD_BYTES {
            return Err(invalid_catalog("multipart upload exceeds the size limit"));
        }
    }
    Ok(())
}

/// Validates the v8 checksum fields after validating the multipart rows.
pub(super) fn check_catalog_checksums(catalog: &Connection) -> Result<(), Error> {
    let mut statement = catalog.prepare(
        "SELECT u.checksum_algorithm, p.part_number, p.checksum
         FROM multipart_uploads u
         LEFT JOIN multipart_parts p ON p.upload_id = u.upload_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let algorithm = catalog_algorithm(row, 0)?;
        if row.get::<_, Option<u16>>(1)?.is_some()
            && catalog_checksum(row, 2)?.map(checksum_algorithm) != algorithm
        {
            return Err(invalid_catalog(
                "multipart part checksum differs from session algorithm",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_catalog_uploads(catalog: &Connection) -> Result<(), Error> {
    let mut statement = catalog.prepare(
        "SELECT u.bucket, u.key, u.initiator, u.initiated, u.content_type, u.content_encoding,
                u.upload_id, b.name IS NOT NULL
         FROM multipart_uploads u LEFT JOIN buckets b ON b.name = u.bucket",
    )?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += 1;
        if count > MAX_MULTIPART_UPLOADS {
            return Err(invalid_catalog("too many multipart uploads"));
        }
        if !row.get::<_, bool>(7)? {
            return Err(invalid_catalog(
                "multipart upload refers to a missing bucket",
            ));
        }
        let _: [u8; 16] = row.get(6)?;
        validate_metadata(
            db_text(row.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?,
            db_text(row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?)?,
            row.get_ref(2)?.as_str().map_err(rusqlite::Error::from)?,
            row.get_ref(4)?
                .as_str_or_null()
                .map_err(rusqlite::Error::from)?,
            io::ErrorKind::InvalidData,
        )?;
        last_modified_time(row.get(3)?)?;
        catalog_content_encoding(row, 5)?;
    }
    Ok(())
}

fn validate_metadata(
    bucket: &str,
    key: &str,
    initiator: &str,
    content_type: Option<&str>,
    error_kind: io::ErrorKind,
) -> Result<(), Error> {
    let invalid = |field| io::Error::new(error_kind, field).into();
    if bucket.is_empty() || bucket.len() > MAX_BUCKET_BYTES {
        return Err(invalid("invalid multipart bucket length"));
    }
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(invalid("invalid multipart key length"));
    }
    if !key.chars().all(|ch| {
        matches!(
            ch,
            '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'
        )
    }) {
        return Err(invalid("multipart key contains characters forbidden in XML 1.0"));
    }
    if initiator.is_empty()
        || initiator.len() > MAX_INITIATOR_BYTES
        || initiator.chars().any(char::is_control)
    {
        return Err(invalid("invalid multipart initiator"));
    }
    if content_type.is_some_and(|value| {
        value.len() > MAX_CONTENT_TYPE_BYTES
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
    }) {
        return Err(invalid("invalid multipart Content-Type"));
    }
    Ok(())
}

fn db_text(value: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(value).map_err(|_| invalid_catalog("invalid UTF-8 in multipart catalog"))
}

fn invalid_catalog(message: &str) -> Error {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn display_id(id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(id))
}

fn parse_id(id: &str) -> Option<[u8; 16]> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u128::from_str_radix(id, 16).ok().map(u128::to_be_bytes)
}

//! Catalog-backed multipart sessions. Each row owns an initiation timestamp
//! and metadata, and refers to a bucket through a restrictive foreign key.

use std::{io, time::SystemTime};

use rusqlite::{Connection, params};

use crate::{
    Error, Store, catalog_content_encoding, last_modified_time,
    listing::{MAX_BUCKET_BYTES, MAX_KEY_BYTES},
    require_bucket, unix_seconds, validate_content_encoding,
};

/// Maximum number of active multipart uploads on a node.
pub const MAX_MULTIPART_UPLOADS: usize = 32;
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

/// One active multipart session. The ID is 32 lowercase hexadecimal digits
/// encoding 16 random bytes, and the timestamp has whole-second precision.
#[derive(Debug, PartialEq, Eq)]
pub struct MultipartUploadInfo {
    pub key: String,
    pub upload_id: String,
    pub initiated: SystemTime,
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
                    "INSERT INTO multipart_uploads VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        id,
                        bucket.as_bytes(),
                        key.as_bytes(),
                        initiator,
                        seconds,
                        content_type,
                        content_encoding
                    ],
                )
                .and_then(|_| transaction.commit()))
        })??;
        Ok(display_id(id))
    }

    /// Removes a matching session. An operator can pass `None` to skip the
    /// initiator check. A missing session or a mismatch returns NoSuchUpload.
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
            "SELECT key, upload_id, initiated FROM multipart_uploads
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
            });
        }
        Ok(uploads)
    }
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

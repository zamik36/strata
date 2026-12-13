use std::fs::File;
use std::io::{self, Cursor, Read};
use std::sync::TryLockError;
use std::time::SystemTime;

use crc_fast::{CrcAlgorithm, Digest};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use strata_generation::Generation;
use tempfile::TempPath;

use super::{
    MAX_PART_BYTES, MAX_PARTS, MAX_UPLOAD_BYTES, MIN_PART_BYTES, MultipartAlgorithm,
    catalog_algorithm, invalid_catalog, parse_id, require_upload,
};
use crate::{
    Error, GenerationId, ObjectChecksum, ObjectMeta, StagedGeneration, Store, catalog_checksum,
    catalog_content_encoding, object_etag, sync_dir, unix_seconds,
};

/// One selected part in a completion request, with its raw plaintext MD5.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletedPart {
    pub number: u16,
    pub etag: [u8; 16],
}

#[derive(PartialEq, Eq)]
struct PartGeneration {
    id: GenerationId,
    len: u32,
    etag: [u8; 16],
    checksum: Option<ObjectChecksum>,
}

impl Store {
    /// Publishes an object assembled from the selected parts in ascending
    /// part-number order, then removes the session and all its part references.
    /// An operator can pass `None` to skip the initiator check. A simultaneous
    /// completion on this store returns `CompletionBusy`.
    pub fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
        parts: &[CompletedPart],
    ) -> Result<ObjectMeta, Error> {
        self.complete_multipart_upload_with_checksums(bucket, key, id, initiator, parts, &[])
            .map(|(meta, _)| meta)
    }

    /// Publishes an assembled object and returns its checksum. A checksummed
    /// session requires contiguous part numbers starting at 1 and one
    /// matching checksum per selected part, in the same order as `parts`.
    /// For an unchecksummed session, `checksums` must be empty.
    pub fn complete_multipart_upload_with_checksums(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        initiator: Option<&str>,
        parts: &[CompletedPart],
        checksums: &[ObjectChecksum],
    ) -> Result<(ObjectMeta, Option<ObjectChecksum>), Error> {
        let upload_id = parse_id(id).ok_or(Error::NoSuchUpload)?;
        if parts.is_empty() || parts.len() > usize::from(MAX_PARTS) {
            return Err(Error::InvalidPart);
        }
        if parts
            .iter()
            .any(|part| !(1..=MAX_PARTS).contains(&part.number))
        {
            return Err(Error::InvalidPart);
        }
        if parts
            .windows(2)
            .any(|pair| pair[0].number >= pair[1].number)
        {
            return Err(Error::InvalidPartOrder);
        }
        let _slot = self.completion.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::CompletionBusy,
            TryLockError::Poisoned(_) => io::Error::other("completion mutex is poisoned").into(),
        })?;

        let (content_type, content_encoding, algorithm, selected) = {
            let catalog = self.catalog()?;
            let (content_type, content_encoding, algorithm) = catalog
                .query_row(
                    "SELECT content_type, content_encoding, checksum_algorithm FROM multipart_uploads
                     WHERE upload_id = ?1 AND bucket = ?2 AND key = ?3
                     AND (?4 IS NULL OR initiator = ?4)",
                    params![upload_id, bucket.as_bytes(), key.as_bytes(), initiator],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            catalog_content_encoding(row, 1)?.map(str::to_owned),
                            catalog_algorithm(row, 2)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(Error::NoSuchUpload)?;
            if algorithm.is_some()
                && parts
                    .iter()
                    .enumerate()
                    .any(|(index, part)| usize::from(part.number) != index + 1)
            {
                return Err(Error::InvalidPartOrder);
            }
            let checksum_count = if algorithm.is_some() { parts.len() } else { 0 };
            if checksums.len() != checksum_count {
                return Err(Error::InvalidPart);
            }
            let selected = selected_generations(&catalog, upload_id, parts)?;
            if selected.iter().enumerate().any(|(index, part)| {
                let expected = checksums.get(index).copied();
                part.checksum != expected || expected.map(super::checksum_algorithm) != algorithm
            }) {
                return Err(Error::InvalidPart);
            }
            (content_type, content_encoding, algorithm, selected)
        };
        let mut composite = md5::Context::new();
        let mut layout = Vec::with_capacity(16 + selected.len() * 4);
        layout.resize(16, 0);
        let mut expected_len = 0;
        let mut largest_part = 0;
        for (index, part) in selected.iter().enumerate() {
            let part_len = part.len as usize;
            if part_len > MAX_PART_BYTES {
                return Err(invalid_catalog(
                    "multipart part length exceeds the size limit",
                ));
            }
            if part_len < MIN_PART_BYTES && index + 1 < selected.len() {
                return Err(Error::EntityTooSmall);
            }
            expected_len += u64::from(part.len);
            largest_part = largest_part.max(part_len);
            composite.consume(part.etag);
            layout.extend_from_slice(&part.len.to_le_bytes());
        }
        if expected_len > MAX_UPLOAD_BYTES {
            return Err(invalid_catalog(
                "selected parts exceed the multipart size limit",
            ));
        }
        layout[..16].copy_from_slice(&composite.finalize().0);

        let mut reader = PartReader {
            store: self,
            parts: &selected,
            decoded: Cursor::new(Vec::with_capacity(largest_part)),
            object_crc: algorithm.map(|algorithm| Digest::new(crc_algorithm(algorithm))),
            invalid_checksum: false,
        };
        let staged = self.stage_generation(&mut reader);
        if reader.invalid_checksum {
            return Err(Error::InvalidPart);
        }
        let StagedGeneration {
            file,
            id,
            len,
            etag,
        } = staged?;
        let checksum = algorithm
            .zip(reader.object_crc)
            .map(|(algorithm, digest)| object_checksum(algorithm, digest.finalize()));
        let client_etag = object_etag(etag.0, Some(&layout), len)?;
        storage_boundary!("complete.file_sync");
        file.as_file().sync_all()?;
        let mut unpublished = TempPath::try_from_path(self.persist_generation(file, id)?)?;
        storage_boundary!("complete.dir_sync");
        sync_dir(&self.generations)?;
        storage_boundary!("complete.before_publish");

        let mut catalog = self.catalog()?;
        let transaction = catalog.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if require_upload(&transaction, bucket, key, upload_id, initiator)? != algorithm
            || selected_generations(&transaction, upload_id, parts)? != selected
        {
            return Err(Error::InvalidPart);
        }
        let seconds = unix_seconds(SystemTime::now())?;
        transaction.execute(
            "INSERT INTO objects
                 (bucket, key, generation, len, etag, content_type, content_encoding,
                  last_modified, checksum, multipart_layout)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(bucket, key) DO UPDATE SET generation = excluded.generation,
                 len = excluded.len, etag = excluded.etag, content_type = excluded.content_type,
                 content_encoding = excluded.content_encoding, last_modified = excluded.last_modified,
                 checksum = excluded.checksum, multipart_layout = excluded.multipart_layout",
            params![
                bucket.as_bytes(), key.as_bytes(), id, len, etag.0, content_type,
                content_encoding, seconds, checksum.as_ref().map(ObjectChecksum::as_bytes), layout,
            ],
        )?;
        transaction.execute(
            "DELETE FROM multipart_uploads WHERE upload_id = ?1",
            [upload_id],
        )?;
        storage_boundary!("complete.before_commit");
        // A commit error can be ambiguous. GC reconciles retained files with the catalog.
        unpublished.disable_cleanup(true);
        transaction.commit()?;
        drop(catalog);
        storage_boundary!("complete.after_commit");
        Ok((
            ObjectMeta {
                len,
                etag: client_etag,
                content_type,
            },
            checksum,
        ))
    }
}

fn selected_generations(
    catalog: &Connection,
    upload_id: [u8; 16],
    parts: &[CompletedPart],
) -> Result<Vec<PartGeneration>, Error> {
    let mut statement = catalog.prepare(
        "SELECT generation, len, etag, checksum FROM multipart_parts
         WHERE upload_id = ?1 AND part_number = ?2",
    )?;
    parts
        .iter()
        .map(|part| {
            let generation = statement
                .query_row(params![upload_id, part.number], |row| {
                    Ok(PartGeneration {
                        id: row.get(0)?,
                        len: row.get(1)?,
                        etag: row.get(2)?,
                        checksum: catalog_checksum(row, 3)?,
                    })
                })
                .optional()?
                .ok_or(Error::InvalidPart)?;
            if generation.etag != part.etag {
                return Err(Error::InvalidPart);
            }
            Ok(generation)
        })
        .collect()
}

fn crc_algorithm(algorithm: MultipartAlgorithm) -> CrcAlgorithm {
    match algorithm {
        MultipartAlgorithm::Crc32 => CrcAlgorithm::Crc32IsoHdlc,
        MultipartAlgorithm::Crc64Nvme => CrcAlgorithm::Crc64Nvme,
    }
}

fn object_checksum(algorithm: MultipartAlgorithm, crc: u64) -> ObjectChecksum {
    match algorithm {
        MultipartAlgorithm::Crc32 => ObjectChecksum::Crc32((crc as u32).to_be_bytes()),
        MultipartAlgorithm::Crc64Nvme => ObjectChecksum::Crc64Nvme(crc.to_be_bytes()),
    }
}

/// Reuses a single plaintext buffer. Each part is verified before passing its
/// bytes to the encoder, including a zero-length final part.
struct PartReader<'a> {
    store: &'a Store,
    parts: &'a [PartGeneration],
    decoded: Cursor<Vec<u8>>,
    object_crc: Option<Digest>,
    invalid_checksum: bool,
}

impl Read for PartReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        while self.decoded.position() >= self.decoded.get_ref().len() as u64 {
            let Some((part, remaining)) = self.parts.split_first() else {
                return Ok(0);
            };
            let mut generation =
                Generation::open(File::open(self.store.generation_path(part.id))?)?;
            let len = u64::from(part.len);
            if generation.len() != len || generation.id() != Some(part.id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multipart part generation ID or length differs from catalog",
                ));
            }
            let decoded = self.decoded.get_mut();
            decoded.clear();
            generation.copy_range(0..len, &mut *decoded)?;
            if md5::compute(decoded.as_slice()).0 != part.etag {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multipart part MD5 differs from catalog",
                ));
            }
            if let Some(expected) = part.checksum {
                let algorithm = super::checksum_algorithm(expected);
                let mut digest = Digest::new(crc_algorithm(algorithm));
                digest.update(decoded);
                if object_checksum(algorithm, digest.finalize()) != expected {
                    self.invalid_checksum = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "multipart part CRC differs from catalog",
                    ));
                }
                if let Some(object_crc) = self.object_crc.as_mut() {
                    match expected {
                        ObjectChecksum::Crc32(bytes) => object_crc.update(&bytes),
                        ObjectChecksum::Crc64Nvme(_) => object_crc.update(decoded),
                    }
                }
            }
            self.decoded.set_position(0);
            self.parts = remaining;
        }
        self.decoded.read(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_both_multipart_checksum_profiles() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("bucket").unwrap();
        let first = vec![b'a'; MIN_PART_BYTES];
        let payloads = [first.as_slice(), b""];
        for (key, algorithm) in [
            ("composite", MultipartAlgorithm::Crc32),
            ("full", MultipartAlgorithm::Crc64Nvme),
        ] {
            let id = store
                .create_multipart_upload_with_checksum(
                    "bucket",
                    key,
                    "writer",
                    None,
                    None,
                    Some(algorithm),
                )
                .unwrap();
            assert_eq!(
                store
                    .list_parts_with_checksum("bucket", key, &id, None)
                    .unwrap(),
                (Some(algorithm), vec![]),
            );
            let mut selected = Vec::new();
            let mut checksums = Vec::new();
            let mut expected = Digest::new(crc_algorithm(algorithm));
            for (number, payload) in (1..).zip(payloads) {
                let mut digest = Digest::new(crc_algorithm(algorithm));
                digest.update(payload);
                let checksum = object_checksum(algorithm, digest.finalize());
                let part = store
                    .upload_part_with_checksum(
                        "bucket",
                        key,
                        &id,
                        None,
                        number,
                        payload,
                        Some(checksum),
                    )
                    .unwrap();
                selected.push(CompletedPart {
                    number,
                    etag: part.etag,
                });
                checksums.push(checksum);
                match algorithm {
                    MultipartAlgorithm::Crc32 => expected.update(checksum.as_bytes()),
                    MultipartAlgorithm::Crc64Nvme => expected.update(payload),
                }
            }
            let complete = |parts, checksums| {
                store.complete_multipart_upload_with_checksums(
                    "bucket", key, &id, None, parts, checksums,
                )
            };
            assert!(matches!(
                complete(&selected[1..], &checksums[1..]),
                Err(Error::InvalidPartOrder),
            ));
            assert!(matches!(complete(&selected, &[]), Err(Error::InvalidPart)));
            let expected = Some(object_checksum(algorithm, expected.finalize()));
            assert_eq!(complete(&selected, &checksums).unwrap().1, expected);
            assert_eq!(store.get("bucket", key).unwrap().checksum(), expected);
        }
    }

    #[test]
    fn rejects_inconsistent_and_incorrect_part_checksums() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("bucket").unwrap();
        let id = store
            .create_multipart_upload_with_checksum(
                "bucket",
                "key",
                "writer",
                None,
                None,
                Some(MultipartAlgorithm::Crc32),
            )
            .unwrap();
        let upload = |checksum| {
            store.upload_part_with_checksum("bucket", "key", &id, None, 1, b"123456789", checksum)
        };
        assert!(matches!(upload(None), Err(Error::InvalidPart)));
        assert!(matches!(
            upload(Some(ObjectChecksum::Crc64Nvme([0; 8]))),
            Err(Error::InvalidPart)
        ));
        let wrong = ObjectChecksum::Crc32([0; 4]);
        let correct = ObjectChecksum::Crc32(0xcbf4_3926_u32.to_be_bytes());
        let part = upload(Some(wrong)).unwrap();
        let parts = [CompletedPart {
            number: 1,
            etag: part.etag,
        }];
        let complete = |checksum| {
            store.complete_multipart_upload_with_checksums(
                "bucket",
                "key",
                &id,
                None,
                &parts,
                &[checksum],
            )
        };
        assert!(matches!(complete(correct), Err(Error::InvalidPart)));
        assert!(matches!(complete(wrong), Err(Error::InvalidPart)));
        upload(Some(correct)).unwrap();
        assert_eq!(
            complete(correct).unwrap().1,
            Some(ObjectChecksum::Crc32(0xee4c_6550_u32.to_be_bytes())),
        );
    }

    #[test]
    fn publishes_selected_parts_and_preserves_etag_across_reopen() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("bucket").unwrap();
        let id = store
            .create_multipart_upload("bucket", "key", "writer", Some("text/plain"), Some("gzip"))
            .unwrap();
        let large = vec![b'a'; MIN_PART_BYTES + 1];
        let first = store
            .upload_part("bucket", "key", &id, None, 2, &large)
            .unwrap();
        store
            .upload_part("bucket", "key", &id, None, 3, b"skip")
            .unwrap();
        let tail = store
            .upload_part("bucket", "key", &id, None, 4, b"tail")
            .unwrap();
        let selected = [
            CompletedPart {
                number: 2,
                etag: first.etag,
            },
            CompletedPart {
                number: 4,
                etag: tail.etag,
            },
        ];
        let expected = format!("{:x}-2", md5::compute([first.etag, tail.etag].concat()));
        assert_eq!(
            store
                .complete_multipart_upload("bucket", "key", &id, Some("writer"), &selected)
                .unwrap()
                .etag,
            expected,
        );
        assert!(matches!(
            store.list_parts("bucket", "key", &id, None),
            Err(Error::NoSuchUpload)
        ));
        drop(store);

        let store = Store::open(root.path()).unwrap();
        let mut object = store.get("bucket", "key").unwrap();
        assert_eq!(object.meta.etag, expected);
        assert_eq!(object.meta.content_type.as_deref(), Some("text/plain"));
        assert_eq!(object.content_encoding(), Some("gzip"));
        assert_eq!(object.checksum(), None);
        let boundary = large.len() as u64;
        let mut bytes = Vec::new();
        object
            .copy_range(boundary - 2..boundary + 4, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"aatail");
        store.put("bucket", "key", &b"new"[..], None).unwrap();
        assert_eq!(
            store.get("bucket", "key").unwrap().meta.etag,
            format!("{:x}", md5::compute(b"new"))
        );
    }

    #[test]
    fn rejects_invalid_selection_and_checks_part_md5() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(root.path()).unwrap();
        store.create_bucket("bucket").unwrap();
        let id = store
            .create_multipart_upload("bucket", "key", "writer", None, None)
            .unwrap();
        let part = store
            .upload_part("bucket", "key", &id, None, 1, b"x")
            .unwrap();
        let empty = store
            .upload_part("bucket", "key", &id, None, 2, b"")
            .unwrap();
        let first = CompletedPart {
            number: 1,
            etag: part.etag,
        };
        let last = CompletedPart {
            number: 2,
            etag: empty.etag,
        };
        let complete = |parts: &[CompletedPart]| {
            store.complete_multipart_upload("bucket", "key", &id, None, parts)
        };
        assert!(matches!(
            complete(&[last, first]),
            Err(Error::InvalidPartOrder)
        ));
        assert!(matches!(
            complete(&[first, last]),
            Err(Error::EntityTooSmall)
        ));
        assert!(matches!(
            complete(&[CompletedPart { number: 3, ..last }]),
            Err(Error::InvalidPart)
        ));
        assert!(matches!(
            complete(&[CompletedPart {
                etag: [0; 16],
                ..first
            }]),
            Err(Error::InvalidPart)
        ));
        store
            .catalog()
            .unwrap()
            .execute(
                "UPDATE multipart_parts SET etag = ?1 WHERE part_number = 1",
                [[0_u8; 16]],
            )
            .unwrap();
        assert!(
            matches!(complete(&[CompletedPart { etag: [0; 16], ..first }]), Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(complete(&[last]).unwrap().len, 0);
    }
}

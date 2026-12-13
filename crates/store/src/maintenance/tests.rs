use std::io::{Cursor, SeekFrom};
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::{
    CompletedPart, ObjectChecksum, PutCondition, Store,
    listing::{ListEntry, ListObjects},
    tests::{LEGACY_PAYLOAD, write_legacy_store},
};

const CATALOG_DIGEST_OFFSET: usize = MAGIC.len();
const GENERATION_ID_OFFSET: usize = CATALOG_DIGEST_OFFSET + 8 + blake3::OUT_LEN;
const GENERATION_DIGEST_OFFSET: usize = GENERATION_ID_OFFSET + size_of::<GenerationId>();

fn store_with_object(root: &Path) {
    let store = Store::open(root).unwrap();
    store.create_bucket("bucket").unwrap();
    store
        .put(
            "bucket",
            "key",
            Cursor::new(vec![b'x'; 256 * 1024 + 19]),
            Some("text/plain"),
        )
        .unwrap();
}

fn snapshot_with_object(root: &Path) -> PathBuf {
    let source = root.join("source");
    store_with_object(&source);
    let snapshot = root.join("snapshot");
    export(&source, &snapshot).unwrap();
    snapshot
}

#[test]
fn snapshot_round_trip_preserves_verified_crcs() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let store = std::sync::Arc::new(Store::open(&source).unwrap());
    store.create_bucket("b").unwrap();
    let checksums = [
        (
            "crc32",
            ObjectChecksum::Crc32(0xcbf4_3926_u32.to_be_bytes()),
        ),
        (
            "crc64nvme",
            ObjectChecksum::Crc64Nvme(0xae8b_1486_0a79_9888_u64.to_be_bytes()),
        ),
    ];
    for (key, checksum) in checksums {
        store
            .begin_put("b", key, None)
            .unwrap()
            .finish_with_checksum(b"123456789".as_slice(), None, None, Some(checksum))
            .unwrap();
    }
    drop(store);

    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();
    let restored = dir.path().join("restored");
    restore(&snapshot, &restored).unwrap();
    let store = Store::open(&restored).unwrap();
    for (key, checksum) in checksums {
        assert_eq!(store.get("b", key).unwrap().checksum(), Some(checksum));
    }
}

fn generation(root: &Path) -> PathBuf {
    fs::read_dir(root.join(GENERATIONS_DIR))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

fn update_manifest_digest(snapshot: &Path, file: &Path, offset: usize) {
    let bytes = fs::read(file).unwrap();
    let mut manifest = OpenOptions::new()
        .write(true)
        .open(snapshot.join(MANIFEST))
        .unwrap();
    manifest.seek(SeekFrom::Start(offset as u64)).unwrap();
    FileDigest {
        len: bytes.len() as u64,
        hash: *blake3::hash(&bytes).as_bytes(),
    }
    .write(&mut manifest)
    .unwrap();
}

fn change_generation_mtime(path: &Path, time: SystemTime) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

#[test]
fn export_of_closed_legacy_store_records_source_mtime() {
    for version in [LEGACY_SCHEMA_VERSION, CONTENT_ENCODING_SCHEMA_VERSION] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let source_file = write_legacy_store(&source, version);
        let original = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
        let newer = original + Duration::from_secs(100);
        change_generation_mtime(&source_file, original);
        let catalog_before = fs::read(source.join(CATALOG_FILE)).unwrap();

        let snapshot = dir.path().join("snapshot");
        export(&source, &snapshot).unwrap();
        assert_eq!(fs::read(source.join(CATALOG_FILE)).unwrap(), catalog_before);
        assert_eq!(
            fs::metadata(source_file).unwrap().modified().unwrap(),
            original
        );
        assert_eq!(&fs::read(snapshot.join(MANIFEST)).unwrap()[..4], &MAGIC);
        change_generation_mtime(&generation(&snapshot), newer);

        let restored = dir.path().join("restored");
        restore(&snapshot, &restored).unwrap();
        export(&restored, &dir.path().join("second-snapshot")).unwrap();
        change_generation_mtime(&generation(&restored), newer);
        let reader = Store::open(&restored).unwrap().get("b", "k").unwrap();
        assert_eq!(reader.last_modified(), original);
        assert_eq!(
            reader.content_encoding(),
            (version == CONTENT_ENCODING_SCHEMA_VERSION).then_some("identity")
        );
    }
}

#[test]
fn historical_snapshots_keep_the_time_visible_in_the_snapshot() {
    for (version, magic) in [
        (LEGACY_SCHEMA_VERSION, LEGACY_MAGIC),
        (CONTENT_ENCODING_SCHEMA_VERSION, CONTENT_ENCODING_MAGIC),
        (LAST_MODIFIED_SCHEMA_VERSION, LAST_MODIFIED_MAGIC),
        (CHECKSUM_SCHEMA_VERSION, CHECKSUM_MAGIC),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let snapshot = dir.path().join("snapshot");
        let source_file = write_legacy_store(&source, version);
        let catalog = fs::read(source.join(CATALOG_FILE)).unwrap();
        let encoded = fs::read(&source_file).unwrap();
        let file_name = source_file.file_name().unwrap();
        let snapshot_file = snapshot.join(GENERATIONS_DIR).join(file_name);
        fs::create_dir_all(snapshot.join(GENERATIONS_DIR)).unwrap();
        fs::write(snapshot.join(CATALOG_FILE), &catalog).unwrap();
        fs::write(&snapshot_file, &encoded).unwrap();
        let observed = UNIX_EPOCH + Duration::from_secs(1_234_567_891);
        let observed_with_fraction = observed + Duration::from_millis(750);
        change_generation_mtime(&snapshot_file, observed_with_fraction);

        // All manifest versions use the same file records after the header.
        let mut manifest = magic.to_vec();
        let append_digest = |data: &[u8], manifest: &mut Vec<u8>| {
            FileDigest {
                len: data.len() as u64,
                hash: *blake3::hash(data).as_bytes(),
            }
            .write(manifest)
            .unwrap();
        };
        append_digest(&catalog, &mut manifest);
        let id = u128::from_str_radix(file_name.to_str().unwrap().trim_end_matches(".gen"), 16)
            .unwrap()
            .to_be_bytes();
        manifest.extend(id);
        append_digest(&encoded, &mut manifest);
        fs::write(snapshot.join(MANIFEST), &manifest).unwrap();

        let restored = dir.path().join("restored");
        restore(&snapshot, &restored).unwrap();
        change_generation_mtime(&generation(&restored), observed + Duration::from_secs(100));
        let store = Store::open(&restored).unwrap();
        let mut reader = store.get("b", "k").unwrap();
        let expected = if version >= LAST_MODIFIED_SCHEMA_VERSION {
            UNIX_EPOCH + Duration::from_secs(1_234_567_890)
        } else {
            observed
        };
        assert_eq!(reader.last_modified(), expected);
        assert_eq!(
            reader.content_encoding(),
            (version >= CONTENT_ENCODING_SCHEMA_VERSION).then_some("identity")
        );
        assert_eq!(reader.checksum(), None);
        let mut plaintext = Vec::new();
        reader
            .copy_range(0..reader.meta.len, &mut plaintext)
            .unwrap();
        assert_eq!(plaintext, LEGACY_PAYLOAD);
        assert_eq!(fs::read(snapshot.join(MANIFEST)).unwrap(), manifest);
        assert_eq!(fs::read(snapshot.join(CATALOG_FILE)).unwrap(), catalog);
        assert_eq!(fs::read(&snapshot_file).unwrap(), encoded);
        assert_eq!(
            fs::metadata(snapshot_file).unwrap().modified().unwrap(),
            observed_with_fraction
        );
        assert_eq!(fs::read_dir(snapshot).unwrap().count(), 3);
    }
}

#[test]
fn v5_snapshot_and_store_preserve_an_active_upload_when_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    store_with_object(&source);
    let store = Store::open(&source).unwrap();
    let id = store
        .create_multipart_upload("bucket", "pending", "owner", Some("text/plain"), None)
        .unwrap();
    drop(store);
    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();

    for root in [&source, &snapshot] {
        let catalog = Connection::open(root.join(CATALOG_FILE)).unwrap();
        catalog
            .execute_batch(
                "ALTER TABLE objects DROP COLUMN multipart_layout;
                 ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm;
                 DROP TABLE multipart_parts; PRAGMA user_version = 5",
            )
            .unwrap();
        catalog.close().unwrap();
    }
    let manifest = snapshot.join(MANIFEST);
    let mut bytes = fs::read(&manifest).unwrap();
    bytes[..MAGIC.len()].copy_from_slice(&MULTIPART_MAGIC);
    fs::write(&manifest, bytes).unwrap();
    update_manifest_digest(
        &snapshot,
        &snapshot.join(CATALOG_FILE),
        CATALOG_DIGEST_OFFSET,
    );

    assert_eq!(gc(&source, true).unwrap(), GcReport::default());
    let upgraded = dir.path().join("upgraded");
    export(&source, &upgraded).unwrap();
    for (name, snapshot) in [("restored-v5", &snapshot), ("restored-v8", &upgraded)] {
        let restored = dir.path().join(name);
        restore(snapshot, &restored).unwrap();
        let catalog = Connection::open(restored.join(CATALOG_FILE)).unwrap();
        assert_eq!(
            check_catalog_version(&catalog).unwrap(),
            MULTIPART_CHECKSUM_SCHEMA_VERSION
        );
        drop(catalog);
        let store = Store::open(&restored).unwrap();
        assert!(store.get("bucket", "key").is_ok());
        assert!(
            store
                .list_parts("bucket", "pending", &id, Some("owner"))
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn v6_snapshot_preserves_live_parts_and_gc_collects_replaced_and_aborted_parts() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    store_with_object(&source);
    let store = Store::open(&source).unwrap();
    let id = store
        .create_multipart_upload("bucket", "pending", "owner", None, None)
        .unwrap();
    store
        .upload_part("bucket", "pending", &id, Some("owner"), 3, b"old")
        .unwrap();
    store
        .upload_part("bucket", "pending", &id, Some("owner"), 3, b"new")
        .unwrap();
    store
        .upload_part("bucket", "pending", &id, Some("owner"), 1, b"")
        .unwrap();
    let expected = store
        .list_parts("bucket", "pending", &id, Some("owner"))
        .unwrap();
    drop(store);

    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();
    for root in [&source, &snapshot] {
        let catalog = Connection::open(root.join(CATALOG_FILE)).unwrap();
        catalog
            .execute_batch(
                "ALTER TABLE objects DROP COLUMN multipart_layout;
                 ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm;
                 ALTER TABLE multipart_parts DROP COLUMN checksum;
                 PRAGMA user_version = 6",
            )
            .unwrap();
        catalog.close().unwrap();
    }
    let manifest = snapshot.join(MANIFEST);
    let mut bytes = fs::read(&manifest).unwrap();
    bytes[..PARTS_MAGIC.len()].copy_from_slice(&PARTS_MAGIC);
    fs::write(&manifest, bytes).unwrap();
    update_manifest_digest(
        &snapshot,
        &snapshot.join(CATALOG_FILE),
        CATALOG_DIGEST_OFFSET,
    );

    let dry_run = gc(&source, false).unwrap();
    assert_eq!(dry_run.candidates, 1);
    let upgraded = dir.path().join("upgraded");
    export(&source, &upgraded).unwrap();
    assert_eq!(
        fs::read_dir(snapshot.join(GENERATIONS_DIR))
            .unwrap()
            .count(),
        3
    );
    for (name, snapshot, magic) in [
        ("restored-v6", &snapshot, PARTS_MAGIC),
        ("restored-v8", &upgraded, MAGIC),
    ] {
        let mut manifest = BufReader::new(open_file(&snapshot.join(MANIFEST)).unwrap());
        assert_eq!(read_array(&mut manifest).unwrap(), magic);
        FileDigest::read(&mut manifest).unwrap();
        let ids: Vec<GenerationId> = (0..3)
            .map(|_| {
                let id = read_array(&mut manifest).unwrap();
                FileDigest::read(&mut manifest).unwrap();
                id
            })
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(manifest.read(&mut [0]).unwrap(), 0);

        let restored = dir.path().join(name);
        restore(snapshot, &restored).unwrap();
        assert_eq!(gc(&restored, true).unwrap(), GcReport::default());
        let store = Store::open(&restored).unwrap();
        assert!(store.get("bucket", "key").is_ok());
        assert_eq!(
            store
                .list_parts("bucket", "pending", &id, Some("owner"))
                .unwrap(),
            expected,
        );
    }

    assert_eq!(gc(&source, true).unwrap(), dry_run);
    let store = Store::open(&source).unwrap();
    store
        .abort_multipart_upload("bucket", "pending", &id, Some("owner"))
        .unwrap();
    drop(store);
    assert_eq!(gc(&source, true).unwrap().candidates, 2);
    assert_eq!(gc(&source, true).unwrap(), GcReport::default());
    assert!(Store::open(&source).unwrap().get("bucket", "key").is_ok());
}

#[test]
fn legacy_file_with_matching_payload_cannot_replace_a_sealed_part_or_completed_object() {
    for complete in [false, true] {
        check_legacy_replacement(complete);
    }
}

fn check_legacy_replacement(complete: bool) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    let id = store
        .create_multipart_upload("bucket", "pending", "owner", None, None)
        .unwrap();
    let part = store
        .upload_part("bucket", "pending", &id, None, 1, b"")
        .unwrap();
    if complete {
        store
            .complete_multipart_upload(
                "bucket",
                "pending",
                &id,
                None,
                &[CompletedPart {
                    number: 1,
                    etag: part.etag,
                }],
            )
            .unwrap();
    }
    drop(store);
    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();

    // Valid empty v1 generation with the same length and MD5, but no ID.
    let mut legacy = b"STG\x01".to_vec();
    legacy.extend(0_u64.to_le_bytes());
    legacy.extend(*blake3::hash(&legacy).as_bytes());
    assert!(Generation::open(Cursor::new(&legacy)).unwrap().is_empty());
    let active = generation(&snapshot);
    fs::write(
        source
            .join(GENERATIONS_DIR)
            .join(active.file_name().unwrap()),
        &legacy,
    )
    .unwrap();
    fs::write(&active, legacy).unwrap();
    update_manifest_digest(&snapshot, &active, GENERATION_DIGEST_OFFSET);
    if complete {
        let store = Store::open(&source).unwrap();
        assert!(matches!(
            store.get("bucket", "pending"),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
    }
    let orphan = source.join(GENERATIONS_DIR).join(".put-Ab12Cd");
    fs::write(&orphan, b"orphan").unwrap();
    let dest = dir.path().join("dest");
    for result in [
        gc(&source, true).map(|_| ()),
        export(&source, &dest),
        restore(&snapshot, &dest),
    ] {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("generation ID differs")
        );
    }
    assert!(orphan.exists());
    assert!(!dest.exists());
}

fn v7_snapshot(root: &Path) -> (PathBuf, String) {
    let source = root.join("source");
    let expected_etag = {
        let store = Store::open(&source).unwrap();
        store.create_bucket("bucket").unwrap();
        let id = store
            .create_multipart_upload("bucket", "key", "owner", None, None)
            .unwrap();
        let part = store
            .upload_part("bucket", "key", &id, None, 1, b"data")
            .unwrap();
        let parts = [CompletedPart {
            number: part.number,
            etag: part.etag,
        }];
        store
            .complete_multipart_upload("bucket", "key", &id, None, &parts)
            .unwrap()
            .etag
    };
    let snapshot = root.join("v7");
    export(&source, &snapshot).unwrap();
    let catalog_path = snapshot.join(CATALOG_FILE);
    let catalog = Connection::open(&catalog_path).unwrap();
    catalog
        .execute_batch(
            "ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm;
         ALTER TABLE multipart_parts DROP COLUMN checksum;
         PRAGMA user_version = 7",
        )
        .unwrap();
    catalog.close().unwrap();
    let manifest = snapshot.join(MANIFEST);
    let mut bytes = fs::read(&manifest).unwrap();
    bytes[..COMPLETE_MAGIC.len()].copy_from_slice(&COMPLETE_MAGIC);
    fs::write(&manifest, bytes).unwrap();
    update_manifest_digest(&snapshot, &catalog_path, CATALOG_DIGEST_OFFSET);
    (snapshot, expected_etag)
}

#[test]
fn v7_snapshot_with_completed_object_restores_as_v8() {
    let dir = tempfile::tempdir().unwrap();
    let (snapshot, expected_etag) = v7_snapshot(dir.path());
    let restored = dir.path().join("restored");
    restore(&snapshot, &restored).unwrap();
    let catalog = Connection::open(restored.join(CATALOG_FILE)).unwrap();
    assert_eq!(
        check_catalog_version(&catalog).unwrap(),
        MULTIPART_CHECKSUM_SCHEMA_VERSION
    );
    catalog.close().unwrap();
    let store = Store::open(&restored).unwrap();
    let reader = store.get("bucket", "key").unwrap();
    assert_eq!(reader.meta.etag, expected_etag);
    assert_eq!(reader.checksum(), None);
}

#[test]
fn v7_multipart_crc_is_rejected_before_upgrade_or_cleanup() {
    for width in [4, 8] {
        let dir = tempfile::tempdir().unwrap();
        let (snapshot, _) = v7_snapshot(dir.path());
        let path = snapshot.join(CATALOG_FILE);
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE objects SET checksum = zeroblob(?1)", [width])
            .unwrap();
        db.close().unwrap();
        update_manifest_digest(&snapshot, &path, CATALOG_DIGEST_OFFSET);
        let destination = dir.path().join("destination");
        assert!(matches!(
            restore(&snapshot, &destination),
            Err(Error::IncompatibleCatalog)
        ));
        assert!(!destination.exists());
        fs::remove_file(snapshot.join(MANIFEST)).unwrap();
        let candidate = snapshot.join(GENERATIONS_DIR).join(".put-abcdef");
        fs::write(&candidate, b"orphan").unwrap();
        assert!(matches!(
            Store::open(&snapshot),
            Err(Error::IncompatibleCatalog)
        ));
        assert!(matches!(
            export(&snapshot, &destination),
            Err(Error::IncompatibleCatalog)
        ));
        assert!(matches!(
            gc(&snapshot, true),
            Err(Error::IncompatibleCatalog)
        ));
        assert!(!destination.exists());
        assert!(candidate.exists());
        assert_eq!(
            check_catalog_version(&Connection::open(path).unwrap()).unwrap(),
            7
        );
    }
}

#[test]
fn v8_preserves_and_validates_live_and_completed_multipart_checksums() {
    for tail in [b"".as_slice(), b"final part"] {
        check_v8_multipart_checksums(tail);
    }
}

fn check_v8_multipart_checksums(tail: &[u8]) {
    use crate::MultipartAlgorithm;

    for (algorithm, crc_algorithm) in [
        (MultipartAlgorithm::Crc32, CrcAlgorithm::Crc32IsoHdlc),
        (MultipartAlgorithm::Crc64Nvme, CrcAlgorithm::Crc64Nvme),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let store = Store::open(&source).unwrap();
        store.create_bucket("bucket").unwrap();
        let id = store
            .create_multipart_upload_with_checksum(
                "bucket",
                "key",
                "owner",
                None,
                None,
                Some(algorithm),
            )
            .unwrap();
        let active = store
            .create_multipart_upload_with_checksum(
                "bucket",
                "pending",
                "owner",
                None,
                None,
                Some(algorithm),
            )
            .unwrap();
        let body = vec![b'x'; multipart::MIN_PART_BYTES + 3];
        let body_crc = crc_fast::checksum(crc_algorithm, &body);
        let checksum_for = |crc: u64| match algorithm {
            MultipartAlgorithm::Crc32 => ObjectChecksum::Crc32((crc as u32).to_be_bytes()),
            MultipartAlgorithm::Crc64Nvme => ObjectChecksum::Crc64Nvme(crc.to_be_bytes()),
        };
        let tail_crc = crc_fast::checksum(crc_algorithm, tail);
        let part_checksums = [body_crc, tail_crc].map(checksum_for);
        let parts = [body.as_slice(), tail]
            .into_iter()
            .zip(part_checksums)
            .enumerate()
            .map(|(index, (bytes, checksum))| {
                let part = store
                    .upload_part_with_checksum(
                        "bucket",
                        "key",
                        &id,
                        None,
                        (index + 1) as u16,
                        bytes,
                        Some(checksum),
                    )
                    .unwrap();
                CompletedPart {
                    number: part.number,
                    etag: part.etag,
                }
            })
            .collect::<Vec<_>>();
        let pending_bytes = b"active part";
        let pending_checksum = checksum_for(crc_fast::checksum(crc_algorithm, pending_bytes));
        store
            .upload_part_with_checksum(
                "bucket",
                "pending",
                &active,
                None,
                1,
                pending_bytes,
                Some(pending_checksum),
            )
            .unwrap();
        let expected = match algorithm {
            MultipartAlgorithm::Crc32 => {
                let mut composite = [0; 8];
                composite[..4].copy_from_slice(&(body_crc as u32).to_be_bytes());
                composite[4..].copy_from_slice(&(tail_crc as u32).to_be_bytes());
                let crc = crc_fast::checksum(crc_algorithm, &composite) as u32;
                ObjectChecksum::Crc32(crc.to_be_bytes())
            }
            MultipartAlgorithm::Crc64Nvme => {
                let full = [body.as_slice(), tail].concat();
                checksum_for(crc_fast::checksum(crc_algorithm, &full))
            }
        };
        let (_, actual) = store
            .complete_multipart_upload_with_checksums(
                "bucket",
                "key",
                &id,
                None,
                &parts,
                &part_checksums,
            )
            .unwrap();
        assert_eq!(actual, Some(expected));
        drop(store);

        let snapshot = dir.path().join("snapshot");
        export(&source, &snapshot).unwrap();
        let restored = dir.path().join("restored");
        restore(&snapshot, &restored).unwrap();
        let store = Store::open(&restored).unwrap();
        assert_eq!(
            store.get("bucket", "key").unwrap().checksum(),
            Some(expected)
        );
        assert_eq!(
            store
                .list_parts("bucket", "pending", &active, None)
                .unwrap()[0]
                .checksum,
            Some(pending_checksum)
        );
        drop(store);
        assert_eq!(gc(&restored, true).unwrap(), GcReport::default());

        // Change only a checksum byte and refresh the unkeyed catalog digest so
        // restore reaches plaintext verification.
        for (index, table) in ["multipart_parts", "objects"].into_iter().enumerate() {
            for root in [&source, &snapshot] {
                let path = root.join(CATALOG_FILE);
                let catalog = Connection::open(&path).unwrap();
                let original: Vec<u8> = catalog
                    .query_row(&format!("SELECT checksum FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                let mut bad = original.clone();
                bad[0] ^= 1;
                let update = format!("UPDATE {table} SET checksum = ?1");
                catalog.execute(&update, [bad]).unwrap();
                catalog.close().unwrap();
                let dest = dir.path().join(format!("damaged-{index}"));
                if root == &source {
                    for result in [gc(root, true).map(|_| ()), export(root, &dest)] {
                        assert!(
                            result
                                .unwrap_err()
                                .to_string()
                                .contains("generation CRC differs")
                        );
                    }
                    assert_eq!(
                        fs::read_dir(source.join(GENERATIONS_DIR)).unwrap().count(),
                        4
                    );
                } else {
                    update_manifest_digest(root, &path, CATALOG_DIGEST_OFFSET);
                    assert!(
                        restore(root, &dest)
                            .unwrap_err()
                            .to_string()
                            .contains("generation CRC differs")
                    );
                }
                assert!(!dest.exists());
                let catalog = Connection::open(&path).unwrap();
                catalog.execute(&update, [original]).unwrap();
                catalog.close().unwrap();
                if root == &snapshot {
                    update_manifest_digest(root, &path, CATALOG_DIGEST_OFFSET);
                }
            }
        }
    }
}

#[test]
fn completed_objects_preserve_etags_and_offline_checks_reject_corrupt_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    let id = store
        .create_multipart_upload("bucket", "key", "owner", None, None)
        .unwrap();
    let body = vec![b'x'; multipart::MIN_PART_BYTES + 3];
    let first = store
        .upload_part("bucket", "key", &id, None, 2, &body)
        .unwrap();
    let last = store
        .upload_part("bucket", "key", &id, None, 7, b"")
        .unwrap();
    let parts = [first, last].map(|part| CompletedPart {
        number: part.number,
        etag: part.etag,
    });
    let completed = store
        .complete_multipart_upload("bucket", "key", &id, None, &parts)
        .unwrap();
    drop(store);

    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();
    assert_eq!(gc(&source, true).unwrap().candidates, 2);
    assert_eq!(gc(&source, true).unwrap(), GcReport::default());
    let restored = dir.path().join("restored");
    restore(&snapshot, &restored).unwrap();
    let store = Store::open(&restored).unwrap();
    let page = store
        .list_objects(
            "bucket",
            ListObjects {
                prefix: "",
                group_by_slash: false,
                start_after: None,
                after: None,
                limit: 1,
            },
        )
        .unwrap();
    let [ListEntry::Object(listed)] = page.entries.as_slice() else {
        panic!("expected the completed object");
    };
    assert_eq!(listed.etag, completed.etag);
    assert_eq!(
        store.get("bucket", "key").unwrap().meta.etag,
        completed.etag
    );
    let plaintext_etag = format!("{:x}", md5::compute(&body));
    assert!(matches!(
        store.put_conditional(
            "bucket",
            "key",
            &b"new"[..],
            None,
            PutCondition::IfMatch(&plaintext_etag)
        ),
        Err(Error::PreconditionFailed)
    ));
    let replaced = store
        .put_conditional(
            "bucket",
            "key",
            &b"new"[..],
            None,
            PutCondition::IfMatch(&listed.etag),
        )
        .unwrap();
    assert_eq!(replaced.etag, format!("{:x}", md5::compute(b"new")));
    assert_eq!(store.get("bucket", "key").unwrap().meta.etag, replaced.etag);

    let catalog = Connection::open(source.join(CATALOG_FILE)).unwrap();
    let layout: Vec<u8> = catalog
        .query_row("SELECT multipart_layout FROM objects", [], |row| row.get(0))
        .unwrap();
    catalog.close().unwrap();
    let mut wrong_boundaries = layout.clone();
    // Keep length and count valid but move the final byte into the second part.
    wrong_boundaries[16..20].copy_from_slice(&((body.len() - 1) as u32).to_le_bytes());
    wrong_boundaries[20..24].copy_from_slice(&1_u32.to_le_bytes());
    let orphan = source.join(GENERATIONS_DIR).join(".put-Ab12Cd");
    fs::write(&orphan, b"orphan").unwrap();
    let dest = dir.path().join("rejected");
    for (layout, message) in [
        (
            &layout[..layout.len() - 1],
            "invalid multipart object layout",
        ),
        (
            &wrong_boundaries[..],
            "generation multipart ETag differs from catalog",
        ),
    ] {
        for root in [&source, &snapshot] {
            let catalog = Connection::open(root.join(CATALOG_FILE)).unwrap();
            catalog
                .execute("UPDATE objects SET multipart_layout = ?1", [layout])
                .unwrap();
            catalog.close().unwrap();
        }
        update_manifest_digest(
            &snapshot,
            &snapshot.join(CATALOG_FILE),
            CATALOG_DIGEST_OFFSET,
        );
        for error in [
            gc(&source, true).unwrap_err(),
            export(&source, &dest).unwrap_err(),
            restore(&snapshot, &dest).unwrap_err(),
        ] {
            assert!(error.to_string().contains(message), "{error}");
        }
        assert!(orphan.exists());
        assert!(!dest.exists());
    }
}

#[test]
fn damaged_live_part_prevents_gc_export_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    let id = store
        .create_multipart_upload("bucket", "pending", "owner", None, None)
        .unwrap();
    store
        .upload_part("bucket", "pending", &id, None, 1, b"part")
        .unwrap();
    drop(store);
    let snapshot = dir.path().join("snapshot");
    export(&source, &snapshot).unwrap();
    let orphan = source.join(GENERATIONS_DIR).join(".put-Ab12Cd");
    fs::write(&orphan, b"unreachable").unwrap();
    let active = generation(&snapshot);
    let source_active = source
        .join(GENERATIONS_DIR)
        .join(active.file_name().unwrap());

    // A readable part with an incorrect catalog ETag must fail both kinds
    // of validation. Rehash the snapshot catalog so its digest also matches.
    for root in [&source, &snapshot] {
        let catalog = Connection::open(root.join(CATALOG_FILE)).unwrap();
        catalog
            .execute("UPDATE multipart_parts SET etag = zeroblob(16)", [])
            .unwrap();
        catalog.close().unwrap();
    }
    update_manifest_digest(
        &snapshot,
        &snapshot.join(CATALOG_FILE),
        CATALOG_DIGEST_OFFSET,
    );
    let dest = dir.path().join("dest");
    for err in [
        gc(&source, true).unwrap_err(),
        export(&source, &dest).unwrap_err(),
        restore(&snapshot, &dest).unwrap_err(),
    ] {
        assert!(
            err.to_string()
                .contains("generation ETag differs from catalog")
        );
    }
    assert!(orphan.exists());
    assert!(!dest.exists());

    fs::remove_file(source_active).unwrap();
    fs::write(active, b"corrupt").unwrap();
    assert!(gc(&source, true).is_err());
    assert!(export(&source, &dest).is_err());
    assert!(restore(&snapshot, &dest).is_err());
    assert!(orphan.exists());
    assert!(!dest.exists());
}

#[test]
fn restored_rollback_mode_snapshot_supports_immediate_export() {
    let dir = tempfile::tempdir().unwrap();
    let snapshot = snapshot_with_object(dir.path());
    let path = snapshot.join(CATALOG_FILE);
    let catalog = Connection::open(&path).unwrap();
    let mode: String = catalog
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    catalog.close().unwrap();
    update_manifest_digest(&snapshot, &path, CATALOG_DIGEST_OFFSET);
    let original = fs::read(&path).unwrap();

    let restored = dir.path().join("restored");
    restore(&snapshot, &restored).unwrap();
    export(&restored, &dir.path().join("next-snapshot")).unwrap();
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn export_requires_existing_store_and_its_writer_lock() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let dest = dir.path().join("snapshot");
    fs::create_dir(&source).unwrap();
    assert!(
        matches!(export(&source, &dest), Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound)
    );
    assert_eq!(fs::read_dir(&source).unwrap().count(), 0);

    let store = Store::open(&source).unwrap();
    assert!(matches!(export(&source, &dest), Err(Error::AlreadyOpen)));
    assert!(!dest.exists());
    drop(store);
    export(&source, &dest).unwrap();
    let restored = dir.path().join("restored");
    restore(&dest, &restored).unwrap();
    assert_eq!(
        fs::read_dir(restored.join(GENERATIONS_DIR))
            .unwrap()
            .count(),
        0
    );
    Store::open(&restored).unwrap();
}

#[test]
fn export_requires_completed_wal_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let snapshot = dir.path().join("snapshot");
    drop(Store::open(&source).unwrap());
    let writer = Connection::open(source.join(CATALOG_FILE)).unwrap();
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0; INSERT INTO buckets VALUES (x'61');")
        .unwrap();
    let mut reader = Connection::open(source.join(CATALOG_FILE)).unwrap();
    let read = reader.transaction().unwrap();
    assert_eq!(
        read.query_row("SELECT count(*) FROM buckets", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    writer
        .execute("INSERT INTO buckets VALUES (x'62')", [])
        .unwrap();

    assert!(
        matches!(export(&source, &snapshot), Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock)
    );
    assert!(!snapshot.exists());
    drop(read);
    drop(reader);
    // Keep the idle writer connection open so closing it cannot checkpoint for us.
    assert!(fs::metadata(source.join(WAL)).unwrap().len() > 0);
    export(&source, &snapshot).unwrap();
    assert_eq!(fs::metadata(source.join(WAL)).unwrap().len(), 0);
    let restored = dir.path().join("restored");
    restore(&snapshot, &restored).unwrap();
    let store = Store::open(&restored).unwrap();
    store.head_bucket("a").unwrap();
    store.head_bucket("b").unwrap();

    let mode: String = writer
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    let skipped = dir.path().join("skipped");
    assert!(
        matches!(export(&source, &skipped), Err(Error::Io(error)) if error.to_string().contains("checkpoint did not complete"))
    );
    assert!(!skipped.exists());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires STRATA_TEST_TMPFS pointing to a dedicated 8 MiB Linux tmpfs"]
fn legacy_export_limits_catalog_growth_on_tmpfs() {
    const MIB: u64 = 1024 * 1024;
    let mount = std::env::var_os("STRATA_TEST_TMPFS").expect("set STRATA_TEST_TMPFS");
    let mount = Path::new(&mount);
    let stats = rustix::fs::statvfs(mount).unwrap();
    assert_eq!(rustix::fs::statfs(mount).unwrap().f_type, 0x0102_1994);
    assert_eq!(stats.f_blocks * stats.f_frsize, 8 * MIB);
    let available = || {
        let stats = rustix::fs::statvfs(mount).unwrap();
        stats.f_bavail * stats.f_frsize
    };

    for version in [LEGACY_SCHEMA_VERSION, CONTENT_ENCODING_SCHEMA_VERSION] {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        write_legacy_store(&source, version);
        let source_catalog = source.join(CATALOG_FILE);
        let mut catalog = Connection::open(&source_catalog).unwrap();
        let transaction = catalog.transaction().unwrap();
        let empty_etag = md5::compute([]).0;
        for index in 0..512 {
            // Straddle SQLite's inline payload limit on a 4 KiB index page:
            // adding the timestamp moves some rows onto new overflow pages.
            let width = 930 + index % 64;
            let key = format!("{index:0width$}");
            let mut encoded = Vec::new();
            let (_, id) =
                strata_generation::write_sealed_generation(io::empty(), &mut encoded).unwrap();
            transaction
                .execute(
                    "INSERT INTO objects (bucket, key, generation, len, etag, content_type)
                     VALUES (x'62', ?1, ?2, 0, ?3, NULL)",
                    rusqlite::params![key.as_bytes(), id, empty_etag],
                )
                .unwrap();
            let mut file =
                File::create(source.join(GENERATIONS_DIR).join(generation_file_name(id))).unwrap();
            file.write_all(&encoded).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(1_234_567_890))
                .unwrap();
        }
        transaction.commit().unwrap();
        catalog.execute_batch("VACUUM").unwrap();
        drop(catalog);

        let len = fs::metadata(&source_catalog).unwrap().len();
        let destination = tempfile::tempdir_in(mount).unwrap();
        let filler = tempfile::tempfile_in(mount).unwrap();
        // Admit the checkpointed copy and metadata allowance, with zero pages
        // left for migration. The fixture forces a split during the backfill.
        rustix::fs::fallocate(
            &filler,
            rustix::fs::FallocateFlags::KEEP_SIZE,
            0,
            available() - (MIB + 64 * 1024 + len),
        )
        .unwrap();
        let error = export(&source, &destination.path().join("snapshot")).unwrap_err();
        assert!(
            matches!(&error, Error::Sqlite(rusqlite::Error::SqliteFailure(code, _))
                if code.code == rusqlite::ErrorCode::DiskFull),
            "{error}"
        );
        assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
        assert!(available() >= MIB);
        let catalog = Connection::open(&source_catalog).unwrap();
        assert_eq!(check_catalog_version(&catalog).unwrap(), version);
        drop(catalog);
        drop(filler);
        export(&source, &destination.path().join("snapshot")).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires STRATA_TEST_TMPFS pointing to a dedicated 8 MiB Linux tmpfs"]
fn export_preserves_source_reserve_on_tmpfs() {
    use std::os::unix::fs::MetadataExt;

    const MIB: u64 = 1024 * 1024;
    let mount = std::env::var_os("STRATA_TEST_TMPFS").expect("set STRATA_TEST_TMPFS");
    let mount = Path::new(&mount);
    assert_eq!(rustix::fs::statfs(mount).unwrap().f_type, 0x0102_1994);
    let stats = rustix::fs::statvfs(mount).unwrap();
    assert_eq!(stats.f_blocks * stats.f_frsize, 8 * MIB);
    let available = || {
        let stats = rustix::fs::statvfs(mount).unwrap();
        stats.f_bavail * stats.f_frsize
    };
    let fill_to = |remaining| {
        let file = tempfile::tempfile_in(mount).unwrap();
        rustix::fs::fallocate(
            &file,
            rustix::fs::FallocateFlags::KEEP_SIZE,
            0,
            available().checked_sub(remaining).unwrap(),
        )
        .unwrap();
        file
    };

    let dir = tempfile::tempdir_in(mount).unwrap();
    let source = dir.path().join("source");
    let dest_parent = dir.path().join("destination");
    fs::create_dir(&dest_parent).unwrap();
    let dest = dest_parent.join("snapshot");
    let mut payload = vec![0; 512 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut payload);
    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    store.put("bucket", "key", &payload[..], None).unwrap();
    drop(store);

    // The copy fits in the free space, but would spend part of the reserve.
    let _filler = fill_to(MIB + 256 * 1024);
    let error = export(&source, &dest).unwrap_err();
    assert!(
        matches!(error, Error::Io(ref error) if error.kind() == io::ErrorKind::StorageFull),
        "{error}"
    );
    assert_eq!(fs::read_dir(&dest_parent).unwrap().count(), 0);
    assert!(available() >= MIB);

    // With less than the reserve left on the source, only the checkpoint uses
    // that filesystem. The copy and its publication use the other filesystem.
    let _extra_filler = fill_to(128 * 1024);
    let external = tempfile::tempdir().unwrap();
    assert_ne!(
        fs::metadata(&source).unwrap().dev(),
        fs::metadata(external.path()).unwrap().dev()
    );
    let snapshot = external.path().join("snapshot");
    export(&source, &snapshot).unwrap();
    let restored = external.path().join("restored");
    restore(&snapshot, &restored).unwrap();

    for root in [&source, &restored] {
        let store = Store::open(root).unwrap();
        let mut bytes = Vec::new();
        store
            .get("bucket", "key")
            .unwrap()
            .copy_range(0..payload.len() as u64, &mut bytes)
            .unwrap();
        assert_eq!(bytes, payload);
    }
    let store = Store::open(&source).unwrap();
    store.delete("bucket", "key").unwrap();
    assert!(fs::metadata(source.join(WAL)).unwrap().len() > 0);
    assert!(matches!(store.get("bucket", "key"), Err(Error::NoSuchKey)));
}

#[test]
fn restore_checks_manifest_contents_and_snapshot_inventory() {
    for (offset, expected) in [
        (0, "unsupported snapshot manifest format"),
        (CATALOG_DIGEST_OFFSET, "snapshot size mismatch"),
        (CATALOG_DIGEST_OFFSET + 8, "snapshot hash mismatch"),
        (
            GENERATION_ID_OFFSET,
            "manifest generation ID differs from catalog",
        ),
        (GENERATION_DIGEST_OFFSET, "snapshot size mismatch"),
        (GENERATION_DIGEST_OFFSET + 8, "snapshot hash mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = snapshot_with_object(dir.path());
        let mut bytes = fs::read(snapshot.join(MANIFEST)).unwrap();
        bytes[offset] ^= 1;
        fs::write(snapshot.join(MANIFEST), bytes).unwrap();
        let dest = dir.path().join("restore");
        assert!(
            restore(&snapshot, &dest)
                .unwrap_err()
                .to_string()
                .contains(expected),
            "{expected}"
        );
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    let dir = tempfile::tempdir().unwrap();
    let snapshot = snapshot_with_object(dir.path());
    let dest = dir.path().join("restore");
    let original = fs::read(snapshot.join(MANIFEST)).unwrap();
    fs::write(snapshot.join(MANIFEST), &original[..original.len() - 1]).unwrap();
    assert!(
        matches!(restore(&snapshot, &dest), Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
    );
    let mut trailing = original.clone();
    trailing.push(0);
    fs::write(snapshot.join(MANIFEST), trailing).unwrap();
    assert!(
        restore(&snapshot, &dest)
            .unwrap_err()
            .to_string()
            .contains("trailing bytes")
    );
    fs::write(snapshot.join(MANIFEST), &original).unwrap();

    let manifest_path = snapshot.join(MANIFEST);
    let mut wrong_version = fs::read(&manifest_path).unwrap();
    wrong_version[..MAGIC.len()].copy_from_slice(&LEGACY_MAGIC);
    fs::write(&manifest_path, wrong_version).unwrap();
    assert!(
        restore(&snapshot, &dest)
            .unwrap_err()
            .to_string()
            .contains("manifest version differs from catalog")
    );
    assert!(!dest.exists());
    fs::write(&manifest_path, original).unwrap();

    fs::write(snapshot.join(WAL), []).unwrap();
    assert!(
        restore(&snapshot, &dest)
            .unwrap_err()
            .to_string()
            .contains("unexpected file")
    );
    fs::remove_file(snapshot.join(WAL)).unwrap();
    let extra = snapshot
        .join(GENERATIONS_DIR)
        .join("00000000000000000000000000000000.gen");
    fs::write(&extra, []).unwrap();
    assert!(
        restore(&snapshot, &dest)
            .unwrap_err()
            .to_string()
            .contains("unreferenced snapshot generation")
    );
    fs::remove_file(extra).unwrap();
    fs::remove_file(generation(&snapshot)).unwrap();
    assert!(
        matches!(restore(&snapshot, &dest), Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound)
    );
    assert!(!dest.exists());
}

#[test]
fn restore_checks_generation_index_and_later_frame_even_with_matching_hash() {
    for (field, expected) in [
        ("version", "unsupported generation magic or version"),
        ("index", "generation index checksum mismatch"),
        ("frame", "generation slot checksum mismatch"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = snapshot_with_object(dir.path());
        let path = generation(&snapshot);
        let mut bytes = fs::read(&path).unwrap();
        // v2 footer (60 bytes), preceded by two 40-byte slot entries.
        let index = bytes.len() - 60 - 2 * 40;
        let second_frame = u64::from_le_bytes(bytes[index..index + 8].try_into().unwrap()) as usize;
        let pos = match field {
            "version" => bytes.len() - 44 + 3,
            "index" => index,
            "frame" => second_frame + 9,
            _ => unreachable!(),
        };
        bytes[pos] ^= 1;
        fs::write(&path, bytes).unwrap();
        update_manifest_digest(&snapshot, &path, GENERATION_DIGEST_OFFSET);
        let dest = dir.path().join("restore");
        assert!(
            restore(&snapshot, &dest)
                .unwrap_err()
                .to_string()
                .contains(expected),
            "{field}"
        );
        assert!(!dest.exists());
    }
}

#[test]
fn catalog_validation_applies_to_export_and_restore() {
    for (sql, expected) in [
        (
            "PRAGMA user_version = 9",
            "unsupported store catalog format",
        ),
        (
            "CREATE VIEW unexpected AS SELECT * FROM objects",
            "unsupported store catalog format",
        ),
        (
            "PRAGMA ignore_check_constraints = ON; UPDATE objects SET len = -1",
            "invalid generation length",
        ),
        (
            "UPDATE objects SET len = len + 1",
            "generation length differs from catalog",
        ),
        (
            "UPDATE objects SET etag = zeroblob(16)",
            "generation ETag differs from catalog",
        ),
        (
            "UPDATE objects SET checksum = zeroblob(4)",
            "generation CRC differs from catalog",
        ),
        (
            "PRAGMA ignore_check_constraints = ON; UPDATE objects SET checksum = zeroblob(3)",
            "invalid CRC length 3",
        ),
        (
            "UPDATE objects SET content_type = CAST(x'ff' AS TEXT)",
            "utf-8",
        ),
        (
            "UPDATE objects SET content_encoding = 'gzip; q=1'",
            "invalid Content-Encoding",
        ),
        (
            "UPDATE objects SET content_encoding = CAST(x'ff' AS TEXT)",
            "invalid Content-Encoding",
        ),
        (
            "UPDATE objects SET content_encoding = hex(zeroblob(129))",
            "invalid Content-Encoding",
        ),
        (
            "UPDATE objects SET content_encoding = 'gzip, AWS-CHUNKED'",
            "Content-Encoding aws-chunked is unsupported",
        ),
        (
            "UPDATE objects SET key = x'ff'",
            "invalid UTF-8 in catalog metadata",
        ),
        (
            "INSERT INTO buckets VALUES (x'ff')",
            "invalid UTF-8 in catalog metadata",
        ),
        (
            "PRAGMA foreign_keys = OFF; UPDATE objects SET bucket = x'00'",
            "invalid foreign key",
        ),
        (
            "INSERT INTO multipart_uploads
             SELECT zeroblob(16), name, x'ff', 'owner', 1, NULL, NULL, NULL FROM buckets",
            "invalid UTF-8 in multipart catalog",
        ),
        (
            "INSERT INTO multipart_uploads
             SELECT zeroblob(16), name, x'016b', 'owner', 1, NULL, NULL, NULL FROM buckets",
            "multipart key contains characters forbidden in XML 1.0",
        ),
        (
            "INSERT INTO multipart_uploads
             SELECT zeroblob(16), name, x'6b', 'owner', 1, char(13), NULL, NULL FROM buckets",
            "invalid multipart Content-Type",
        ),
        (
            "INSERT INTO multipart_uploads
             SELECT zeroblob(16), name, x'6b', 'owner', 1, NULL, 'AWS-chunked', NULL FROM buckets",
            "Content-Encoding aws-chunked is unsupported",
        ),
        (
            "INSERT INTO multipart_uploads
             SELECT zeroblob(16), name, x'6b', 'owner', 9223372036854775807, NULL, NULL, NULL FROM buckets",
            "invalid Last-Modified timestamp",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = snapshot_with_object(dir.path());
        let source = dir.path().join("source");
        let source_catalog = source.join(CATALOG_FILE);
        let snapshot_catalog = snapshot.join(CATALOG_FILE);
        for path in [&source_catalog, &snapshot_catalog] {
            Connection::open(path).unwrap().execute_batch(sql).unwrap();
        }
        update_manifest_digest(&snapshot, &snapshot_catalog, CATALOG_DIGEST_OFFSET);
        let dest = dir.path().join("restore");
        let error = export(&source, &dest)
            .unwrap_err()
            .to_string()
            .to_lowercase();
        assert!(error.contains(&expected.to_lowercase()), "{sql}: {error}");
        let error = restore(&snapshot, &dest)
            .unwrap_err()
            .to_string()
            .to_lowercase();
        assert!(error.contains(&expected.to_lowercase()), "{sql}: {error}");
        assert!(!dest.exists());
    }
}

#[test]
fn publication_cannot_replace_destination_created_during_staging() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    let source = checked_root(&source).unwrap();
    let dest = dir.path().join("destination");
    let dest = resolve_destination(&source, &dest).unwrap();
    let stage = stage_destination(&dest, None).unwrap();
    fs::create_dir(stage.path().join(GENERATIONS_DIR)).unwrap();
    fs::write(stage.path().join(CATALOG_FILE), b"new catalog").unwrap();
    fs::create_dir(&dest).unwrap();
    assert!(publish(stage, &dest, None).is_err());
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);

    let nested = source.join("nested");
    assert!(resolve_destination(&source, &nested).is_err());
    assert!(!nested.exists());
}

#[cfg(unix)]
#[test]
fn restore_rejects_snapshot_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let snapshot = snapshot_with_object(dir.path());
    let dest = dir.path().join("restore");
    let linked_root = dir.path().join("linked");
    symlink(&snapshot, &linked_root).unwrap();
    assert!(restore(&linked_root.join("."), &dest).is_err());

    for path in [
        snapshot.join(MANIFEST),
        snapshot.join(CATALOG_FILE),
        generation(&snapshot),
        snapshot.join(GENERATIONS_DIR),
    ] {
        let moved = dir.path().join("moved");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(
            matches!(restore(&snapshot, &dest), Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData)
        );
        fs::remove_file(&path).unwrap();
        fs::rename(moved, path).unwrap();
    }
    assert!(!dest.exists());
}

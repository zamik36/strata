use super::*;
use std::cell::RefCell;
use std::io::{Cursor, Seek, SeekFrom};
use std::process::Command;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use tempfile::tempdir;

use crate::listing::{ListEntry, ListObjects};

thread_local! {
    static AFTER_PART_DIR_SYNC: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    static BEFORE_COMPLETE_PUBLISH: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

struct PausedInput {
    started: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
    input: Cursor<&'static [u8]>,
}

impl Read for PausedInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.input.position() == 0 {
            self.started.send(()).map_err(io::Error::other)?;
            self.resume
                .recv_timeout(Duration::from_secs(10))
                .map_err(io::Error::other)?;
        }
        self.input.read(buf)
    }
}

fn body(mut reader: ObjectReader) -> Vec<u8> {
    let mut bytes = Vec::new();
    reader.copy_range(0..reader.meta.len, &mut bytes).unwrap();
    bytes
}

fn listed_object(store: &Store) -> listing::ListedObject {
    let page = store
        .list_objects(
            "b",
            ListObjects {
                prefix: "",
                group_by_slash: false,
                start_after: None,
                after: None,
                limit: 1,
            },
        )
        .unwrap();
    let ListEntry::Object(object) = page.entries.into_iter().next().unwrap() else {
        panic!("expected an object");
    };
    object
}

#[test]
fn empty_object_and_bucket_errors() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("nested").join("store");
    let store = Store::open(&root).unwrap();

    assert!(matches!(
        store.head_bucket("bucket"),
        Err(Error::NoSuchBucket)
    ));
    assert!(matches!(
        store.get("bucket", "key"),
        Err(Error::NoSuchBucket)
    ));
    assert!(matches!(
        store.delete("bucket", "key"),
        Err(Error::NoSuchBucket)
    ));
    assert!(matches!(
        store.put("bucket", "key", io::empty(), None),
        Err(Error::NoSuchBucket)
    ));

    store.create_bucket("bucket").unwrap();
    store.head_bucket("bucket").unwrap();
    assert!(matches!(
        store.create_bucket("bucket"),
        Err(Error::BucketAlreadyExists)
    ));
    assert!(matches!(store.get("bucket", "key"), Err(Error::NoSuchKey)));
    store.delete("bucket", "key").unwrap();

    let meta = store.put("bucket", "key", io::empty(), None).unwrap();
    assert_eq!(meta.len, 0);
    assert_eq!(meta.etag, "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(meta.content_type, None);
    drop(store);

    let store = Store::open(&root).unwrap();
    let mut reader = store.get("bucket", "key").unwrap();
    assert_eq!(reader.meta.etag, meta.etag);
    assert!(matches!(
        reader.copy_range(0..1, io::sink()),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
    ));
    assert!(body(reader).is_empty());
}

#[test]
fn random_bytes_and_path_like_names_survive_reopen() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    let store = Store::open(&root).unwrap();
    let bucket = "../bucket/../catalog.sqlite3";
    let key = "../..\\C:\\CON/да/鍵/..\0";
    let mut bytes = vec![0; 524_301];
    let mut state = 0x7b13_9280_1cd4_27a0u64;
    for byte in &mut bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }

    store.create_bucket(bucket).unwrap();
    let written = store
        .put(
            bucket,
            key,
            Cursor::new(&bytes),
            Some("application/octet-stream"),
        )
        .unwrap();
    drop(store);

    let store = Store::open(&root).unwrap();
    let mut reader = store.get(bucket, key).unwrap();
    assert_eq!(reader.meta.len, bytes.len() as u64);
    assert_eq!(reader.meta.etag, format!("{:x}", md5::compute(&bytes)));
    assert_eq!(reader.meta.etag, written.etag);
    assert_eq!(
        reader.meta.content_type.as_deref(),
        Some("application/octet-stream")
    );
    let mut partial = Vec::new();
    reader.copy_range(262_130..262_180, &mut partial).unwrap();
    assert_eq!(partial, bytes[262_130..262_180]);
    assert_eq!(body(reader), bytes);
    assert!(matches!(
        store.get(bucket, key.trim_end_matches('\0')),
        Err(Error::NoSuchKey)
    ));

    let mut files = fs::read_dir(root.join(GENERATIONS_DIR)).unwrap();
    let name = files
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let id = name.strip_suffix(".gen").unwrap();
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(files.next().is_none());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn readers_keep_their_generation_after_overwrite_and_delete() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let first = store
        .put("b", "k", &b"old"[..], Some("text/plain"))
        .unwrap();
    let old = store.get("b", "k").unwrap();
    let second = store.put("b", "k", &b"new"[..], None).unwrap();
    let new = store.get("b", "k").unwrap();
    assert_eq!(first.etag, "149603e6c03516362a8da23f624db945");
    assert_eq!(old.meta.etag, first.etag);
    assert_eq!(old.meta.content_type.as_deref(), Some("text/plain"));
    assert_eq!(new.meta.etag, second.etag);
    assert_eq!(new.meta.content_type, None);

    store.delete("b", "k").unwrap();
    assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey)));
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey)));
    assert_eq!(body(old), b"old");
    assert_eq!(body(new), b"new");
    assert_eq!(
        fs::read_dir(dir.path().join(GENERATIONS_DIR))
            .unwrap()
            .count(),
        2
    );
}

#[test]
fn streaming_put_leaves_catalog_available() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();

    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"old"[..], None).unwrap();
    let (started, wait_for_start) = mpsc::channel();
    let (resume, wait_for_resume) = mpsc::channel();
    thread::scope(|scope| {
        let store = &store;
        let writer = scope.spawn(move || {
            store.put(
                "b",
                "k",
                PausedInput {
                    started,
                    resume: wait_for_resume,
                    input: Cursor::new(&b"new"[..]),
                },
                None,
            )
        });
        wait_for_start
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        assert_eq!(body(store.get("b", "k").unwrap()), b"old");
        store.create_bucket("other").unwrap();
        resume.send(()).unwrap();
        writer.join().unwrap().unwrap();
    });
    assert_eq!(body(store.get("b", "k").unwrap()), b"new");
}

#[test]
fn delete_bucket_fences_staged_puts_before_name_reuse() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let etag = format!("{:x}", md5::compute(b"old"));
    for condition in [
        None,
        Some(PutCondition::IfAbsent),
        Some(PutCondition::IfMatch(&etag)),
    ] {
        store.create_bucket("b").unwrap();
        let matching = matches!(condition, Some(PutCondition::IfMatch(_)));
        if matching {
            store.put("b", "k", &b"old"[..], None).unwrap();
        }
        let (started, wait_for_start) = mpsc::channel();
        let (resume, wait_for_resume) = mpsc::channel();
        let result = thread::scope(|scope| {
            let store = &store;
            let writer = scope.spawn(move || {
                let input = PausedInput {
                    started,
                    resume: wait_for_resume,
                    input: Cursor::new(&b"new"[..]),
                };
                match condition {
                    Some(condition) => store.put_conditional("b", "k", input, None, condition),
                    None => store.put("b", "k", input, None),
                }
            });
            wait_for_start
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            if matching {
                assert!(matches!(
                    store.delete_bucket("b"),
                    Err(Error::BucketNotEmpty)
                ));
                assert_eq!(body(store.get("b", "k").unwrap()), b"old");
                store.delete("b", "k").unwrap();
            }
            assert!(matches!(
                store.delete_bucket("b"),
                Err(Error::BucketUploadInProgress)
            ));
            assert!(matches!(
                store.create_bucket("b"),
                Err(Error::BucketAlreadyExists)
            ));
            resume.send(()).unwrap();
            writer.join().unwrap()
        });
        if matching {
            assert!(matches!(result, Err(Error::NoSuchKey)));
        } else {
            result.unwrap();
            assert!(matches!(
                store.delete_bucket("b"),
                Err(Error::BucketNotEmpty)
            ));
            assert_eq!(body(store.get("b", "k").unwrap()), b"new");
            store.delete("b", "k").unwrap();
        }
        store.delete_bucket("b").unwrap();
        assert!(matches!(store.delete_bucket("b"), Err(Error::NoSuchBucket)));
        assert!(matches!(
            store.put("b", "k", io::empty(), None),
            Err(Error::NoSuchBucket)
        ));
        assert!(matches!(
            store.put_conditional("b", "k", io::empty(), None, PutCondition::IfAbsent),
            Err(Error::NoSuchBucket)
        ));
        store.create_bucket("b").unwrap();
        assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey)));
        store.delete_bucket("b").unwrap();
    }
    drop(store);
    assert_eq!(maintenance::gc(dir.path(), true).unwrap().candidates, 3);
    assert_eq!(maintenance::gc(dir.path(), false).unwrap().candidates, 0);
}

#[test]
fn failed_or_cancelled_put_releases_its_bucket_registration() {
    struct Fails;

    impl Read for Fails {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected input failure"))
        }
    }

    let dir = tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.create_bucket("b").unwrap();
    let cancelled = store.begin_create("b", "k").unwrap();
    let failed = store.begin_put("b", "k", None).unwrap();
    assert!(matches!(failed.finish(Fails, None), Err(Error::Io(_))));
    assert!(matches!(
        store.delete_bucket("b"),
        Err(Error::BucketUploadInProgress)
    ));
    drop(cancelled);
    store.delete_bucket("b").unwrap();
    assert!(matches!(
        store.begin_put("b", "k", None),
        Err(Error::NoSuchBucket)
    ));
    store.create_bucket("b").unwrap();
    assert_eq!(store.generations.read_dir().unwrap().count(), 0);
}

#[test]
fn input_and_catalog_write_failures_preserve_published_object() {
    struct Fails;

    impl Read for Fails {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected input failure"))
        }
    }

    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"old"[..], None).unwrap();
    let input = io::repeat(7).take(256 * 1024).chain(Fails);
    assert!(matches!(
        store.put("b", "k", input, None),
        Err(Error::Io(_))
    ));
    store
        .catalog()
        .unwrap()
        .pragma_update(None, "query_only", true)
        .unwrap();
    assert!(matches!(
        store.put("b", "k", &b"new"[..], None),
        Err(Error::Sqlite(_))
    ));
    assert!(matches!(store.delete("b", "k"), Err(Error::Sqlite(_))));
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(body(store.get("b", "k").unwrap()), b"old");
    assert_eq!(
        fs::read_dir(dir.path().join(GENERATIONS_DIR))
            .unwrap()
            .count(),
        2 // Current generation and the sealed but unpublished catalog failure.
    );
}

#[cfg(target_os = "linux")]
#[test]
fn directory_sync_failure_prevents_publication() {
    struct MoveDirectory<'a> {
        from: &'a Path,
        to: &'a Path,
    }

    impl Read for MoveDirectory<'_> {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            fs::rename(self.from, self.to)?;
            Ok(0)
        }
    }

    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"old"[..], None).unwrap();
    let from = dir.path().join(GENERATIONS_DIR);
    let to = dir.path().join("moved");
    let input = MoveDirectory {
        from: &from,
        to: &to,
    };
    let result = store.put("b", "k", input, None);
    fs::rename(to, from).unwrap();
    assert!(matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound));
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(body(store.get("b", "k").unwrap()), b"old");
}

#[test]
fn catalog_identifiers_and_schema_are_checked_before_use() {
    let dir = tempdir().unwrap();
    let path = dir.path().join(CATALOG_FILE);
    let foreign = Connection::open(&path).unwrap();
    foreign
        .execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)", [])
        .unwrap();
    drop(foreign);
    assert!(matches!(
        Store::open(dir.path()),
        Err(Error::IncompatibleCatalog)
    ));
    fs::remove_file(&path).unwrap();

    let store = Store::open(dir.path()).unwrap();
    assert!(matches!(Store::open(dir.path()), Err(Error::AlreadyOpen)));
    store.create_bucket("b").unwrap();
    store
        .catalog()
        .unwrap()
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    drop(store);
    assert!(matches!(
        Store::open(dir.path()),
        Err(Error::IncompatibleCatalog)
    ));

    let catalog = Connection::open(path).unwrap();
    catalog
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .unwrap();
    catalog.pragma_update(None, "application_id", 1).unwrap();
    drop(catalog);
    assert!(matches!(
        Store::open(dir.path()),
        Err(Error::IncompatibleCatalog)
    ));
    let catalog = Connection::open(dir.path().join(CATALOG_FILE)).unwrap();
    catalog
        .pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    drop(catalog);
    Store::open(dir.path()).unwrap().head_bucket("b").unwrap();
    let catalog = Connection::open(dir.path().join(CATALOG_FILE)).unwrap();
    catalog
        .execute("CREATE TABLE unexpected (id INTEGER)", [])
        .unwrap();
    drop(catalog);
    assert!(matches!(
        Store::open(dir.path()),
        Err(Error::IncompatibleCatalog)
    ));
}

pub(super) const LEGACY_PAYLOAD: &[u8] = b"existing object";

#[test]
fn multipart_sessions_survive_restart_and_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("store");
    let snapshot = tmp.path().join("snapshot");
    let restored = tmp.path().join("restored");
    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    let id = store
        .create_multipart_upload(
            "bucket",
            "κόσμος",
            "admin@example.com",
            Some("text/plain"),
            Some("gzip"),
        )
        .unwrap();
    assert_eq!(id.len(), 32);
    let sessions = store.list_multipart_uploads("bucket", None).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].upload_id, id);
    assert!(matches!(
        store.get("bucket", "κόσμος"),
        Err(Error::NoSuchKey)
    ));
    assert_eq!(
        fs::read_dir(source.join(GENERATIONS_DIR)).unwrap().count(),
        0
    );
    drop(store);

    let store = Store::open(&source).unwrap();
    assert_eq!(
        store.list_multipart_uploads("bucket", None).unwrap(),
        sessions
    );
    assert!(matches!(
        store.delete_bucket("bucket"),
        Err(Error::BucketNotEmpty)
    ));
    drop(store);
    assert_eq!(maintenance::gc(&source, true).unwrap().candidates, 0);
    maintenance::export(&source, &snapshot).unwrap();
    maintenance::restore(&snapshot, &restored).unwrap();
    let store = Store::open(&restored).unwrap();
    assert_eq!(
        store.list_multipart_uploads("bucket", None).unwrap(),
        sessions
    );
    let metadata: (String, String) = store
        .catalog()
        .unwrap()
        .query_row(
            "SELECT content_type, content_encoding FROM multipart_uploads",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(metadata, ("text/plain".into(), "gzip".into()));
    store
        .abort_multipart_upload("bucket", "κόσμος", &id, None)
        .unwrap();
    store.delete_bucket("bucket").unwrap();
}

#[test]
fn multipart_scope_and_node_wide_limit_are_enforced() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    store.create_bucket("a").unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("a", "key", "owner", None, None)
        .unwrap();
    let before_limit = MAX_MULTIPART_UPLOADS - 1;
    for _ in 1..before_limit {
        store
            .create_multipart_upload("a", "key", "other", None, None)
            .unwrap();
    }
    assert_eq!(
        store.list_multipart_uploads("a", None).unwrap().len(),
        before_limit
    );
    assert_eq!(
        store.list_multipart_uploads("a", Some("owner")).unwrap()[0].upload_id,
        id
    );
    assert!(
        store
            .list_multipart_uploads("b", Some("owner"))
            .unwrap()
            .is_empty()
    );
    for (bucket, key, upload_id, initiator) in [
        ("b", "key", id.as_str(), None),
        ("a", "other", id.as_str(), None),
        ("a", "key", "invalid", None),
        ("a", "key", id.as_str(), Some("other")),
    ] {
        assert!(matches!(
            store.abort_multipart_upload(bucket, key, upload_id, initiator),
            Err(Error::NoSuchUpload)
        ));
    }
    std::thread::scope(|scope| {
        let a = scope.spawn(|| store.create_multipart_upload("a", "key", "owner", None, None));
        let b = scope.spawn(|| store.create_multipart_upload("b", "key", "other", None, None));
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(Error::TooManyUploads)))
                .count(),
            1
        );
    });
    store
        .abort_multipart_upload("a", "key", &id, Some("owner"))
        .unwrap();
    assert!(matches!(
        store.abort_multipart_upload("a", "key", &id, None),
        Err(Error::NoSuchUpload)
    ));
    store
        .create_multipart_upload("b", "key", "other", None, None)
        .unwrap();
}

#[test]
fn multipart_parts_survive_restart_and_replace_in_number_order() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    let last = store
        .upload_part("b", "k", &id, Some("owner"), MAX_PARTS, b"")
        .unwrap();
    let first = store
        .upload_part("b", "k", &id, Some("owner"), 1, b"old")
        .unwrap();
    assert_eq!(last.len, 0);
    assert_eq!(last.etag, md5::compute(b"").0);
    assert_eq!(first.etag, md5::compute(b"old").0);
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(
        store.list_parts("b", "k", &id, Some("owner")).unwrap(),
        [first, last]
    );
    let replacement = store
        .upload_part("b", "k", &id, Some("owner"), 1, b"replacement")
        .unwrap();
    assert_eq!(replacement.etag, md5::compute(b"replacement").0);
    let parts = store.list_parts("b", "k", &id, None).unwrap();
    assert_eq!(parts[0], replacement);
    assert_eq!(parts[1].number, MAX_PARTS);
    assert_eq!(fs::read_dir(&store.generations).unwrap().count(), 3);
    assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey)));
}

fn interrupt_multipart_write(root: &Path, id: &str, point: &str, action: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::writer_child", "--ignored", "--nocapture"])
        .env("STRATA_STORE_TEST_ROOT", root)
        .env("STRATA_STORE_TEST_MODE", "barrier")
        .env("STRATA_STORE_TEST_UPLOAD_ID", id)
        .env("STRATA_STORE_TEST_POINT", point)
        .env("STRATA_STORE_TEST_ACTION", action)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(if action == "exit" { 42 } else { 0 }),
        "{point}: {output:?}"
    );
}

fn pending_replacement(root: &Path) -> (Store, String) {
    let store = Store::open(root).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"published object"[..], None).unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    store
        .upload_part("b", "k", &id, Some("owner"), 1, b"old part")
        .unwrap();
    (store, id)
}

fn complete_replacement(store: &Store, id: &str) -> Result<ObjectMeta, Error> {
    let part = CompletedPart {
        number: 1,
        etag: md5::compute(b"old part").0,
    };
    store.complete_multipart_upload("b", "k", id, Some("owner"), &[part])
}

#[test]
fn multipart_complete_recovers_object_and_session_together() {
    for (point, action, committed) in [
        ("complete.file_sync", "error", false),
        ("complete.dir_sync", "error", false),
        ("complete.before_commit", "exit", false),
        ("complete.after_commit", "exit", true),
    ] {
        let dir = tempdir().unwrap();
        let (store, id) = pending_replacement(dir.path());
        drop(store);
        interrupt_multipart_write(dir.path(), &id, point, action);
        maintenance::gc(dir.path(), true).unwrap();
        let store = Store::open(dir.path()).unwrap();
        let object = store.get("b", "k").unwrap();
        if committed {
            assert_eq!(body(object), b"old part", "{point}");
            assert!(matches!(
                complete_replacement(&store, &id),
                Err(Error::NoSuchUpload)
            ));
        } else {
            assert_eq!(body(object), b"published object", "{point}");
            complete_replacement(&store, &id).unwrap();
            assert_eq!(body(store.get("b", "k").unwrap()), b"old part");
        }
    }
}

#[test]
fn multipart_complete_rechecks_selected_generation_before_commit() {
    for replacement in [Some(&b"other"[..]), Some(&b"old part"[..]), None] {
        let dir = tempdir().unwrap();
        let (store, id) = pending_replacement(dir.path());
        let store = Rc::new(store);
        let writer = Rc::clone(&store);
        let upload_id = id.clone();
        BEFORE_COMPLETE_PUBLISH.with(|hook| {
            hook.replace(Some(Box::new(move || {
                assert!(matches!(
                    complete_replacement(&writer, &upload_id),
                    Err(Error::CompletionBusy)
                ));
                if let Some(bytes) = replacement {
                    writer
                        .upload_part("b", "k", &upload_id, None, 1, bytes)
                        .unwrap();
                } else {
                    writer
                        .abort_multipart_upload("b", "k", &upload_id, None)
                        .unwrap();
                }
            })));
        });
        let error = complete_replacement(&store, &id).unwrap_err();
        if let Some(bytes) = replacement {
            assert!(matches!(error, Error::InvalidPart));
            let parts = store.list_parts("b", "k", &id, None).unwrap();
            assert_eq!(parts[0].etag, md5::compute(bytes).0);
        } else {
            assert!(matches!(error, Error::NoSuchUpload));
        }
        assert_eq!(body(store.get("b", "k").unwrap()), b"published object");
    }
}

#[test]
fn multipart_replacement_recovers_at_publication_boundaries() {
    for (point, action, expected) in [
        ("upload_part.file_sync", "error", &b"old part"[..]),
        ("upload_part.dir_sync", "error", &b"old part"[..]),
        ("upload_part.before_commit", "exit", &b"old part"[..]),
        ("upload_part.after_commit", "exit", &b"replacement part"[..]),
    ] {
        let dir = tempdir().unwrap();
        let (store, id) = pending_replacement(dir.path());
        drop(store);
        interrupt_multipart_write(dir.path(), &id, point, action);

        let store = Store::open(dir.path()).unwrap();
        let parts = store.list_parts("b", "k", &id, Some("owner")).unwrap();
        assert_eq!(parts.len(), 1, "{point}");
        assert_eq!(parts[0].number, 1, "{point}");
        assert_eq!(parts[0].len, expected.len() as u64, "{point}");
        assert_eq!(parts[0].etag, md5::compute(expected).0, "{point}");
        drop(store);

        let report = maintenance::gc(dir.path(), true).unwrap();
        assert_eq!(report.candidates, u64::from(action == "exit"), "{point}");
        assert_eq!(
            maintenance::gc(dir.path(), false).unwrap(),
            maintenance::GcReport::default(),
            "{point}"
        );
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(
            store.list_parts("b", "k", &id, Some("owner")).unwrap(),
            parts
        );
        assert_eq!(body(store.get("b", "k").unwrap()), b"published object");
    }
}

#[test]
fn multipart_abort_after_part_sync_prevents_publication() {
    let dir = tempdir().unwrap();
    let store = Rc::new(Store::open(dir.path()).unwrap());
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"published object"[..], None).unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    store
        .upload_part("b", "k", &id, Some("owner"), 1, b"old part")
        .unwrap();

    let abort_store = Rc::clone(&store);
    let abort_id = id.clone();
    AFTER_PART_DIR_SYNC.with(|hook| {
        hook.replace(Some(Box::new(move || {
            assert_eq!(fs::read_dir(&abort_store.generations).unwrap().count(), 3);
            abort_store
                .abort_multipart_upload("b", "k", &abort_id, Some("owner"))
                .unwrap();
        })));
    });
    assert!(matches!(
        store.upload_part("b", "k", &id, Some("owner"), 1, b"replacement part"),
        Err(Error::NoSuchUpload)
    ));
    let count: u64 = store
        .catalog()
        .unwrap()
        .query_row("SELECT count(*) FROM multipart_parts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(fs::read_dir(&store.generations).unwrap().count(), 2);
    assert_eq!(body(store.get("b", "k").unwrap()), b"published object");
    drop(store);

    assert_eq!(maintenance::gc(dir.path(), true).unwrap().candidates, 1);
    assert_eq!(
        maintenance::gc(dir.path(), false).unwrap(),
        maintenance::GcReport::default()
    );
    let store = Store::open(dir.path()).unwrap();
    assert!(matches!(
        store.list_parts("b", "k", &id, Some("owner")),
        Err(Error::NoSuchUpload)
    ));
    assert_eq!(body(store.get("b", "k").unwrap()), b"published object");
}

#[test]
fn multipart_parts_require_matching_scope_and_abort_cascades() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    for (bucket, key, upload_id, initiator) in [
        ("other", "k", id.as_str(), None),
        ("b", "other", id.as_str(), None),
        ("b", "k", id.as_str(), Some("other")),
        ("b", "k", "invalid", None),
    ] {
        assert!(matches!(
            store.upload_part(bucket, key, upload_id, initiator, 1, b"denied"),
            Err(Error::NoSuchUpload)
        ));
        assert!(matches!(
            store.list_parts(bucket, key, upload_id, initiator),
            Err(Error::NoSuchUpload)
        ));
    }
    for number in [0, MAX_PARTS + 1] {
        assert!(matches!(
            store.upload_part("b", "k", &id, None, number, b"denied"),
            Err(Error::InvalidPartNumber)
        ));
    }
    assert!(matches!(
        store.upload_part("b", "k", &id, None, 1, &vec![0; MAX_PART_BYTES + 1]),
        Err(Error::EntityTooLarge)
    ));
    assert_eq!(fs::read_dir(&store.generations).unwrap().count(), 0);
    store.upload_part("b", "k", &id, None, 1, b"keep").unwrap();
    assert!(matches!(
        store.abort_multipart_upload("b", "k", &id, Some("other")),
        Err(Error::NoSuchUpload)
    ));
    assert_eq!(store.list_parts("b", "k", &id, None).unwrap().len(), 1);
    store.abort_multipart_upload("b", "k", &id, None).unwrap();
    let count: usize = store
        .catalog()
        .unwrap()
        .query_row("SELECT count(*) FROM multipart_parts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert!(matches!(
        store.upload_part("b", "k", &id, None, 1, b"late"),
        Err(Error::NoSuchUpload)
    ));
    assert_eq!(fs::read_dir(&store.generations).unwrap().count(), 1);
}

#[test]
fn multipart_commit_serializes_upload_size_and_accounts_for_replacement() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    // Seed size metadata so the admission test needs no 1 GiB of payload.
    let upload_id = u128::from_str_radix(&id, 16).unwrap().to_be_bytes();
    {
        let catalog = store.catalog().unwrap();
        for number in 1_u16..=64 {
            let len = MAX_PART_BYTES - usize::from(number == 64);
            catalog
                .execute(
                    "INSERT INTO multipart_parts VALUES (?1, ?2, ?3, ?4, zeroblob(16), 0, NULL)",
                    params![upload_id, number, u128::from(number).to_be_bytes(), len],
                )
                .unwrap();
        }
    }

    let ready = std::sync::Barrier::new(2);
    let (a, b) = thread::scope(|scope| {
        let upload = |number| {
            ready.wait();
            store.upload_part("b", "k", &id, None, number, b"x")
        };
        let a = scope.spawn(move || upload(65));
        let b = scope.spawn(move || upload(66));
        (a.join().unwrap(), b.join().unwrap())
    });
    let winning_part = match (a, b) {
        (Ok(part), Err(Error::EntityTooLarge)) | (Err(Error::EntityTooLarge), Ok(part)) => part,
        results => panic!("unexpected concurrent results: {results:?}"),
    };
    assert!(matches!(
        store.upload_part("b", "k", &id, None, winning_part.number, b"xy"),
        Err(Error::EntityTooLarge)
    ));
    let parts = store.list_parts("b", "k", &id, None).unwrap();
    assert_eq!(parts.last().unwrap(), &winning_part);
    assert_eq!(
        store
            .upload_part("b", "k", &id, None, winning_part.number, b"y")
            .unwrap()
            .etag,
        md5::compute(b"y").0
    );
}

#[test]
fn v5_upgrade_preserves_existing_uploads_with_empty_parts() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    {
        let catalog = store.catalog().unwrap();
        catalog
            .execute("ALTER TABLE objects DROP COLUMN multipart_layout", [])
            .unwrap();
        catalog.execute("DROP TABLE multipart_parts", []).unwrap();
        catalog
            .execute(
                "ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm",
                [],
            )
            .unwrap();
        catalog
            .pragma_update(None, "user_version", MULTIPART_SCHEMA_VERSION)
            .unwrap();
    }
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    assert!(
        store
            .list_parts("b", "k", &id, Some("owner"))
            .unwrap()
            .is_empty()
    );
    store.upload_part("b", "k", &id, None, 1, b"new").unwrap();
    let version: i32 = store
        .catalog()
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn v7_upgrade_preserves_live_parts_without_checksums() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    let original = store.upload_part("b", "k", &id, None, 2, b"old").unwrap();
    store
        .catalog()
        .unwrap()
        .execute_batch(
            "ALTER TABLE multipart_uploads DROP COLUMN checksum_algorithm;
             ALTER TABLE multipart_parts DROP COLUMN checksum;
             PRAGMA user_version = 7;",
        )
        .unwrap();
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(
        store.list_parts_with_checksum("b", "k", &id, None).unwrap(),
        (None, vec![original]),
    );
    store
        .catalog()
        .unwrap()
        .execute("UPDATE multipart_uploads SET checksum_algorithm = 32", [])
        .unwrap();
    drop(store);
    assert!(matches!(
        Store::open(dir.path()),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData,
    ));
}

#[test]
fn multipart_listing_orders_by_key_then_time_then_id() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    store.create_bucket("a").unwrap();
    let input = [("z", 1, 3_u8), ("k", 2, 1), ("k", 1, 2), ("k", 2, 0)];
    for (key, time, suffix) in input {
        let mut id = [0_u8; 16];
        id[15] = suffix;
        store
            .catalog()
            .unwrap()
            .execute(
                "INSERT INTO multipart_uploads VALUES (?1, x'61', ?2, 'owner', ?3, NULL, NULL, NULL)",
                params![id, key.as_bytes(), time],
            )
            .unwrap();
    }
    let uploads = store.list_multipart_uploads("a", None).unwrap();
    let order: Vec<_> = uploads
        .iter()
        .map(|upload| (upload.key.as_str(), &upload.upload_id[31..]))
        .collect();
    assert_eq!(order, [("k", "2"), ("k", "0"), ("k", "1"), ("z", "3")]);
}

#[test]
fn malformed_multipart_catalog_blocks_open_and_gc() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path()).unwrap();
    store.create_bucket("a").unwrap();
    assert!(matches!(
        store.create_multipart_upload("a", "key", "owner", None, Some("aws-chunked")),
        Err(Error::AwsChunkedContentEncoding)
    ));
    assert!(
        store
            .create_multipart_upload("a", "", "owner", None, None)
            .is_err()
    );
    for key in ["key\0", "key\u{1}", "key\u{fffe}", "key\u{ffff}"] {
        assert!(matches!(
            store.create_multipart_upload("a", key, "owner", None, None),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }
    assert!(
        store
            .create_multipart_upload("a", "key", "owner", Some("text/plain\r\n"), None)
            .is_err()
    );
    store
        .create_multipart_upload("a", "key", "owner", None, None)
        .unwrap();
    drop(store);
    let catalog = Connection::open(tmp.path().join(CATALOG_FILE)).unwrap();
    catalog.pragma_update(None, "foreign_keys", false).unwrap();
    for (update, reset) in [
        (
            "UPDATE multipart_uploads SET key = x'ff'",
            "UPDATE multipart_uploads SET key = x'6b6579'",
        ),
        (
            "UPDATE multipart_uploads SET key = x'016b'",
            "UPDATE multipart_uploads SET key = x'6b6579'",
        ),
        (
            "UPDATE multipart_uploads SET bucket = x'62'",
            "UPDATE multipart_uploads SET bucket = x'61'",
        ),
        (
            "WITH RECURSIVE seq(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM seq WHERE id < 32)
          INSERT INTO multipart_uploads
          SELECT randomblob(16), x'61', x'6b6579', 'other', 1, NULL, NULL, NULL FROM seq",
            "DELETE FROM multipart_uploads WHERE initiator = 'other'",
        ),
    ] {
        catalog.execute_batch(update).unwrap();
        assert!(Store::open(tmp.path()).is_err(), "{update}");
        assert!(maintenance::gc(tmp.path(), true).is_err(), "{update}");
        catalog.execute_batch(reset).unwrap();
    }
}

pub(super) fn write_legacy_store(source: &Path, version: i32) -> PathBuf {
    let generations = source.join(GENERATIONS_DIR);
    fs::create_dir_all(&generations).unwrap();
    File::create(source.join(LOCK_FILE)).unwrap();

    let mut encoded = Vec::new();
    let (len, id) = write_sealed_generation(LEGACY_PAYLOAD, &mut encoded).unwrap();
    let generation = generations.join(generation_file_name(id));
    fs::write(&generation, encoded).unwrap();
    let etag = md5::compute(LEGACY_PAYLOAD);
    let catalog = Connection::open(source.join(CATALOG_FILE)).unwrap();
    let mode: String = catalog
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    catalog.execute_batch(include_str!("schema.sql")).unwrap();
    catalog
        .pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    catalog
        .pragma_update(None, "user_version", version)
        .unwrap();
    catalog
        .execute("INSERT INTO buckets VALUES (?1)", [b"b"])
        .unwrap();
    catalog
        .execute(
            "INSERT INTO objects VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![b"b", b"k", id, len, etag.0, "text/plain"],
        )
        .unwrap();
    if version >= CONTENT_ENCODING_SCHEMA_VERSION {
        catalog.execute(ADD_CONTENT_ENCODING, []).unwrap();
        catalog
            .execute("UPDATE objects SET content_encoding = 'identity'", [])
            .unwrap();
    }
    if version >= LAST_MODIFIED_SCHEMA_VERSION {
        catalog.execute(ADD_LAST_MODIFIED, []).unwrap();
        catalog
            .execute("UPDATE objects SET last_modified = 1234567890", [])
            .unwrap();
    }
    if version >= CHECKSUM_SCHEMA_VERSION {
        catalog.execute(ADD_CHECKSUM, []).unwrap();
    }
    generation
}

#[test]
fn v3_upgrade_preserves_publication_time_without_touching_generation() {
    let dir = tempfile::tempdir().unwrap();
    let generation = write_legacy_store(dir.path(), LAST_MODIFIED_SCHEMA_VERSION);
    let temporary_path = generation.with_extension("hidden");
    fs::rename(&generation, &temporary_path).unwrap();
    let store = Store::open(dir.path()).unwrap();
    fs::rename(&temporary_path, generation).unwrap();

    let reader = store.get("b", "k").unwrap();
    assert_eq!(
        reader.last_modified(),
        UNIX_EPOCH + Duration::from_secs(1_234_567_890)
    );
    assert_eq!(reader.content_encoding(), Some("identity"));
    assert_eq!(reader.checksum(), None);
}

#[test]
fn checksum_follows_conditional_publication_and_the_open_generation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.create_bucket("b").unwrap();
    let input = b"123456789".as_slice();
    let crc32 = ObjectChecksum::Crc32(0xcbf4_3926_u32.to_be_bytes());
    let crc64 = ObjectChecksum::Crc64Nvme(0xae8b_1486_0a79_9888_u64.to_be_bytes());
    let initial = store
        .begin_put("b", "k", Some(PutCondition::IfAbsent))
        .unwrap()
        .finish_with_checksum(input, None, None, Some(crc32))
        .unwrap();
    let reader = store.get("b", "k").unwrap();
    assert_eq!(reader.checksum(), Some(crc32));

    assert!(matches!(
        store
            .begin_put("b", "k", Some(PutCondition::IfAbsent))
            .unwrap()
            .finish_with_checksum(input, None, None, Some(crc64)),
        Err(Error::PreconditionFailed)
    ));
    assert_eq!(store.get("b", "k").unwrap().checksum(), Some(crc32));

    store
        .begin_put("b", "k", Some(PutCondition::IfMatch(&initial.etag)))
        .unwrap()
        .finish_with_checksum(input, None, None, Some(crc64))
        .unwrap();
    let replacement = store.get("b", "k").unwrap();
    assert_eq!(replacement.checksum(), Some(crc64));
    store.put("b", "k", input, None).unwrap();
    assert_eq!(store.get("b", "k").unwrap().checksum(), None);
    assert_eq!(reader.checksum(), Some(crc32));
    assert_eq!(replacement.checksum(), Some(crc64));
}

#[test]
fn malformed_catalog_checksum_is_rejected_on_read() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", b"body".as_slice(), None).unwrap();
    {
        let catalog = store.catalog().unwrap();
        let corrupt = "UPDATE objects SET checksum = zeroblob(3)";
        assert!(catalog.execute(corrupt, []).is_err());
        catalog
            .pragma_update(None, "ignore_check_constraints", true)
            .unwrap();
        catalog.execute(corrupt, []).unwrap();
    }

    assert!(matches!(
        store.get("b", "k"),
        Err(Error::Sqlite(rusqlite::Error::FromSqlConversionFailure(
            _,
            Type::Blob,
            _
        )))
    ));
}

#[test]
fn failed_stale_upload_cleanup_rolls_back_legacy_upgrade() {
    for version in [LEGACY_SCHEMA_VERSION, CONTENT_ENCODING_SCHEMA_VERSION] {
        let dir = tempfile::tempdir().unwrap();
        write_legacy_store(dir.path(), version);
        let stale = dir.path().join(GENERATIONS_DIR).join(".put-123abc");
        fs::write(&stale, b"partial upload").unwrap();
        assert!(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "tests::writer_child"])
                .env("STRATA_STORE_TEST_ROOT", dir.path())
                .env("STRATA_STORE_TEST_MODE", "cleanup_failure")
                .env(
                    "STRATA_STORE_TEST_POINT",
                    "catalog.before_stale_upload_remove"
                )
                .status()
                .unwrap()
                .success()
        );
        assert!(stale.is_file());
        let catalog = Connection::open(dir.path().join(CATALOG_FILE)).unwrap();
        let actual: i32 = catalog
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(actual, version);
        maintenance::check_catalog_schema(&catalog, version).unwrap();
        drop(catalog);
        assert_eq!(
            body(Store::open(dir.path()).unwrap().get("b", "k").unwrap()),
            LEGACY_PAYLOAD
        );
        assert!(!stale.exists());
    }
}

#[test]
fn legacy_catalog_upgrade_is_atomic_and_uses_original_mtime() {
    for version in [LEGACY_SCHEMA_VERSION, CONTENT_ENCODING_SCHEMA_VERSION] {
        let dir = tempdir().unwrap();
        let generation = write_legacy_store(dir.path(), version);
        let original = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
        OpenOptions::new()
            .write(true)
            .open(&generation)
            .unwrap()
            .set_modified(original + Duration::from_millis(750))
            .unwrap();
        #[cfg(unix)]
        for name in [GENERATIONS_DIR, CATALOG_FILE] {
            let path = dir.path().join(name);
            let saved = dir.path().join(format!("{name}.saved"));
            fs::rename(&path, &saved).unwrap();
            std::os::unix::fs::symlink(&saved, &path).unwrap();
            assert!(Store::open(dir.path()).is_err());
            fs::remove_file(&path).unwrap();
            fs::rename(saved, path).unwrap();
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::writer_child", "--ignored"])
            .env("STRATA_STORE_TEST_ROOT", dir.path())
            .env("STRATA_STORE_TEST_MODE", "upgrade")
            .env("STRATA_STORE_TEST_POINT", "catalog.before_upgrade_commit")
            .env("STRATA_STORE_TEST_ACTION", "exit")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(42), "{output:?}");
        let catalog = Connection::open_with_flags(
            dir.path().join(CATALOG_FILE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let still_legacy: i32 = catalog
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(still_legacy, version);
        assert!(
            catalog
                .prepare("SELECT last_modified FROM objects")
                .is_err()
        );
        assert_eq!(
            catalog
                .prepare("SELECT content_encoding FROM objects")
                .is_ok(),
            version == CONTENT_ENCODING_SCHEMA_VERSION
        );
        drop(catalog);

        let store = Store::open(dir.path()).unwrap();
        let reader = store.get("b", "k").unwrap();
        assert_eq!(
            reader.content_encoding(),
            (version == CONTENT_ENCODING_SCHEMA_VERSION).then_some("identity")
        );
        assert_eq!(reader.meta.content_type.as_deref(), Some("text/plain"));
        assert_eq!(
            reader.meta.etag,
            format!("{:x}", md5::compute(LEGACY_PAYLOAD))
        );
        assert_eq!(reader.last_modified(), original);
        assert_eq!(listed_object(&store).last_modified, original);
        assert_eq!(body(reader), LEGACY_PAYLOAD);
        let upgraded: i32 = store
            .catalog()
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(upgraded, SCHEMA_VERSION);
    }
}

#[test]
fn missing_legacy_generation_prevents_upgrade_and_export() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("source");
    write_legacy_store(&source, CONTENT_ENCODING_SCHEMA_VERSION);
    let catalog_path = source.join(CATALOG_FILE);
    // The missing generation sorts after the existing object in the backfill.
    Connection::open(&catalog_path)
        .unwrap()
        .execute(
            "INSERT INTO objects (bucket, key, generation, len, etag)
             VALUES (?1, ?2, ?3, 0, zeroblob(16))",
            params![b"b", b"missing", [u8::MAX; 16]],
        )
        .unwrap();
    let original_catalog = fs::read(&catalog_path).unwrap();

    let snapshot = dir.path().join("snapshot");
    assert!(matches!(
        Store::open(&source),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
    assert!(matches!(
        maintenance::export(&source, &snapshot),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
    assert_eq!(fs::read(catalog_path).unwrap(), original_catalog);
    assert!(!snapshot.exists());
}

#[test]
fn last_modified_round_trips_at_portable_calendar_limits() {
    for seconds in [-11_644_473_600, -1, 0, 253_402_300_799] {
        assert_eq!(
            unix_seconds(last_modified_time(seconds).unwrap()).unwrap(),
            seconds
        );
    }
    for seconds in [-11_644_473_601, 253_402_300_800] {
        assert_eq!(
            last_modified_time(seconds).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn conditional_replacement_publishes_last_modified_with_its_generation() {
    let dir = tempdir().unwrap();
    let original_file = write_legacy_store(dir.path(), LEGACY_SCHEMA_VERSION);
    let original = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
    OpenOptions::new()
        .write(true)
        .open(&original_file)
        .unwrap()
        .set_modified(original)
        .unwrap();
    let store = Store::open(dir.path()).unwrap();
    let reader = store.get("b", "k").unwrap();
    let original_etag = &reader.meta.etag;
    let replacement = b"replacement";
    assert!(matches!(
        store.put_conditional("b", "k", &replacement[..], None, PutCondition::IfAbsent),
        Err(Error::PreconditionFailed)
    ));
    assert_eq!(store.get("b", "k").unwrap().last_modified(), original);
    assert_eq!(listed_object(&store).last_modified, original);

    let published = store
        .put_conditional(
            "b",
            "k",
            &replacement[..],
            None,
            PutCondition::IfMatch(original_etag),
        )
        .unwrap();
    let published_date = store.get("b", "k").unwrap().last_modified();
    assert!(published_date > original);
    assert_eq!(
        published_date
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos(),
        0
    );
    assert_eq!(published.etag, format!("{:x}", md5::compute(replacement)));
    let listed = listed_object(&store);
    assert_eq!(
        (listed.etag, listed.last_modified),
        (published.etag, published_date)
    );
    assert_eq!(reader.last_modified(), original);
    assert_eq!(body(reader), LEGACY_PAYLOAD);
    drop(store);

    let store = Store::open(dir.path()).unwrap();
    let reader = store.get("b", "k").unwrap();
    assert_eq!(reader.last_modified(), published_date);
    assert_eq!(listed_object(&store).last_modified, published_date);
    assert_eq!(body(reader), replacement);
}

#[cfg(target_os = "linux")]
#[test]
fn closing_store_releases_lock_with_a_duplicate_file_description() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let duplicate = store._writer_lock.0.try_clone().unwrap();
    assert!(matches!(Store::open(dir.path()), Err(Error::AlreadyOpen)));
    drop(store);
    let reopened = Store::open(dir.path()).unwrap();
    drop(duplicate);
    assert!(matches!(Store::open(dir.path()), Err(Error::AlreadyOpen)));
    drop(reopened);
}

#[test]
fn unknown_generation_version_is_rejected() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", io::empty(), None).unwrap();
    let path = fs::read_dir(dir.path().join(GENERATIONS_DIR))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut file = OpenOptions::new().write(true).open(path).unwrap();
    // Both footer versions end with the version byte, length and digest.
    file.seek(SeekFrom::End(-41)).unwrap();
    file.write_all(&[0xff]).unwrap();
    drop(file);
    assert!(matches!(
        store.get("b", "k"),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn process_lock_and_wal_recovery_after_unclean_exit() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "delete", &b"old"[..], None).unwrap();

    let run_child = |mode: &str| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::writer_child", "--ignored", "--nocapture"])
            .env("STRATA_STORE_TEST_ROOT", dir.path())
            .env("STRATA_STORE_TEST_MODE", mode)
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode}: {output:?}");
    };
    run_child("locked");
    drop(store);
    run_child("partial");
    let generations = dir.path().join(GENERATIONS_DIR);
    let count_temps = || {
        fs::read_dir(&generations)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_str().is_some_and(is_put_temp))
            .count()
    };
    assert_eq!(count_temps(), 1);
    let unrelated = generations.join(".put-not-an-upload");
    fs::write(&unrelated, b"keep").unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(count_temps(), 0);
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
    store
        .put("b", "retry", &b"after restart"[..], None)
        .unwrap();
    assert_eq!(body(store.get("b", "delete").unwrap()), b"old");
    drop(store);
    run_child("commit");
    assert!(dir.path().join("catalog.sqlite3-wal").is_file());

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(body(store.get("b", "put").unwrap()), b"committed");
    assert!(matches!(store.get("b", "delete"), Err(Error::NoSuchKey)));
}

#[test]
#[ignore = "subprocess fixture for process_lock_and_wal_recovery_after_unclean_exit"]
fn writer_child() {
    let Some(root) = std::env::var_os("STRATA_STORE_TEST_ROOT") else {
        return;
    };
    let root = Path::new(&root);
    match std::env::var("STRATA_STORE_TEST_MODE").unwrap().as_str() {
        "barrier" => {
            let store = Store::open(root).unwrap();
            let point = std::env::var("STRATA_STORE_TEST_POINT").unwrap();
            let result = if point.starts_with("put.") {
                store.put("b", "k", &b"new"[..], None).map(|_| ())
            } else if point.starts_with("complete.") {
                let id = std::env::var("STRATA_STORE_TEST_UPLOAD_ID").unwrap();
                complete_replacement(&store, &id).map(|_| ())
            } else if point.starts_with("upload_part.") {
                let id = std::env::var("STRATA_STORE_TEST_UPLOAD_ID").unwrap();
                store
                    .upload_part("b", "k", &id, Some("owner"), 1, b"replacement part")
                    .map(|_| ())
            } else if point.starts_with("delete_bucket.") {
                store.delete_bucket("b")
            } else {
                store.delete("b", "k")
            };
            assert!(
                matches!(result, Err(Error::Io(_))),
                "barrier missed: {result:?}"
            );
        }
        "locked" => assert!(matches!(Store::open(root), Err(Error::AlreadyOpen))),
        "upgrade" => {
            Store::open(root).unwrap();
        }
        "cleanup_failure" => assert!(matches!(Store::open(root), Err(Error::Io(_)))),
        "partial" => {
            struct ExitOnRead;

            impl Read for ExitOnRead {
                fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                    std::process::exit(0);
                }
            }

            let store = Store::open(root).unwrap();
            let input = io::repeat(7).take(256 * 1024).chain(ExitOnRead);
            store.put("b", "delete", input, None).unwrap();
            panic!("PUT returned before reading the end of the input");
        }
        "commit" => {
            let store = Store::open(root).unwrap();
            store.put("b", "put", &b"committed"[..], None).unwrap();
            store.delete("b", "delete").unwrap();
            // Bypass SQLite's connection destructor and checkpoint.
            std::process::exit(0);
        }
        mode => panic!("unexpected child mode {mode}"),
    }
}

pub(super) fn at_boundary(point: &str) -> io::Result<()> {
    if point == "complete.before_publish"
        && let Some(hook) = BEFORE_COMPLETE_PUBLISH.with(RefCell::take)
    {
        hook();
    }
    if point == "upload_part.after_dir_sync"
        && let Some(hook) = AFTER_PART_DIR_SYNC.with(RefCell::take)
    {
        hook();
    }
    if std::env::var("STRATA_STORE_TEST_POINT").as_deref() == Ok(point) {
        if std::env::var("STRATA_STORE_TEST_ACTION").as_deref() == Ok("exit") {
            std::process::exit(42);
        }
        return Err(io::Error::other("injected sync failure"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn startup_cleanup_rejects_a_linked_generation_directory() {
    let dir = tempdir().unwrap();
    drop(Store::open(dir.path()).unwrap());
    let generations = dir.path().join(GENERATIONS_DIR);
    let outside = tempdir().unwrap();
    let sentinel = outside.path().join(".put-Ab12Cd");
    fs::write(&sentinel, b"preserve").unwrap();
    fs::remove_dir(&generations).unwrap();
    std::os::unix::fs::symlink(outside.path(), &generations).unwrap();
    assert!(Store::open(dir.path()).is_err());
    assert_eq!(fs::read(sentinel).unwrap(), b"preserve");
}

#[test]
fn sqlite_full_does_not_publish_a_partial_catalog_entry() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "keep", &b"old"[..], None).unwrap();
    let catalog = store.catalog().unwrap();
    let pages: i64 = catalog
        .pragma_query_value(None, "page_count", |row| row.get(0))
        .unwrap();
    catalog
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    drop(catalog);

    // Force the SQLite pager to allocate more pages at publication.
    let key = "k".repeat(256 * 1024);
    let result = store.put("b", &key, &b"complete bytes"[..], None);
    assert!(
        matches!(result, Err(Error::Sqlite(ref error)) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull)),
        "{result:?}"
    );
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    assert!(matches!(store.get("b", &key), Err(Error::NoSuchKey)));
    assert_eq!(body(store.get("b", "keep").unwrap()), b"old");
}

#[cfg(target_os = "linux")]
fn small_volume() -> tempfile::TempDir {
    let mount = PathBuf::from(std::env::var_os("STRATA_TEST_TMPFS").unwrap());
    assert_eq!(rustix::fs::statfs(&mount).unwrap().f_type, 0x0102_1994);
    let stats = rustix::fs::statvfs(&mount).unwrap();
    assert_eq!(stats.f_blocks * stats.f_frsize, 8 * 1024 * 1024);
    tempfile::tempdir_in(mount).unwrap()
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires STRATA_TEST_TMPFS pointing to a dedicated 8 MiB Linux tmpfs"]
fn tmpfs_multipart_complete_can_retry_after_gc() {
    let dir = small_volume();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"old"[..], None).unwrap();
    let id = store
        .create_multipart_upload("b", "k", "owner", None, None)
        .unwrap();
    // Two 2.5 MiB generations fit. Publishing a third would consume the reserve.
    let mut noise = vec![0; 5 * 512 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut noise);
    store.upload_part("b", "k", &id, None, 1, &noise).unwrap();
    noise[0] ^= 1;
    let part = store.upload_part("b", "k", &id, None, 1, &noise).unwrap();
    let selection = [CompletedPart {
        number: 1,
        etag: part.etag,
    }];
    assert!(matches!(
        store.complete_multipart_upload("b", "k", &id, None, &selection),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::StorageFull
    ));
    drop(store);
    assert_eq!(maintenance::gc(dir.path(), true).unwrap().candidates, 1);
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(body(store.get("b", "k").unwrap()), b"old");
    assert_eq!(store.list_parts("b", "k", &id, None).unwrap(), [part]);
    store
        .complete_multipart_upload("b", "k", &id, None, &selection)
        .unwrap();
    assert_eq!(body(store.get("b", "k").unwrap()), noise);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires STRATA_TEST_TMPFS pointing to a dedicated 8 MiB Linux tmpfs"]
fn tmpfs_failed_overwrite_leaves_room_for_delete() {
    let dir = small_volume();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "k", &b"old"[..], None).unwrap();
    let mut noise = vec![0; 9 * 1024 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut noise);
    assert!(matches!(store.put("b", "k", &noise[..], None),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::StorageFull));
    assert_eq!(body(store.get("b", "k").unwrap()), b"old");
    assert_eq!(
        fs::read_dir(dir.path().join(GENERATIONS_DIR))
            .unwrap()
            .count(),
        1
    );
    store.delete("b", "k").unwrap();
    drop(store);
    assert!(matches!(
        Store::open(dir.path()).unwrap().get("b", "k"),
        Err(Error::NoSuchKey)
    ));
}

#[test]
fn get_checks_generation_identity_and_legacy_content() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    store.put("b", "one", &b"abc"[..], None).unwrap();
    store.put("b", "two", &b"xyz"[..], None).unwrap();
    let path_for = |key: &str| {
        let id = store
            .catalog()
            .unwrap()
            .query_row(
                "SELECT generation FROM objects WHERE bucket=?1 AND key=?2",
                params![b"b".as_slice(), key.as_bytes()],
                |r| r.get::<_, GenerationId>(0),
            )
            .unwrap();
        store.generation_path(id)
    };
    let path = path_for("one");
    fs::copy(path_for("two"), &path).unwrap();
    assert!(
        matches!(store.get("b", "one"), Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
    );

    // Independent v1 wire fixture, including a valid raw frame and index.
    let legacy = |data: &[u8; 3]| {
        let mut bytes = b"STF\x01\0\x03\0\0\0".to_vec();
        bytes.extend(data);
        bytes.extend(*blake3::hash(&bytes).as_bytes());
        let mut index = (bytes.len() as u64).to_le_bytes().to_vec();
        index.extend(b"STG\x01");
        index.extend(3u64.to_le_bytes());
        let seal = blake3::hash(&index);
        bytes.extend(index);
        bytes.extend(*seal.as_bytes());
        bytes
    };
    fs::write(&path, legacy(b"abc")).unwrap();
    assert_eq!(body(store.get("b", "one").unwrap()), b"abc");
    fs::write(&path, legacy(b"xyz")).unwrap();
    assert!(
        matches!(store.get("b", "one"), Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
    );
}

#[test]
fn interrupted_mutations_recover_at_commit_boundaries() {
    for (point, action, expected) in [
        ("put.file_sync", "error", Some(b"old")),
        ("put.dir_sync", "error", Some(b"old")),
        ("put.before_commit", "exit", Some(b"old")),
        ("put.after_commit", "exit", Some(b"new")),
        ("delete.before_commit", "exit", Some(b"old")),
        ("delete.after_commit", "exit", None),
    ] {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.create_bucket("b").unwrap();
        store.put("b", "k", &b"old"[..], None).unwrap();
        drop(store);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::writer_child", "--ignored", "--nocapture"])
            .env("STRATA_STORE_TEST_ROOT", dir.path())
            .env("STRATA_STORE_TEST_MODE", "barrier")
            .env("STRATA_STORE_TEST_POINT", point)
            .env("STRATA_STORE_TEST_ACTION", action)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if action == "exit" { 42 } else { 0 }),
            "{point}: {output:?}"
        );
        let store = Store::open(dir.path()).unwrap();
        match expected {
            Some(bytes) => assert_eq!(&body(store.get("b", "k").unwrap()), bytes, "{point}"),
            None => assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey))),
        }
    }
}

#[test]
fn delete_bucket_recovers_and_can_retry_at_commit_boundaries() {
    for (point, action, committed) in [
        ("delete_bucket.before_commit", "error", false),
        ("delete_bucket.before_commit", "exit", false),
        ("delete_bucket.after_commit", "exit", true),
    ] {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.create_bucket("b").unwrap();
        drop(store);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::writer_child", "--ignored", "--nocapture"])
            .env("STRATA_STORE_TEST_ROOT", dir.path())
            .env("STRATA_STORE_TEST_MODE", "barrier")
            .env("STRATA_STORE_TEST_POINT", point)
            .env("STRATA_STORE_TEST_ACTION", action)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if action == "exit" { 42 } else { 0 }),
            "{point}: {output:?}"
        );
        let store = Store::open(dir.path()).unwrap();
        if committed {
            assert!(matches!(store.delete_bucket("b"), Err(Error::NoSuchBucket)));
        } else {
            store.head_bucket("b").unwrap();
            store.delete_bucket("b").unwrap();
        }
        store.create_bucket("b").unwrap();
        assert!(matches!(store.get("b", "k"), Err(Error::NoSuchKey)));
    }
}

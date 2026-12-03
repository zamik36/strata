use std::io::{self, Read};
use std::path::Path;
use std::process::Command;
use std::sync::Barrier;
use std::thread;

use tempfile::tempdir;

use crate::{Error, ObjectMeta, Store};

use super::PutCondition;

struct BeforeRead<'a, F> {
    action: Option<F>,
    bytes: &'a [u8],
}

impl<F: FnOnce()> Read for BeforeRead<'_, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(action) = self.action.take() {
            action();
        }
        self.bytes.read(buf)
    }
}

fn assert_object(store: &Store, key: &str, bytes: &[u8], content_type: &str) {
    let mut object = store.get("b", key).unwrap();
    assert_eq!(object.meta.content_type.as_deref(), Some(content_type));
    let mut actual = Vec::new();
    object.copy_range(0..object.meta.len, &mut actual).unwrap();
    assert_eq!(actual, bytes);
}

fn during_upload(
    store: &Store,
    key: &str,
    condition: PutCondition<'_>,
    action: impl FnOnce() + Send,
) -> Result<ObjectMeta, Error> {
    store.put_conditional(
        "b",
        key,
        BeforeRead {
            action: Some(|| thread::scope(|scope| scope.spawn(action).join().unwrap())),
            bytes: b"conditional",
        },
        Some("text/plain"),
        condition,
    )
}

#[test]
fn concurrent_conditional_writers_publish_one_generation() {
    const WRITERS: usize = 4;
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let initial = store.put("b", "replace", &b"old"[..], None).unwrap();

    for (key, condition) in [
        ("create", PutCondition::IfAbsent),
        ("replace", PutCondition::IfMatch(&initial.etag)),
    ] {
        let at_read = Barrier::new(WRITERS);
        let winner = thread::scope(|scope| {
            let handles: Vec<_> = (0..WRITERS)
                .map(|writer| {
                    let store = &store;
                    let at_read = &at_read;
                    scope.spawn(move || {
                        store.put_conditional(
                            "b",
                            key,
                            BeforeRead {
                                action: Some(|| {
                                    at_read.wait();
                                }),
                                bytes: &[u8::try_from(writer).unwrap()],
                            },
                            Some("text/plain"),
                            condition,
                        )
                    })
                })
                .collect();
            let mut winners = Vec::new();
            for (writer, handle) in handles.into_iter().enumerate() {
                match handle.join().unwrap() {
                    Ok(_) => winners.push(u8::try_from(writer).unwrap()),
                    Err(Error::PreconditionFailed) => {}
                    Err(error) => panic!("writer {writer} failed: {error}"),
                }
            }
            assert_eq!(winners.len(), 1);
            winners[0]
        });
        assert_object(&store, key, &[winner], "text/plain");
    }
    assert_eq!(store.generations.read_dir().unwrap().count(), 3);
    assert!(store.delete_watches.lock().is_empty());
}

#[test]
fn condition_observes_committed_put_and_delete_during_staging() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();

    let store = &store;
    let result = during_upload(store, "create", PutCondition::IfAbsent, || {
        store
            .put("b", "create", &b"regular"[..], Some("text/plain"))
            .unwrap();
    });
    assert!(matches!(result, Err(Error::PreconditionFailed)));
    assert_object(store, "create", b"regular", "text/plain");

    let result = during_upload(store, "churn", PutCondition::IfAbsent, || {
        store.put("b", "churn", &b"regular"[..], None).unwrap();
        store.delete("b", "churn").unwrap();
    });
    assert!(matches!(result, Err(Error::ConditionalRequestConflict)));
    assert!(matches!(store.get("b", "churn"), Err(Error::NoSuchKey)));
    during_upload(store, "churn", PutCondition::IfAbsent, || {
        store.delete("b", "churn").unwrap(); // No current object to delete.
        store.delete("b", "create").unwrap();
    })
    .unwrap();
    assert_object(store, "churn", b"conditional", "text/plain");

    let old = store.put("b", "replace", &b"old"[..], None).unwrap();
    let result = during_upload(store, "replace", PutCondition::IfMatch(&old.etag), || {
        store
            .put("b", "replace", &b"regular"[..], Some("text/plain"))
            .unwrap();
    });
    assert!(matches!(result, Err(Error::PreconditionFailed)));
    assert_object(store, "replace", b"regular", "text/plain");

    let old = store.get("b", "replace").unwrap().meta.etag;
    let result = during_upload(store, "replace", PutCondition::IfMatch(&old), || {
        store.delete("b", "replace").unwrap();
    });
    assert!(matches!(result, Err(Error::NoSuchKey)));
    assert!(matches!(store.get("b", "replace"), Err(Error::NoSuchKey)));
    assert_eq!(store.generations.read_dir().unwrap().count(), 5);
    assert!(store.delete_watches.lock().is_empty());
}

#[test]
fn conditional_statement_failure_preserves_previous_generation() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let old = store
        .put("b", "k", &b"old"[..], Some("text/plain"))
        .unwrap();
    store
        .catalog()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_put BEFORE INSERT ON objects
         BEGIN SELECT RAISE(ABORT, 'injected statement failure'); END;",
        )
        .unwrap();
    let result = store.put_conditional(
        "b",
        "k",
        &b"new"[..],
        Some("application/json"),
        PutCondition::IfMatch(&old.etag),
    );
    assert!(matches!(result, Err(Error::Sqlite(_))));
    assert_eq!(store.generations.read_dir().unwrap().count(), 1);
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    assert_object(&store, "k", b"old", "text/plain");
}

#[test]
fn conditional_commit_failure_preserves_previous_generation() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let old = store
        .put("b", "k", &b"old"[..], Some("text/plain"))
        .unwrap();
    store
        .catalog()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TABLE parents (id INTEGER PRIMARY KEY);
             CREATE TEMP TABLE children (
                 parent_id INTEGER REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED
             );
             CREATE TEMP TRIGGER fail_commit AFTER UPDATE ON objects
             BEGIN INSERT INTO children VALUES (1); END;",
        )
        .unwrap();
    let result = store.put_conditional(
        "b",
        "k",
        &b"{}"[..],
        Some("application/json"),
        PutCondition::IfMatch(&old.etag),
    );
    assert!(matches!(
        result,
        Err(Error::Sqlite(rusqlite::Error::SqliteFailure(error, _)))
            if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
    ));
    // Retain the staged file on a commit error so GC can consult the catalog.
    assert_eq!(store.generations.read_dir().unwrap().count(), 2);
    assert_object(&store, "k", b"old", "text/plain");
    drop(store);
    let store = Store::open(dir.path()).unwrap();
    assert_object(&store, "k", b"old", "text/plain");
}

#[test]
fn conditional_create_can_retry_after_pre_commit_failure() {
    for (point, action, orphan_count) in [
        ("put.file_sync", "error", 0),
        ("put.dir_sync", "error", 0),
        ("put.before_commit", "error", 0),
        ("put.before_commit", "exit", 1),
    ] {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.create_bucket("b").unwrap();
        drop(store);

        run_put_child(dir.path(), "create", point, action);

        let store = Store::open(dir.path()).unwrap();
        assert!(matches!(store.get("b", "create"), Err(Error::NoSuchKey)));
        assert!(matches!(
            store.put_conditional(
                "b",
                "create",
                &b"{}"[..],
                None,
                PutCondition::IfMatch("missing"),
            ),
            Err(Error::NoSuchKey)
        ));
        assert_eq!(store.generations.read_dir().unwrap().count(), orphan_count);
        store
            .put_conditional(
                "b",
                "create",
                &b"{}"[..],
                Some("application/json"),
                PutCondition::IfAbsent,
            )
            .unwrap();
        assert_object(&store, "create", b"{}", "application/json");
    }
}

#[test]
fn retries_after_commit_without_ack_follow_current_etag() {
    let dir = tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.create_bucket("b").unwrap();
    let original = store
        .put("b", "replace", &b"{}"[..], Some("text/plain"))
        .unwrap();
    drop(store);

    for key in ["create", "replace"] {
        run_put_child(dir.path(), key, "put.after_commit", "exit");
    }

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.generations.read_dir().unwrap().count(), 3);
    assert!(matches!(
        store.put_conditional(
            "b",
            "create",
            &b"{}"[..],
            Some("text/plain"),
            PutCondition::IfAbsent,
        ),
        Err(Error::PreconditionFailed)
    ));
    assert_object(&store, "create", b"{}", "application/json");
    assert_object(&store, "replace", b"{}", "application/json");
    assert_eq!(store.get("b", "replace").unwrap().meta.etag, original.etag);

    let retry = store
        .put_conditional(
            "b",
            "replace",
            &b"{}"[..],
            Some("application/json"),
            PutCondition::IfMatch(&original.etag),
        )
        .unwrap();
    assert_eq!(retry.etag, original.etag);
    assert_object(&store, "replace", b"{}", "application/json");
    assert_eq!(store.generations.read_dir().unwrap().count(), 4);
}

fn run_put_child(root: &Path, key: &str, point: &str, action: &str) {
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "conditional::tests::conditional_put_child",
        ])
        .env("STRATA_CONDITIONAL_TEST_ROOT", root)
        .env("STRATA_CONDITIONAL_TEST_KEY", key)
        .env("STRATA_STORE_TEST_POINT", point)
        .env("STRATA_STORE_TEST_ACTION", action)
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(if action == "exit" { 42 } else { 0 }),
        "{point}/{action}: {child:?}"
    );
}

#[test]
#[ignore = "subprocess fixture for conditional PUT failure tests"]
fn conditional_put_child() {
    let Some(root) = std::env::var_os("STRATA_CONDITIONAL_TEST_ROOT") else {
        return;
    };
    let key = std::env::var("STRATA_CONDITIONAL_TEST_KEY").unwrap();
    let store = Store::open(root.as_ref()).unwrap();
    let original;
    let condition = match key.as_str() {
        "create" => PutCondition::IfAbsent,
        "replace" => {
            original = store.get("b", &key).unwrap().meta.etag;
            PutCondition::IfMatch(&original)
        }
        _ => panic!("unexpected key {key}"),
    };
    let result = store.put_conditional("b", &key, &b"{}"[..], Some("application/json"), condition);
    assert_eq!(
        std::env::var("STRATA_STORE_TEST_ACTION").as_deref(),
        Ok("error")
    );
    assert!(matches!(result, Err(Error::Io(_))));
}

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use strata_store::{Error, Store};

fn generations(root: &Path) -> BTreeMap<OsString, Vec<u8>> {
    fs::read_dir(root.join("generations"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), fs::read(entry.path()).unwrap())
        })
        .collect()
}

#[test]
fn cli_roundtrip_copies_only_reachable_generations_and_preserves_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let snapshot = dir.path().join("snapshot");
    let restored = dir.path().join("restored");

    let store = Store::open(&source).unwrap();
    store.create_bucket("bucket").unwrap();
    store.create_bucket("empty bucket").unwrap();
    let key = "../κλειδί\0";
    store.put("bucket", key, b"old".as_slice(), None).unwrap();
    store
        .put("bucket", "deleted", b"gone".as_slice(), None)
        .unwrap();
    let unreachable = generations(&source);

    let data: Vec<u8> = (0..531_005).map(|i| (i % 251) as u8).collect();
    let meta = store
        .put("bucket", key, data.as_slice(), Some("text/κείμενο\0"))
        .unwrap();
    let empty = store.put("bucket", "empty", io::empty(), None).unwrap();
    store.delete("bucket", "deleted").unwrap();
    drop(store);

    let admin = |operation, input: &Path, dest: &Path| {
        Command::new(env!("CARGO_BIN_EXE_strata-admin"))
            .arg(operation)
            .arg(input)
            .arg(dest)
            .output()
            .unwrap()
    };
    let output = admin("export", &source, &snapshot);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut reachable = generations(&source);
    reachable.retain(|name, _| !unreachable.contains_key(name));
    assert_eq!(reachable.len(), 2);
    assert_eq!(generations(&snapshot), reachable);

    let output = admin("restore", &snapshot, &restored);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(generations(&restored), reachable);
    assert!(restored.join("writer.lock").is_file());
    assert!(admin("restore", &snapshot, &restored).status.code() == Some(1));

    let store = Store::open(&restored).unwrap();
    store.head_bucket("empty bucket").unwrap();
    assert!(matches!(
        store.get("bucket", "deleted"),
        Err(Error::NoSuchKey)
    ));
    let mut object = store.get("bucket", key).unwrap();
    assert_eq!(object.meta.etag, meta.etag);
    assert_eq!(object.meta.len, meta.len);
    assert_eq!(object.meta.content_type, meta.content_type);
    let mut read = Vec::new();
    object.copy_range(0..meta.len, &mut read).unwrap();
    assert_eq!(read, data);
    let object = store.get("bucket", "empty").unwrap();
    assert_eq!(object.meta.len, 0);
    assert_eq!(object.meta.etag, empty.etag);
    assert_eq!(object.meta.content_type, None);
}

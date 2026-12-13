use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rusqlite::{OptionalExtension, Transaction, params};

use super::{Error, ObjectMeta, PutUpload, object_etag};

/// A precondition on the current object for [`crate::Store::put_conditional`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PutCondition<'a> {
    /// Create only if the key is absent. An existing key returns
    /// [`Error::PreconditionFailed`]. If a DELETE removes the key during
    /// this PUT and it is still absent at publication, return
    /// [`Error::ConditionalRequestConflict`].
    IfAbsent,
    /// Replace only if the current ETag exactly matches the given unquoted
    /// string, as returned by [`crate::ObjectMeta::etag`]. A mismatch returns
    /// [`Error::PreconditionFailed`] and a missing key returns [`Error::NoSuchKey`].
    /// Multipart ETags also depend on how the plaintext is split into parts.
    IfMatch(&'a str),
}

pub(super) enum PublicationCondition {
    IfAbsent(DeleteWatch),
    IfMatch(String),
}

impl PublicationCondition {
    pub(super) fn check(&self, tx: &Transaction<'_>, bucket: &str, key: &str) -> Result<(), Error> {
        let current = tx
            .query_row(
                "SELECT etag, multipart_layout, len FROM objects WHERE bucket = ?1 AND key = ?2",
                params![bucket.as_bytes(), key.as_bytes()],
                |row| object_etag(row.get(0)?, row.get_ref(1)?.as_blob_or_null()?, row.get(2)?),
            )
            .optional()?;
        match (self, current) {
            (Self::IfAbsent(watch), None) => {
                if watch.was_deleted() {
                    return Err(Error::ConditionalRequestConflict);
                }
                Ok(())
            }
            (Self::IfMatch(_), None) => Err(Error::NoSuchKey),
            (Self::IfMatch(expected), Some(current)) if *expected == current => Ok(()),
            _ => Err(Error::PreconditionFailed),
        }
    }
}

// Registration and deletion run under the catalog lock, as does the final
// condition check. Only keys with active create-only uploads need a watch.
#[derive(Debug, Default)]
pub(super) struct DeleteWatches(Mutex<WatchedBuckets>);

type WatchedBuckets = HashMap<String, HashMap<String, WatchEntry>>;

#[derive(Debug, Default)]
struct WatchEntry {
    deleted: Arc<AtomicBool>,
    uploads: usize,
}

impl DeleteWatches {
    fn lock(&self) -> MutexGuard<'_, WatchedBuckets> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn watch(self: &Arc<Self>, bucket: &str, key: &str) -> DeleteWatch {
        let mut buckets = self.lock();
        let keys = buckets.entry(bucket.to_owned()).or_default();
        let entry = keys.entry(key.to_owned()).or_default();
        entry.uploads += 1;
        DeleteWatch {
            watches: Arc::clone(self),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            deleted: Arc::clone(&entry.deleted),
        }
    }

    pub(super) fn mark_deleted(&self, bucket: &str, key: &str) {
        let mut buckets = self.lock();
        if let Some(keys) = buckets.get_mut(bucket) {
            if let Some(entry) = keys.remove(key) {
                entry.deleted.store(true, Ordering::Relaxed);
            }
            if keys.is_empty() {
                buckets.remove(bucket);
            }
        }
    }
}

pub(super) struct DeleteWatch {
    watches: Arc<DeleteWatches>,
    bucket: String,
    key: String,
    deleted: Arc<AtomicBool>,
}

impl DeleteWatch {
    fn was_deleted(&self) -> bool {
        self.deleted.load(Ordering::Relaxed)
    }
}

impl Drop for DeleteWatch {
    fn drop(&mut self) {
        let mut buckets = self.watches.lock();
        if self.was_deleted() {
            // The DELETE removed our entry. A later upload can have a new one.
            return;
        }
        if let Some(keys) = buckets.get_mut(&self.bucket) {
            if let Some(entry) = keys.get_mut(&self.key) {
                entry.uploads -= 1;
                if entry.uploads == 0 {
                    keys.remove(&self.key);
                }
            }
            if keys.is_empty() {
                buckets.remove(&self.bucket);
            }
        }
    }
}

/// A create-only PUT registered before its body is received. Dropping this
/// handle cancels the observation without touching the object.
pub struct CreateUpload(pub(super) PutUpload);

impl CreateUpload {
    /// Publishes the body under the key and condition fixed at registration.
    pub fn finish(
        self,
        input: impl std::io::Read,
        content_type: Option<&str>,
    ) -> Result<ObjectMeta, Error> {
        self.0.finish(input, content_type)
    }
}

#[cfg(test)]
mod tests;

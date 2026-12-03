//! Indexed, bounded listing of the current catalog. Each page observes
//! one catalog state. A subsequent page observes the catalog at its own read.

use std::io;
use std::time::SystemTime;

use rusqlite::{OptionalExtension, Row, params};

use crate::{Error, GenerationId, Store, require_bucket};

pub const MAX_OBJECTS_PER_PAGE: usize = 1_000;
pub const MAX_BUCKETS_PER_LIST: usize = 1_000;
pub const MAX_BUCKETS_PER_PAGE: usize = 10_000;
pub const MAX_KEY_BYTES: usize = 1_024;
pub const MAX_BUCKET_BYTES: usize = 63;
const SEEK_BUCKETS: &str = "SELECT name FROM buckets
    WHERE name >= ?1 AND name < ?2 ORDER BY name LIMIT ?3";
const SEEK_OBJECT: &str = "SELECT key, generation, len, etag FROM objects
    WHERE bucket = ?1 AND key >= ?2 AND key < ?3 ORDER BY key LIMIT 1";

pub struct BucketPage {
    pub names: Vec<String>,
    /// Last emitted name, present only when at least one more match exists.
    pub next_after: Option<String>,
}

/// Selection and position for a page of objects and common prefixes.
pub struct ListObjects<'a> {
    pub prefix: &'a str,
    pub group_by_slash: bool,
    pub start_after: Option<&'a str>,
    /// The last entry emitted by a previous page with the same selection.
    pub after: Option<&'a str>,
    pub limit: usize,
}

pub struct ObjectPage {
    pub entries: Vec<ListEntry>,
    /// Present only when at least one more entry exists.
    pub next_after: Option<String>,
}

pub enum ListEntry {
    Object(ListedObject),
    CommonPrefix(String),
}

pub struct ListedObject {
    pub key: String,
    pub len: u64,
    /// Lowercase MD5 hex without quotes.
    pub etag: String,
    /// Modification time of the published generation file. A restore that
    /// rewrites that file can change this value.
    pub last_modified: SystemTime,
}

struct CatalogObject {
    generation: GenerationId,
    len: u64,
    etag: [u8; 16],
}

impl Store {
    /// Lists buckets in BLOB order. Returns `None` if more than
    /// [MAX_BUCKETS_PER_LIST] buckets exist.
    pub fn list_buckets(&self) -> Result<Option<Vec<String>>, Error> {
        let page = self.list_buckets_page("", None, MAX_BUCKETS_PER_LIST)?;
        Ok(page.next_after.is_none().then_some(page.names))
    }

    /// Lists names matching `prefix` in BLOB order, strictly after `after`.
    /// Reads at most the requested limit, capped at [MAX_BUCKETS_PER_PAGE],
    /// plus one lookahead. A zero limit produces an empty page.
    pub fn list_buckets_page(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<BucketPage, Error> {
        let limit = limit.min(MAX_BUCKETS_PER_PAGE);
        let mut page = BucketPage {
            names: Vec::new(),
            next_after: None,
        };
        if limit == 0 || prefix.len() > MAX_BUCKET_BYTES {
            return Ok(page);
        }
        let lower = after.map(after_key);
        let lower = prefix.as_bytes().max(lower.as_deref().unwrap_or_default());
        let catalog = self.catalog()?;
        let mut query = catalog.prepare(SEEK_BUCKETS)?;
        let mut rows = query.query(params![lower, prefix_end(prefix), limit + 1])?;
        while let Some(row) = rows.next()? {
            if page.names.len() == limit {
                page.next_after = page.names.last().cloned();
                break;
            }
            page.names.push(read_name(row, MAX_BUCKET_BYTES)?);
        }
        Ok(page)
    }

    /// Reads at most one indexed row per result, plus one lookahead and, when
    /// StartAfter is inside a group, at most one excluded group.
    pub fn list_objects(
        &self,
        bucket: &str,
        options: ListObjects<'_>,
    ) -> Result<ObjectPage, Error> {
        let limit = options.limit.min(MAX_OBJECTS_PER_PAGE);
        let mut selected: Vec<(String, Option<CatalogObject>)> = Vec::new();
        let mut next_after = None;
        {
            let catalog = self.catalog()?;
            require_bucket(&catalog, bucket.as_bytes())?;
            if limit == 0 {
                return Ok(ObjectPage {
                    entries: Vec::new(),
                    next_after: None,
                });
            }
            let prefix = options.prefix;
            let upper = prefix_end(prefix);
            let mut lower = prefix.as_bytes().to_vec();
            if let Some(start_after) = options.start_after {
                lower = lower.max(after_key(start_after));
            }
            if let Some(after) = options.after {
                let grouped = options.group_by_slash
                    && after
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.ends_with('/'));
                lower = lower.max(if grouped {
                    prefix_end(after)
                } else {
                    after_key(after)
                });
            }

            let mut seek = catalog.prepare(SEEK_OBJECT)?;
            while lower < upper {
                let candidate = seek
                    .query_row(params![bucket.as_bytes(), lower, upper], |row| {
                        let key = read_name(row, MAX_KEY_BYTES)?;
                        let object = CatalogObject {
                            generation: row.get(1)?,
                            len: row.get(2)?,
                            etag: row.get(3)?,
                        };
                        Ok((key, object))
                    })
                    .optional()?;
                let Some((mut name, object)) = candidate else {
                    break;
                };
                let mut object = Some(object);
                if options.group_by_slash
                    && let Some(slash) = name[prefix.len()..].find('/')
                {
                    name.truncate(prefix.len() + slash + 1);
                    lower = prefix_end(&name);
                    object = None;
                    if options
                        .start_after
                        .is_some_and(|after| name.as_str() <= after)
                    {
                        continue;
                    }
                } else {
                    lower = after_key(&name);
                }
                if selected.len() == limit {
                    next_after = selected.last().map(|(name, _)| name.clone());
                    break;
                }
                selected.push((name, object));
            }
        }

        // The generation is immutable and stays on disk while the store is
        // open. Read only the returned objects' timestamps outside the lock.
        let entries = selected
            .into_iter()
            .map(|(key, object)| match object {
                Some(object) => Ok(ListEntry::Object(ListedObject {
                    key,
                    len: object.len,
                    etag: format!("{:x}", md5::Digest(object.etag)),
                    last_modified: self
                        .generation_path(object.generation)
                        .metadata()?
                        .modified()?,
                })),
                None => Ok(ListEntry::CommonPrefix(key)),
            })
            .collect::<Result<_, Error>>()?;
        Ok(ObjectPage {
            entries,
            next_after,
        })
    }
}

fn read_name(row: &Row<'_>, max: usize) -> rusqlite::Result<String> {
    let bytes = row.get_ref(0)?.as_blob()?;
    if bytes.len() > max {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "catalog name exceeds S3 length limit",
            )
            .into(),
        ));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, error.into())
        })
}

// An inclusive lower bound immediately after an exact BLOB key.
fn after_key(key: &str) -> Vec<u8> {
    let mut bound = key.as_bytes().to_vec();
    bound.push(0);
    bound
}

// The exclusive upper bound for a UTF-8 prefix can itself be non-UTF-8.
fn prefix_end(prefix: &str) -> Vec<u8> {
    let mut bound = prefix.as_bytes().to_vec();
    if let Some(last) = bound.last_mut() {
        *last += 1;
    } else {
        // No valid UTF-8 key starts with this byte.
        bound.push(0xff);
    }
    bound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_use_indexed_bounds_and_count_once_across_full_pages() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path()).unwrap();
        let bucket = "test-bucket";
        store.create_bucket(bucket).unwrap();
        {
            let mut catalog = store.catalog().unwrap();
            let plan = catalog
                .query_row(
                    &format!("EXPLAIN QUERY PLAN {SEEK_OBJECT}"),
                    params![bucket.as_bytes(), b"p/".as_slice(), b"p0".as_slice()],
                    |row| row.get::<_, String>(3),
                )
                .unwrap();
            assert!(
                plan.contains("USING PRIMARY KEY (bucket=? AND key>? AND key<?)"),
                "{plan}"
            );
            let transaction = catalog.transaction().unwrap();
            {
                let mut insert = transaction
                    .prepare(
                        "INSERT INTO objects (bucket, key, generation, len, etag)
                     VALUES (?1, ?2, ?3, 0, zeroblob(16))",
                    )
                    .unwrap();
                // Grouped entries come from the catalog even if no generation
                // files are accessible. Only returned objects need a timestamp.
                for id in 0..20_000_u128 {
                    let key = format!("p/0000/{id:05}");
                    insert
                        .execute(params![bucket.as_bytes(), key.as_bytes(), id.to_le_bytes()])
                        .unwrap();
                }
                for group in 1..=1_000_u128 {
                    let key = format!("p/{group:04}/item");
                    insert
                        .execute(params![
                            bucket.as_bytes(),
                            key.as_bytes(),
                            (20_000 + group).to_le_bytes()
                        ])
                        .unwrap();
                }
            }
            transaction.commit().unwrap();
        }

        let page = |limit, start_after, after| {
            store
                .list_objects(
                    bucket,
                    ListObjects {
                        prefix: "p/",
                        group_by_slash: true,
                        start_after,
                        after,
                        limit,
                    },
                )
                .unwrap()
        };
        let first = page(1_000, None, None);
        assert_eq!(first.entries.len(), 1_000);
        assert!(matches!(&first.entries[0], ListEntry::CommonPrefix(name) if name == "p/0000/"));
        assert_eq!(first.next_after.as_deref(), Some("p/0999/"));
        let last = page(1_000, None, first.next_after.as_deref());
        assert!(matches!(&last.entries[..], [ListEntry::CommonPrefix(name)] if name == "p/1000/"));
        assert_eq!(last.next_after, None);

        let skipped = page(1, Some("p/0000/00001"), None);
        assert!(
            matches!(&skipped.entries[..], [ListEntry::CommonPrefix(name)] if name == "p/0001/")
        );
        assert_eq!(skipped.next_after.as_deref(), Some("p/0001/"));
    }

    #[test]
    fn bucket_pages_seek_the_legacy_primary_key() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path()).unwrap();
        {
            let mut catalog = store.catalog().unwrap();
            let plan = catalog
                .query_row(
                    &format!("EXPLAIN QUERY PLAN {SEEK_BUCKETS}"),
                    params![b"bucket-".as_slice(), b"bucket.".as_slice(), 1],
                    |row| row.get::<_, String>(3),
                )
                .unwrap();
            assert!(
                plan.contains("USING PRIMARY KEY (name>? AND name<?)"),
                "{plan}"
            );
            let transaction = catalog.transaction().unwrap();
            {
                let mut insert = transaction
                    .prepare("INSERT INTO buckets VALUES (?1)")
                    .unwrap();
                for id in (0..=MAX_BUCKETS_PER_LIST).rev() {
                    insert
                        .execute([format!("bucket-{id:04}").as_bytes()])
                        .unwrap();
                }
                insert.execute([b"bucket.legacy".as_slice()]).unwrap();
            }
            transaction.commit().unwrap();
        }
        drop(store);
        let store = Store::open(directory.path()).unwrap();
        assert!(store.list_buckets().unwrap().is_none());

        let page = store
            .list_buckets_page("bucket-", None, MAX_BUCKETS_PER_LIST)
            .unwrap();
        let expected = (0..MAX_BUCKETS_PER_LIST).map(|id| format!("bucket-{id:04}"));
        assert!(page.names.into_iter().eq(expected));
        assert_eq!(page.next_after.as_deref(), Some("bucket-0999"));
        let last = store
            .list_buckets_page("bucket-", page.next_after.as_deref(), 1)
            .unwrap();
        assert_eq!(last.names, ["bucket-1000"]);
        assert_eq!(last.next_after, None);

        let empty = store
            .list_buckets_page("bucket-", Some("bucket.legacy"), 1)
            .unwrap();
        assert!(empty.names.is_empty());
        assert_eq!(empty.next_after, None);
    }
}

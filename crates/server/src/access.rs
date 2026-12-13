//! A startup-only JSON array of exact bucket grants. Each object has an
//! access_key_id, secret_env, bucket, and access ("read" or "read-write").
//! Optional max_in_flight sets a per-key operation limit (1..=MAX_CONNECTIONS).
//! The file is limited to 64 KiB and at most 128 grants.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use s3s::auth::SimpleAuth;
use s3s::path::{S3Path, check_bucket_name};
use s3s::{S3ErrorCode, S3Result};
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio::sync::Semaphore;

use crate::MAX_CONNECTIONS;

const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_KEYS: usize = 128;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_SECRET_BYTES: usize = 1024;

pub(super) struct BucketKeys {
    admin_id: String,
    grants: HashMap<String, BucketGrant>,
}

pub(super) struct BucketGrant {
    pub bucket: String,
    pub slots: Option<Arc<Semaphore>>,
    access: Access,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Access {
    Read,
    ReadWrite,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    access_key_id: String,
    secret_env: String,
    bucket: String,
    access: Access,
    #[serde(default, deserialize_with = "present_limit")]
    max_in_flight: Option<Box<RawValue>>,
}

fn present_limit<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(deserializer).map(Some)
}

impl BucketKeys {
    pub(super) fn load(
        admin_id: String,
        admin_secret: String,
        file: Option<&Path>,
    ) -> Result<(SimpleAuth, Self), String> {
        let Some(path) = file else {
            let auth = SimpleAuth::from_single(admin_id.clone(), admin_secret);
            return Ok((
                auth,
                Self {
                    admin_id,
                    grants: HashMap::new(),
                },
            ));
        };
        let read_error = "--bucket-keys must be a readable regular file";
        if !path.metadata().map_err(|_| read_error)?.is_file() {
            return Err(read_error.into());
        }
        let mut bytes = Vec::new();
        File::open(path)
            .map_err(|_| read_error)?
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| read_error)?;
        Self::parse(admin_id, admin_secret, &bytes, |name| {
            std::env::var(name).ok()
        })
    }

    fn parse(
        admin_id: String,
        admin_secret: String,
        bytes: &[u8],
        secret_from_env: impl Fn(&str) -> Option<String>,
    ) -> Result<(SimpleAuth, Self), String> {
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(format!("--bucket-keys exceeds {MAX_FILE_BYTES} bytes"));
        }
        // Avoid including fragments of untrusted input in parser diagnostics.
        let entries: Vec<&RawValue> = serde_json::from_slice(bytes)
            .map_err(|_| "--bucket-keys must be a JSON array of credential objects")?;
        if entries.len() > MAX_KEYS {
            return Err(format!("--bucket-keys exceeds {MAX_KEYS} entries"));
        }

        // SigV4's signing key is derived from the secret, independent of the
        // access key ID. Sharing secrets would let a caller switch identities.
        let mut secrets = HashSet::from([blake3::hash(admin_secret.as_bytes())]);
        let mut auth = SimpleAuth::from_single(admin_id.clone(), admin_secret);
        let mut grants = HashMap::with_capacity(entries.len());
        for (index, raw) in entries.into_iter().enumerate() {
            let error = |message| format!("--bucket-keys entry {}: {message}", index + 1);
            // Derived serde structs also accept positional arrays.
            if !raw.get().starts_with('{') {
                return Err(error("expected a credential object"));
            }
            let entry: Entry = serde_json::from_str(raw.get()).map_err(|_| {
                error("invalid credential object (missing, invalid, unknown, or duplicate field)")
            })?;
            let slots = entry
                .max_in_flight
                .map(|raw| {
                    serde_json::from_str::<usize>(raw.get())
                        .ok()
                        .filter(|limit| (1..=MAX_CONNECTIONS).contains(limit))
                        .map(|limit| Arc::new(Semaphore::new(limit)))
                        .ok_or_else(|| {
                            format!(
                                "--bucket-keys entry {}: max_in_flight must be an integer in 1..={MAX_CONNECTIONS}",
                                index + 1
                            )
                        })
                })
                .transpose()?;
            if !valid_identifier(&entry.access_key_id, b"_-") {
                return Err(error("invalid access_key_id"));
            }
            if entry.access_key_id == admin_id || grants.contains_key(&entry.access_key_id) {
                return Err(error("duplicate access_key_id"));
            }
            if !check_bucket_name(&entry.bucket) {
                return Err(error("invalid bucket name"));
            }
            if !valid_identifier(&entry.secret_env, b"_")
                || entry.secret_env.as_bytes()[0].is_ascii_digit()
            {
                return Err(error("invalid secret_env name"));
            }
            let secret = secret_from_env(&entry.secret_env)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    error("secret_env must name a nonempty UTF-8 environment variable")
                })?;
            if secret.len() > MAX_SECRET_BYTES {
                return Err(error("secret_env value exceeds 1024 bytes"));
            }
            if !secrets.insert(blake3::hash(secret.as_bytes())) {
                return Err(error("duplicate signing secret"));
            }
            auth.register(entry.access_key_id.clone(), secret.into());
            grants.insert(
                entry.access_key_id,
                BucketGrant {
                    bucket: entry.bucket,
                    slots,
                    access: entry.access,
                },
            );
        }
        Ok((auth, Self { admin_id, grants }))
    }

    /// Admin has unrestricted bucket scope. Reject unknown identities explicitly.
    pub(super) fn grant(&self, access_key: &str) -> S3Result<Option<&BucketGrant>> {
        if access_key == self.admin_id {
            return Ok(None);
        }
        self.grants
            .get(access_key)
            .map(Some)
            .ok_or_else(|| S3ErrorCode::AccessDenied.into())
    }

    pub(super) fn admin_id(&self) -> &str {
        &self.admin_id
    }
}

impl BucketGrant {
    pub(super) fn permits(&self, operation: &str, path: &S3Path) -> bool {
        if operation == "ListBuckets" {
            return path.is_root();
        }
        if path.get_bucket_name() != Some(self.bucket.as_str()) {
            return false;
        }
        match operation {
            "HeadBucket" | "ListObjectsV2" | "GetObject" | "HeadObject" => true,
            "PutObject"
            | "DeleteObject"
            | "CreateMultipartUpload"
            | "CompleteMultipartUpload"
            | "AbortMultipartUpload"
            | "UploadPart"
            | "ListParts"
            | "ListMultipartUploads" => matches!(self.access, Access::ReadWrite),
            _ => false,
        }
    }
}

fn valid_identifier(value: &str, punctuation: &[u8]) -> bool {
    (1..=MAX_IDENTIFIER_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn parse(config: &Value) -> Result<(SimpleAuth, BucketKeys), String> {
        BucketKeys::parse(
            "admin".into(),
            "root-secret".into(),
            config.to_string().as_bytes(),
            |name| match name {
                "APP_SECRET" => Some("app-secret".into()),
                "ADMIN_SECRET" => Some("root-secret".into()),
                _ => None,
            },
        )
    }

    fn grant_entry() -> Value {
        json!({"access_key_id":"app", "secret_env":"APP_SECRET", "bucket":"telemetry", "access":"read"})
    }

    #[test]
    fn config_validates_identity_scope_and_secret_separation() {
        let (_, keys) = parse(&json!([grant_entry()])).unwrap();
        assert!(keys.grant("admin").unwrap().is_none());
        assert!(keys.grant("unknown").is_err());
        assert_eq!(keys.grant("app").unwrap().unwrap().bucket, "telemetry");
        for (field, invalid) in [
            ("access_key_id", "admin"),
            ("secret_env", "ADMIN_SECRET"),
            ("secret_env", "MISSING"),
            ("bucket", "Bad Bucket"),
            ("access", "admin"),
            ("unknown", "sensitive-marker"),
        ] {
            let mut entry = grant_entry();
            entry[field] = json!(invalid);
            let message = parse(&json!([entry])).err().expect("invalid config");
            assert!(!message.contains("sensitive-marker"));
        }
        let mut alias = grant_entry();
        alias["access_key_id"] = json!("alias");
        assert!(parse(&json!([grant_entry(), alias])).is_err());
        assert!(parse(&json!([grant_entry(), grant_entry()])).is_err());
    }

    #[test]
    fn config_bounds_and_shape_are_checked_before_secret_lookup() {
        let too_many = json!(vec![0; MAX_KEYS + 1]).to_string();
        let too_large = vec![b' '; MAX_FILE_BYTES as usize + 1];
        for bytes in [
            too_many.as_bytes(),
            &too_large,
            br#"[["id","ENV","bucket","read"]]"#,
            b"{}",
        ] {
            assert!(
                BucketKeys::parse("admin".into(), "root-secret".into(), bytes, |_| {
                    panic!("unexpected secret lookup")
                })
                .is_err()
            );
        }
    }
}

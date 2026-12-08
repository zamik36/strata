//! Native TLS takes a PEM certificate chain (leaf first) and one unencrypted PEM key.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio_rustls::rustls::server::ParsedCertificate;

const MAX_PEM_BYTES: u64 = 1024 * 1024;
const REJECTION_DRAIN_LIMIT: u64 = 64 * 1024;
const REJECTION_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

pub(super) async fn drain_after_rejection(socket: &mut TcpStream) {
    // Hyper has already flushed the HTTP error and rustls has half-closed
    // TCP. Dropping immediately with unread bytes can reset the connection
    // before the peer reads the error (RFC 9112, section 9.6). Discard raw
    // bytes because the HTTP connection has already ended.
    let _ = timeout(
        REJECTION_DRAIN_TIMEOUT,
        tokio::io::copy(
            &mut socket.take(REJECTION_DRAIN_LIMIT),
            &mut tokio::io::sink(),
        ),
    )
    .await;
}

pub(super) struct Files {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Files {
    pub(super) fn load(self) -> Result<TlsAcceptor, &'static str> {
        // Emit fixed diagnostics even when parsing fails on attacker-controlled bytes.
        let cert_error = "--tls-cert must be a readable PEM certificate chain";
        let key_error = "--tls-key must be a readable PEM file with one unencrypted private key";
        let chain = read_pem::<CertificateDer<'static>>(&self.cert).ok_or(cert_error)?;
        for cert in &chain {
            ParsedCertificate::try_from(cert).map_err(|_| cert_error)?;
        }
        let mut keys = read_pem::<PrivateKeyDer<'static>>(&self.key).ok_or(key_error)?;
        let key = keys.pop().filter(|_| keys.is_empty()).ok_or(key_error)?;

        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_| "Invalid TLS private key or key does not match the leaf certificate")?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

fn read_pem<T: PemObject>(path: &Path) -> Option<Vec<T>> {
    if !path.metadata().ok()?.is_file() {
        return None;
    }
    let mut pem = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut pem)
        .ok()?;
    if pem.len() as u64 > MAX_PEM_BYTES {
        return None;
    }

    // The decoder can skip an unfinished block when it finds the next BEGIN.
    // Every declared block in this operator-provided file must decode as T.
    let declared = pem
        .split(|byte| matches!(byte, b'\r' | b'\n'))
        .filter(|line| line.starts_with(b"-----BEGIN "))
        .count();
    let items = T::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (declared == items.len() && !items.is_empty()).then_some(items)
}

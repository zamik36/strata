mod access;
mod gateway;
mod metrics;
mod request_id;
mod tls;
mod trailer;

use std::convert::Infallible;
use std::env;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hyper::body::{Body as _, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, TRANSFER_ENCODING};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use s3s::header::X_AMZ_CONTENT_SHA256;
use s3s::service::S3Service;
use s3s::{Body, HttpResponse, S3Error, S3ErrorCode, S3Result, s3_error};
use strata_store::Store;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

const USAGE: &str = "Usage: strata-server --data-dir DIR --listen 127.0.0.1:PORT \
    [--tls-cert PEM --tls-key PEM] [--bucket-keys FILE] [--metrics-listen SOCKET_ADDR] [--log-requests]";
const MAX_CONNECTIONS: usize = 16;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Shared with the storage job, so a disconnect cannot free its slot early.
#[derive(Clone)]
struct ConnectionSlot {
    _permit: Arc<OwnedSemaphorePermit>,
}

struct Args {
    data_dir: PathBuf,
    listen: SocketAddr,
    metrics_listen: Option<SocketAddr>,
    tls: Option<tls::Files>,
    bucket_keys: Option<PathBuf>,
    log_requests: bool,
}

impl Args {
    fn parse() -> Result<Option<Self>, &'static str> {
        let mut args = env::args_os().skip(1);
        let mut data_dir = None;
        let mut listen = None;
        let mut metrics_listen = None;
        let mut cert = None;
        let mut key = None;
        let mut bucket_keys = None;
        let mut log_requests = false;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--data-dir") if data_dir.is_none() => {
                    data_dir = Some(PathBuf::from(args.next().ok_or(USAGE)?));
                }
                Some("--listen") if listen.is_none() => {
                    let address = args.next().ok_or(USAGE)?;
                    listen = address
                        .to_str()
                        .and_then(|value| value.parse::<SocketAddr>().ok());
                    if !listen.is_some_and(|address| address.ip().is_loopback()) {
                        return Err(
                            "--listen must be a loopback socket address (127.0.0.1:PORT or [::1]:PORT)",
                        );
                    }
                }
                Some("--metrics-listen") if metrics_listen.is_none() => {
                    let error = "--metrics-listen must be a loopback socket address (127.0.0.1:PORT or [::1]:PORT)";
                    let address = args.next().ok_or(error)?;
                    metrics_listen = address
                        .to_str()
                        .and_then(|value| value.parse::<SocketAddr>().ok())
                        .filter(|address| address.ip().is_loopback());
                    if metrics_listen.is_none() {
                        return Err(error);
                    }
                }
                Some("--tls-cert") if cert.is_none() => {
                    cert = Some(PathBuf::from(
                        args.next().ok_or("--tls-cert requires a PEM path")?,
                    ));
                }
                Some("--tls-key") if key.is_none() => {
                    key = Some(PathBuf::from(
                        args.next().ok_or("--tls-key requires a PEM path")?,
                    ));
                }
                Some("--bucket-keys") if bucket_keys.is_none() => {
                    bucket_keys = Some(PathBuf::from(args.next().ok_or(USAGE)?));
                }
                Some("--log-requests") if !log_requests => log_requests = true,
                _ => return Err(USAGE),
            }
        }
        let data_dir = data_dir
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or(USAGE)?;
        let tls = match (cert, key) {
            (None, None) => None,
            (Some(cert), Some(key)) => Some(tls::Files { cert, key }),
            _ => return Err("--tls-cert and --tls-key must be supplied together"),
        };
        Ok(Some(Self {
            data_dir,
            listen: listen.ok_or(USAGE)?,
            metrics_listen,
            tls,
            bucket_keys,
            log_requests,
        }))
    }
}

fn credential(name: &'static str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("{name} must be set and nonempty"))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report_failure(error.to_string());
            ExitCode::FAILURE
        }
    }
}

fn report_failure(message: String) {
    // stderr may be blocked in the diagnostic writer. On this terminal path
    // allow time to print the error without making process exit depend on it.
    let (done, completion) = std::sync::mpsc::channel();
    if std::thread::Builder::new()
        .name("strata-fatal-log".into())
        .spawn(move || {
            let _ = writeln!(io::stderr().lock(), "{message}");
            let _ = done.send(());
        })
        .is_ok()
    {
        let _ = completion.recv_timeout(Duration::from_millis(250));
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let Some(args) = Args::parse()? else {
        println!("{USAGE}");
        return Ok(());
    };
    let request_ids = request_id::RequestIds::new(args.log_requests)?;
    let tls = args.tls.map(tls::Files::load).transpose()?;
    let (auth, keys) = access::BucketKeys::load(
        credential("AWS_ACCESS_KEY_ID")?,
        credential("AWS_SECRET_ACCESS_KEY")?,
        args.bucket_keys.as_deref(),
    )?;
    let store = tokio::task::spawn_blocking(move || Store::open(&args.data_dir)).await??;
    let listener = TcpListener::bind(args.listen).await?;
    let service = gateway::service(store, auth, keys);
    let metrics_listener = match args.metrics_listen {
        Some(address) => {
            let listener = metrics::bind(address).await?;
            eprintln!("Strata metrics listening on {}", listener.local_addr()?);
            Some(listener)
        }
        None => None,
    };
    eprintln!("Strata S3 listening on {}", listener.local_addr()?);
    if let Some(metrics_listener) = metrics_listener {
        let metrics = Arc::new(metrics::Metrics::default());
        tokio::select! {
            result = serve(listener, service, tls, Some(metrics.clone()), request_ids) => result?,
            result = metrics::serve(metrics_listener, metrics) => result?,
        }
    } else {
        serve(listener, service, tls, None, request_ids).await?;
    }
    Ok(())
}

async fn serve(
    listener: TcpListener,
    service: S3Service,
    tls: Option<TlsAcceptor>,
    metrics: Option<Arc<metrics::Metrics>>,
    request_ids: request_id::RequestIds,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let slot = ConnectionSlot {
            _permit: Arc::new(permit),
        };
        let (socket, _) = listener.accept().await?;
        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        let service = service.clone();
        let tls = tls.clone();
        let metrics = metrics.clone();
        let request_ids = request_ids.clone();
        tokio::spawn(async move {
            let _ = timeout_at(deadline, async {
                if let Some(acceptor) = tls {
                    if let Ok(Ok(mut stream)) =
                        timeout(HEADER_TIMEOUT, acceptor.accept(socket)).await
                        && serve_http(
                            &mut stream,
                            service,
                            &slot,
                            true,
                            metrics.as_deref(),
                            request_ids,
                        )
                        .await
                    {
                        tls::drain_after_rejection(stream.get_mut().0).await;
                    }
                } else {
                    serve_http(
                        socket,
                        service,
                        &slot,
                        false,
                        metrics.as_deref(),
                        request_ids,
                    )
                    .await;
                }
            })
            .await;
        });
    }
}

/// Returns whether a TLS transport rejection was sent with a request body pending.
async fn serve_http(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    service: S3Service,
    slot: &ConnectionSlot,
    native_tls: bool,
    metrics: Option<&metrics::Metrics>,
    request_ids: request_id::RequestIds,
) -> bool {
    let early_rejection = AtomicBool::new(false);
    let handler = service_fn(|mut request: Request<Incoming>| {
        request.extensions_mut().insert(slot.clone());
        let transport = check_transport(&request, native_tls);
        if native_tls && transport.is_err() && !request.body().is_end_stream() {
            early_rejection.store(true, Ordering::Relaxed);
        }
        handle(service.clone(), request, transport, metrics, &request_ids)
    });
    let mut http = http1::Builder::new();
    http.keep_alive(false)
        .max_buf_size(16 * 1024)
        .max_headers(64)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    http.serve_connection(TokioIo::new(stream), handler)
        .await
        .is_ok()
        && early_rejection.load(Ordering::Relaxed)
}

fn check_transport(
    request: &Request<Incoming>,
    native_tls: bool,
) -> S3Result<Option<trailer::TrailerUpload>> {
    let authorization = request.headers().get_all(AUTHORIZATION);
    let mut values = authorization.iter();
    if !values
        .next()
        .is_some_and(|value| value.as_bytes().starts_with(b"AWS4-HMAC-SHA256 "))
        || values.next().is_some()
    {
        return Err(S3ErrorCode::AccessDenied.into());
    }
    let mut completing = false;
    if request.method() == Method::POST {
        let query = request.uri().query().unwrap_or_default();
        completing = query.split('&').any(|pair| pair.starts_with("uploadId="));
        if completing {
            gateway::check_multipart_query(query, gateway::COMPLETE_MULTIPART_UPLOAD)?;
            gateway::completion_body_length(request.headers())?;
        } else {
            gateway::check_multipart_query(query, "CreateMultipartUpload")?;
            let path = percent_encoding::percent_decode_str(request.uri().path())
                .decode_utf8()
                .map_err(|_| S3ErrorCode::InvalidURI)?;
            if !s3s::path::parse_path_style(&path).is_ok_and(|path| path.as_object().is_some()) {
                return Err(S3ErrorCode::NotImplemented.into());
            }
        }
        if request.headers().get_all(CONTENT_TYPE).iter().any(|value| {
            value.to_str().ok().is_some_and(|value| {
                let media_type = value.split(';').next().unwrap_or_default().trim();
                media_type.split_once('/').is_some_and(|(kind, subtype)| {
                    kind.trim().eq_ignore_ascii_case("multipart")
                        && subtype.trim().eq_ignore_ascii_case("form-data")
                })
            })
        }) {
            return Err(S3ErrorCode::NotImplemented.into());
        }
    } else if !matches!(
        *request.method(),
        Method::PUT | Method::GET | Method::HEAD | Method::DELETE
    ) {
        return Err(S3ErrorCode::NotImplemented.into());
    }
    let mut digests = request.headers().get_all(&X_AMZ_CONTENT_SHA256).iter();
    let digest = digests
        .next()
        .filter(|_| digests.next().is_none())
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| s3_error!(InvalidRequest, "Missing or invalid x-amz-content-sha256"))?;
    if native_tls && request.method() == Method::PUT && digest == trailer::MARKER {
        return trailer::TrailerUpload::check(request).map(Some);
    }
    if request.headers().contains_key(TRANSFER_ENCODING) {
        return Err(S3ErrorCode::NotImplemented.into());
    }
    if request
        .body()
        .size_hint()
        .exact()
        .is_none_or(|size| size > gateway::MAX_REQUEST_BYTES as u64)
    {
        return Err(S3ErrorCode::EntityTooLarge.into());
    }
    // The marker is part of the canonical request that s3s authenticates.
    if native_tls && !completing && digest == "UNSIGNED-PAYLOAD" {
        return Ok(None);
    }
    if digest.starts_with("STREAMING-") || digest == "UNSIGNED-PAYLOAD" {
        return Err(s3_error!(
            NotImplemented,
            "A signed SHA-256 payload digest is required"
        ));
    }
    if !gateway::is_payload_sha256(digest.as_bytes()) {
        return Err(s3_error!(
            InvalidRequest,
            "Invalid x-amz-content-sha256 digest"
        ));
    }
    Ok(None)
}

async fn handle(
    service: S3Service,
    request: Request<Incoming>,
    transport: S3Result<Option<trailer::TrailerUpload>>,
    metrics: Option<&metrics::Metrics>,
    request_ids: &request_id::RequestIds,
) -> Result<HttpResponse, Infallible> {
    let id = request_ids.next();
    let observation = metrics.map(|metrics| metrics.start(request.method()));
    let head = request.method() == Method::HEAD;
    let result = match transport {
        Ok(upload) => service
            .call(match upload {
                Some(upload) => {
                    let mut request = request.map(|body| upload.wrap(body));
                    request.extensions_mut().insert(upload);
                    request
                }
                None => request.map(Body::from),
            })
            .await
            .map_err(|error| {
                error
                    .into_std_error()
                    .downcast::<S3Error>()
                    .map_or_else(|_| S3ErrorCode::InternalError.into(), |error| *error)
            })
            .and_then(gateway::escape_xml_carriage_returns),
        Err(error) => Err(error),
    };
    let mut response = result
        .map(|mut response| {
            if !head {
                request_id::annotate_serialized_error(&mut response, &id);
            }
            response
        })
        .unwrap_or_else(|mut error| {
            error.set_request_id(id.as_str());
            let mut response = error.to_http_response().unwrap_or_else(|_| {
                let mut response = HttpResponse::new(Body::empty());
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                response
            });
            if head {
                *response.body_mut() = Body::empty();
            }
            response
        });
    request_ids.finish(&mut response, &id);
    if let Some(observation) = observation {
        observation.record(response.status());
    }
    Ok(response)
}

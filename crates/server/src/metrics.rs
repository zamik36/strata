//! Loopback HTTP/1 metrics endpoint in Prometheus text format 0.0.4.
//!
//! S3 observations start when the HTTP handler starts, before transport and
//! authorization checks. An observation ends when the handler returns a
//! response or is canceled. The counter records the final status selected by
//! the handler, before the response body is sent. TLS handshakes, HTTP parser
//! errors, and canceled handlers without a response have no status sample.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::ready;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use s3s::Body;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

const METHODS: [&str; 5] = ["GET", "HEAD", "PUT", "DELETE", "OTHER"];
const STATUS_CLASSES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];
const MAX_CONNECTIONS: usize = 4;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Metrics {
    requests: [[AtomicU64; STATUS_CLASSES.len()]; METHODS.len()],
    in_flight: AtomicUsize,
}

impl Metrics {
    pub(super) fn start(&self, method: &Method) -> Observation<'_> {
        let method = METHODS
            .iter()
            .position(|label| *label == method.as_str())
            .unwrap_or(METHODS.len() - 1);
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        Observation {
            metrics: self,
            method,
        }
    }

    fn render(&self) -> String {
        let mut output = String::with_capacity(4096);
        output.push_str(concat!(
            "# HELP strata_s3_requests_total S3 handler responses by HTTP method and status class.\n",
            "# TYPE strata_s3_requests_total counter\n"
        ));
        for (method, counts) in METHODS.iter().zip(&self.requests) {
            for (class, count) in STATUS_CLASSES.iter().zip(counts) {
                let count = count.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "strata_s3_requests_total{{method=\"{method}\",status_class=\"{class}\"}} {count}"
                );
            }
        }
        output.push_str(concat!(
            "# HELP strata_s3_requests_in_flight S3 handlers running before response return.\n",
            "# TYPE strata_s3_requests_in_flight gauge\n"
        ));
        let _ = writeln!(
            output,
            "strata_s3_requests_in_flight {}",
            self.in_flight.load(Ordering::Relaxed)
        );
        output
    }
}

pub(super) struct Observation<'a> {
    metrics: &'a Metrics,
    method: usize,
}

impl Observation<'_> {
    pub(super) fn record(self, status: StatusCode) {
        let class = match status.as_u16() / 100 {
            class @ 1..=5 => usize::from(class - 1),
            _ => STATUS_CLASSES.len() - 1,
        };
        self.metrics.requests[self.method][class].fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for Observation<'_> {
    fn drop(&mut self) {
        self.metrics.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(address).await.map_err(|error| {
        io::Error::new(error.kind(), format!("--metrics-listen {address}: {error}"))
    })
}

pub(super) async fn serve(listener: TcpListener, metrics: Arc<Metrics>) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            socket = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let (socket, _) = socket.map_err(|error| {
                    io::Error::new(error.kind(), format!("metrics listener accept: {error}"))
                })?;
                connections.spawn(serve_http(socket, metrics.clone()));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn serve_http(socket: TcpStream, metrics: Arc<Metrics>) {
    let handler = service_fn(|request: Request<Incoming>| {
        ready(Ok::<_, Infallible>(respond(&metrics, request)))
    });
    let mut http = http1::Builder::new();
    http.keep_alive(false)
        .max_buf_size(8 * 1024)
        .max_headers(32)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    let connection = http.serve_connection(TokioIo::new(socket), handler);
    let _ = timeout(CONNECTION_TIMEOUT, connection).await;
}

fn respond(metrics: &Metrics, request: Request<Incoming>) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    if request.uri().path() != "/metrics" {
        *response.status_mut() = StatusCode::NOT_FOUND;
    } else if request.method() != Method::GET {
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET"));
    } else {
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        *response.body_mut() = Body::from(metrics.render());
    }
    response
}

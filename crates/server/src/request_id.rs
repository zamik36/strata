use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use s3s::header::X_AMZ_REQUEST_ID;
use s3s::{Body, HttpResponse};
use tokio_rustls::rustls::crypto::aws_lc_rs;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const LOG_CAPACITY: usize = 1024;

/// A random process prefix and a process-wide atomic sequence give 48 hex digits.
#[derive(Clone)]
pub(crate) struct RequestIds {
    prefix: u128,
    log: Option<RequestLog>,
}

impl RequestIds {
    pub(crate) fn new(log: bool) -> io::Result<Self> {
        let mut bytes = [0; 16];
        aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("failed to seed S3 request IDs"))?;
        Ok(Self {
            prefix: u128::from_be_bytes(bytes),
            log: log
                .then(|| RequestLog::start(io::stderr(), LOG_CAPACITY))
                .transpose()?,
        })
    }

    pub(crate) fn next(&self) -> String {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        format!("{:032x}{sequence:016x}", self.prefix)
    }

    pub(crate) fn finish(&self, response: &mut HttpResponse, id: &str) {
        let id = HeaderValue::from_str(id).expect("hex request ID is a valid header value");
        if let Some(log) = &self.log {
            log.record(id.clone(), response.status().as_u16());
        }
        response.headers_mut().insert(X_AMZ_REQUEST_ID, id);
    }
}

#[derive(Clone)]
struct RequestLog {
    sender: SyncSender<LogRecord>,
    dropped: Arc<AtomicU64>,
}

struct LogRecord {
    id: HeaderValue,
    status: u16,
}

impl RequestLog {
    fn start(writer: impl Write + Send + 'static, capacity: usize) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let writer_dropped = dropped.clone();
        thread::Builder::new()
            .name("strata-request-log".into())
            .spawn(move || {
                let _ = write_records(writer, receiver, &writer_dropped);
            })?;
        Ok(Self { sender, dropped })
    }

    fn record(&self, id: HeaderValue, status: u16) {
        if let Err(TrySendError::Full(_)) = self.sender.try_send(LogRecord { id, status }) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn write_records(
    mut writer: impl Write,
    receiver: Receiver<LogRecord>,
    dropped: &AtomicU64,
) -> io::Result<()> {
    loop {
        let next = receiver.recv_timeout(Duration::from_secs(1));
        // A producer can account for a dropped record just after the queue drains.
        // Check during idle periods as well so reporting needs no further requests.
        let count = dropped.swap(0, Ordering::Relaxed);
        if count != 0 {
            writeln!(writer, "s3 request_logs_dropped={count}")?;
        }
        let record = match next {
            Ok(record) => record,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        writeln!(
            writer,
            "s3 request_id={} status={}",
            record.id.to_str().expect("hex request ID is ASCII"),
            record.status
        )?;
    }
}

/// s3s serializes operation and authentication errors before returning them.
/// Extend only its bounded, already buffered XML errors. Successful object bodies
/// and bodyless responses never go through this path.
pub(crate) fn annotate_serialized_error(response: &mut HttpResponse, id: &str) {
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error())
        || !response
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes() == b"application/xml")
    {
        return;
    }
    const MAX_ERROR_BYTES: usize = 64 * 1024;
    let Some(body) = response
        .body()
        .bytes()
        .filter(|body| body.len() <= MAX_ERROR_BYTES)
    else {
        return;
    };
    let Some(xml) = body.strip_suffix(b"</Error>") else {
        return;
    };
    let mut annotated = Vec::with_capacity(body.len() + id.len() + 23);
    annotated.extend_from_slice(xml);
    annotated.extend_from_slice(b"<RequestId>");
    annotated.extend_from_slice(id.as_bytes());
    annotated.extend_from_slice(b"</RequestId></Error>");
    *response.body_mut() = Body::from(annotated);
    response.headers_mut().remove(CONTENT_LENGTH);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_log_queue_drops_records_until_the_writer_resumes() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let dropped = Arc::new(AtomicU64::new(0));
        let log = RequestLog {
            sender,
            dropped: dropped.clone(),
        };
        let id = HeaderValue::from_static("abc");
        log.record(id.clone(), 200);
        log.record(id.clone(), 404);
        log.record(id, 304);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);

        drop(log);
        let mut output = Vec::new();
        write_records(&mut output, receiver, &dropped).unwrap();
        assert_eq!(
            output,
            b"s3 request_logs_dropped=2\ns3 request_id=abc status=200\n"
        );
    }
}

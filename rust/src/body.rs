//! An answer's body: bounded by the idle limit, so it fails only once that passes with
//! no bytes arriving, and resumed with a Range request when it breaks, if the server
//! answers with ranges.

use std::future::Future;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::{Buf, Bytes};
use futures::FutureExt;
use http_body_util::BodyExt;

use crate::conn::{Addrs, Answer, Lease, hyper_fault};
use crate::fault::{Fault, StallError};
use crate::{Call, Ended, godur, runtime};

/// A fault carried through `io::Read`, so the layer above can tell what it was.
#[derive(Debug)]
pub(crate) struct Carried(pub Fault);

impl std::fmt::Display for Carried {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Carried {}

pub(crate) fn carried(fault: Fault) -> io::Error {
    let kind = match &fault {
        Fault::Stall(_) => io::ErrorKind::TimedOut,
        Fault::UnexpectedEof | Fault::Eof => io::ErrorKind::UnexpectedEof,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, Carried(fault))
}

/// The fault an `io::Error` from below carries, or Go's words for one gzip raised.
fn fault_of(err: io::Error) -> Fault {
    if err.get_ref().is_some_and(|e| e.is::<Carried>()) {
        return err.into_inner().unwrap().downcast::<Carried>().unwrap().0;
    }
    let text = err.to_string();
    let text = match text.as_str() {
        "invalid gzip header" => "gzip: invalid header".to_string(),
        "corrupt deflate stream" => "flate: corrupt input".to_string(),
        _ if err.kind() == io::ErrorKind::UnexpectedEof => return Fault::UnexpectedEof,
        _ => text,
    };
    Fault::Other(text)
}

/// When the body stalls, shared by its streams as it resumes: Go's idle timer.
pub(crate) struct Watch {
    deadline: Mutex<Option<Instant>>,
}

impl Watch {
    fn new() -> Arc<Watch> {
        Arc::new(Watch {
            deadline: Mutex::new(None),
        })
    }
    fn reset(&self, at: Instant) {
        *self.deadline.lock().unwrap() = Some(at);
    }
    fn stop(&self) {
        *self.deadline.lock().unwrap() = None;
    }
    fn get(&self) -> Option<Instant> {
        *self.deadline.lock().unwrap()
    }
}

/// The bytes of one answer as they arrive, stalled once the watch's deadline passes.
pub(crate) struct Raw {
    incoming: Option<hyper::body::Incoming>,
    leftover: Bytes,
    lease: Lease,
    addrs: Addrs,
    watch: Arc<Watch>,
    call: Arc<Call>,
}

impl Raw {
    pub(crate) fn new(
        answer_body: hyper::body::Incoming,
        lease: Lease,
        addrs: Addrs,
        watch: Arc<Watch>,
        call: Arc<Call>,
    ) -> Raw {
        let mut raw = Raw {
            incoming: Some(answer_body),
            leftover: Bytes::new(),
            lease,
            addrs,
            watch,
            call,
        };
        if raw
            .incoming
            .as_ref()
            .is_some_and(hyper::body::Body::is_end_stream)
        {
            raw.finish();
        }
        raw
    }

    fn finish(&mut self) {
        self.incoming = None;
        self.lease.release();
    }

    /// The caller's Cancel ended the read: the connection goes, as Go's does.
    fn end(&mut self, why: Ended) -> io::Error {
        self.incoming = None;
        carried(Fault::Ended(why))
    }

    fn stall(&mut self) -> io::Error {
        // The connection goes with the answer it couldn't finish.
        self.incoming = None;
        carried(Fault::Stall(StallError {
            host: self.call.host.clone(),
            idle: self.call.idle,
        }))
    }
}

impl Read for Raw {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.leftover.is_empty() {
                let n = buf.len().min(self.leftover.len());
                buf[..n].copy_from_slice(&self.leftover[..n]);
                self.leftover.advance(n);
                return Ok(n);
            }
            let clock = self.call.client.clock.clone();
            let deadline = self.watch.get();
            if deadline.is_some_and(|at| clock.now() >= at) {
                return Err(self.stall());
            }
            let Some(incoming) = self.incoming.as_mut() else {
                return Ok(0);
            };
            if let Some(why) = self.call.ended() {
                return Err(self.end(why));
            }
            let _entered = runtime().enter();
            let ended: Pin<Box<dyn Future<Output = Ended> + Send>> = match &self.call.cancel {
                Some(cancel) => Box::pin(cancel.done()),
                None => Box::pin(futures::future::pending()),
            };
            let frame = futures::executor::block_on(async {
                let frame = incoming.frame().fuse();
                let stall = match deadline {
                    Some(at) => clock.wait_until(at),
                    None => Box::pin(futures::future::pending()),
                }
                .fuse();
                let ended = ended.fuse();
                futures::pin_mut!(frame, stall, ended);
                futures::select_biased! {
                    why = ended => Err(why),
                    _ = stall => Ok(None),
                    frame = frame => Ok(Some(frame)),
                }
            });
            let frame = match frame {
                Err(why) => return Err(self.end(why)),
                Ok(frame) => frame,
            };
            match frame {
                None => return Err(self.stall()),
                Some(None) => {
                    self.finish();
                    return Ok(0);
                }
                Some(Some(Err(err))) => {
                    self.incoming = None;
                    return Err(carried(hyper_fault(&err, &self.addrs, true)));
                }
                Some(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.leftover = data;
                    }
                    if self
                        .incoming
                        .as_ref()
                        .is_some_and(hyper::body::Body::is_end_stream)
                        && self.leftover.is_empty()
                    {
                        self.finish();
                        return Ok(0);
                    }
                }
            }
        }
    }
}

/// An answer's body as the caller reads it.
pub struct Body {
    inner: Box<dyn Read + Send>,
    call: Option<Arc<Call>>,
    watch: Arc<Watch>,
    pending: Option<Fault>,
    n: u64,
    resumable: bool,
    validator: String,
    etag: String,
    done: bool,
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body").field("read", &self.n).finish()
    }
}

/// The parts of an answer's head the body needs to resume.
pub(crate) struct Resumable {
    pub resumable: bool,
    pub validator: String,
    pub etag: String,
}

impl Body {
    pub(crate) fn empty() -> Body {
        Body {
            inner: Box::new(io::empty()),
            call: None,
            watch: Watch::new(),
            pending: None,
            n: 0,
            resumable: false,
            validator: String::new(),
            etag: String::new(),
            done: true,
        }
    }

    /// The body of an answer, its idle timer started.
    pub(crate) fn watch(answer: Answer, call: Arc<Call>, resume: Resumable) -> Body {
        let watch = Watch::new();
        watch.reset(call.client.clock.now() + call.idle);
        let gzip = answer.gzip;
        let raw = Raw::new(
            answer.body,
            answer.lease,
            answer.addrs,
            watch.clone(),
            call.clone(),
        );
        let inner: Box<dyn Read + Send> = if gzip {
            Box::new(flate2::read::GzDecoder::new(raw))
        } else {
            Box::new(raw)
        };
        Body {
            inner,
            call: Some(call),
            watch,
            pending: None,
            n: 0,
            resumable: resume.resumable,
            validator: resume.validator,
            etag: resume.etag,
            done: false,
        }
    }

    /// Bytes delivered so far.
    pub fn delivered(&self) -> u64 {
        self.n
    }

    /// Go's `resume`: asks for the rest of the body after a failure, retrying as a
    /// request does; says whether the body continues.
    fn resume(&mut self, mut err: Fault) -> bool {
        let Some(call) = self.call.clone() else {
            return false;
        };
        let client = &call.client;
        if !self.resumable || client.no_retry || call.ended().is_some() || !err.transient() {
            return false;
        }
        loop {
            let pause = match call.next() {
                Ok(pause) => pause,
                Err(gave_up) => {
                    self.pending = Some(Fault::GaveUp(gave_up.with_last(err)));
                    return false;
                }
            };
            client.log(&format!(
                "slow link to {}: {}, resuming at byte {} ({}) in {}",
                call.host,
                err.short(),
                self.n,
                call.attempt(),
                godur::string(godur::round(pause))
            ));
            if client.clock.sleep(pause, call.cancel.as_ref()).is_err() {
                return false;
            }
            let mut r = call.req.clone();
            r.headers.retain(|(k, _)| {
                !k.eq_ignore_ascii_case("Range") && !k.eq_ignore_ascii_case("If-Range")
            });
            r.headers
                .push(("Range".to_string(), format!("bytes={}-", self.n)));
            if !self.validator.is_empty() {
                r.headers
                    .push(("If-Range".to_string(), self.validator.clone()));
            }
            let answer = match call.once(&r).0 {
                Err(rerr) => {
                    if call.ended().is_some() || !rerr.transient() {
                        return false;
                    }
                    err = rerr;
                    continue;
                }
                Ok(answer) => answer,
            };
            let status = answer.head.status.as_u16();
            let header = |name: &str| {
                answer
                    .head
                    .headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string()
            };
            let content_range = header("Content-Range");
            let etag = header("ETag");
            let status_line = crate::status_line(&answer.head);
            self.watch.reset(client.clock.now() + call.idle);
            let mut next = Raw::new(
                answer.body,
                answer.lease,
                answer.addrs,
                self.watch.clone(),
                call.clone(),
            );
            if status == 206 && starts_at(&content_range, self.n) {
            } else if status == 200 && !self.etag.is_empty() && etag == self.etag {
                // The same file again from the start: skip what was already delivered.
                if let Err(serr) = skip(&mut next, self.n) {
                    err = fault_of(serr);
                    continue;
                }
            } else {
                if crate::retry_status(status) {
                    err = Fault::Other(status_line);
                    continue;
                }
                return false;
            }
            // Carry on from the new answer's stream, under this body's timer.
            self.inner = Box::new(next);
            self.watch.reset(client.clock.now() + call.idle);
            return true;
        }
    }
}

/// Reads up to `limit` bytes of an answer straight from its connection, as a retried
/// gateway's error page is, so they aren't progress; the connection is kept if that was
/// all of it.
pub(crate) fn drain_raw(answer: Answer, call: Arc<Call>, limit: u64) {
    let watch = Watch::new();
    watch.reset(call.client.clock.now() + call.idle);
    let mut raw = Raw::new(answer.body, answer.lease, answer.addrs, watch, call);
    let _ = io::copy(&mut (&mut raw).take(limit), &mut io::sink());
}

fn skip(r: &mut Raw, mut n: u64) -> io::Result<()> {
    let mut buf = [0u8; 32 * 1024];
    while n > 0 {
        let want = buf.len().min(usize::try_from(n).unwrap_or(usize::MAX));
        let got = r.read(&mut buf[..want])?;
        if got == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        n -= got as u64;
    }
    Ok(())
}

/// Whether a Content-Range header starts at `offset`.
fn starts_at(content_range: &str, offset: u64) -> bool {
    let Some(rest) = content_range.strip_prefix("bytes ") else {
        return false;
    };
    let start = rest.split('-').next().unwrap_or("");
    start
        .parse::<i64>()
        .is_ok_and(|n| n >= 0 && n as u64 == offset)
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        loop {
            if let Some(err) = self.pending.take() {
                if !self.resume(err.clone()) {
                    return Err(carried(err));
                }
                continue;
            }
            match self.inner.read(buf) {
                Ok(0) if !buf.is_empty() => {
                    self.watch.stop();
                    self.done = true;
                    return Ok(0);
                }
                Ok(n) => {
                    if n > 0 {
                        if let Some(call) = &self.call {
                            self.watch.reset(call.client.clock.now() + call.idle);
                            call.progress();
                        }
                        self.n += n as u64;
                    }
                    return Ok(n);
                }
                Err(err) => self.pending = Some(fault_of(err)),
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.watch.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range_start() {
        assert!(starts_at("bytes 40-99/100", 40));
        assert!(!starts_at("bytes 41-99/100", 40));
        assert!(!starts_at("40-99/100", 40));
        assert!(!starts_at("bytes x-99/100", 40));
    }

    #[test]
    fn gzip_errors_read_as_go_words_them() {
        let err = io::Error::new(io::ErrorKind::InvalidInput, "invalid gzip header");
        assert_eq!(fault_of(err).to_string(), "gzip: invalid header");
    }

    #[test]
    fn a_carried_fault_comes_back_out() {
        let fault = Fault::Other("x".into());
        assert_eq!(fault_of(carried(fault.clone())), fault);
    }

    #[test]
    fn duration_in_a_stall_is_gos() {
        let stall = StallError {
            host: "h:1".into(),
            idle: std::time::Duration::from_secs(60),
        };
        assert_eq!(stall.to_string(), "no data from h:1 for 1m0s");
    }
}

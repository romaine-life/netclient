//! The HTTP client every home tool uses for calls that leave the machine, as the Go
//! package `forgejo.romaine.life/ordos/netclient` is. It is built for slow, lossy
//! links (hotel Wi-Fi: a quarter-second round trip and a third of packets lost, the
//! tunnel home still working), where a fixed total timeout fails a transfer that was
//! still moving and an agent reads "the network is down".
//!
//! - No total-duration cap. Connecting (dial and TLS) is bounded by `dial`, the wait for
//!   response headers by `headers`, and a body by `idle`: a body fails only after `idle`
//!   passes with no bytes arriving, so a slow transfer that keeps moving never fails.
//! - Transient failures are retried with a doubling, jittered pause up to `max_pause`:
//!   failures to connect, timeouts, resets, a stalled body, and 502/503/504. It gives up
//!   once `give_up` has passed without progress, naming the host and how long it tried.
//! - A request is retried only when sending it again is safe: GET, HEAD, OPTIONS, TRACE,
//!   PUT and DELETE, or a request marked [`Request::idempotent`]. Any request, a POST
//!   included, is retried when it failed before a connection was made, since nothing of
//!   it was sent. A request marked [`Request::no_replay`] is retried only then.
//! - A GET whose body breaks part-way resumes with a Range request when the server
//!   answers with ranges (`Accept-Ranges: bytes`), instead of starting again.
//! - Each retry writes one line, to stderr or the `log` a background tool gives it:
//!   "slow link to <host>: <error>, retrying (n) in <pause>", so a reader sees slow, not
//!   down.
//! - A request given a [`Cancel`] ([`Request::cancel_on`]) ends where it is once that ends,
//!   from any thread, as a Go request ends with its context; [`Request::idle`] sets one
//!   request's body idle limit in place of the client's, for a stream that may be quiet.
//!
//! As Go's `http.Client` does, it follows up to 10 redirects (or none, with
//! [`Redirects::Never`]), asks for gzip and unpacks it, and keeps connections open
//! between calls to the same host. Calls block the calling thread; the network work runs
//! on the crate's own two threads, so a call is safe from inside an async runtime too.
//!
//! ```no_run
//! use std::sync::Arc;
//! let client = netclient::Client::new(netclient::Options {
//!     log: Some(Arc::new(|line: &str| eprintln!("{line}"))),
//!     redirects: netclient::Redirects::Never,
//!     ..Default::default()
//! });
//! let req = netclient::Request::post("https://example.home/x", "application/json", "{}").idempotent();
//! match client.send(req) {
//!     Ok(resp) => {
//!         let status = resp.status_line().to_string();
//!         println!("{status} {}", resp.text().unwrap_or_default());
//!     }
//!     Err(err) if err.is_timeout() => eprintln!("took too long: {}", err.detail()),
//!     Err(err) => eprintln!("{err}"),
//! }
//! ```

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use url::Url;

mod body;
mod cancel;
#[cfg(test)]
mod compare;
#[cfg(test)]
mod compare_headers;
mod conn;
mod fault;
mod godur;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_h2;

pub use body::Body;
pub use cancel::{Cancel, Ended};
pub use fault::{GaveUpError, StallError};

use conn::{Answer, Pool, Prepared, Transport};
use fault::Fault;

/// Defaults, as the Go package has them.
pub const DEFAULT_DIAL: Duration = Duration::from_secs(30);
pub const DEFAULT_HEADERS: Duration = Duration::from_secs(60);
pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);
pub const DEFAULT_GIVE_UP: Duration = Duration::from_secs(600);
pub const DEFAULT_FIRST_PAUSE: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_PAUSE: Duration = Duration::from_secs(30);

/// A retry's line, given to the client's log.
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Whether a client follows redirects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Redirects {
    /// Up to 10, as Go's client does by default.
    #[default]
    Follow,
    /// None: a redirect is the answer, as Go's `http.ErrUseLastResponse` gives it, so a
    /// credential goes only to the URL it was meant for.
    Never,
}

/// A client's bounds; a zero duration takes its default.
#[derive(Clone, Default)]
pub struct Options {
    /// Connecting, TLS included; 30 s.
    pub dial: Duration,
    /// Waiting for the response's headers once sent; 60 s.
    pub headers: Duration,
    /// A body with no bytes arriving; 60 s.
    pub idle: Duration,
    /// Retrying without progress; 10 min.
    pub give_up: Duration,
    /// The first retry's pause; 1 s.
    pub first_pause: Duration,
    /// The most a pause doubles to; 30 s.
    pub max_pause: Duration,
    /// Takes each retry's line; none writes it to stderr.
    pub log: Option<Log>,
    /// One attempt, still bounded by `dial`, `headers` and `idle`: for tests of what a
    /// caller does with a failure.
    pub no_retry: bool,
    pub redirects: Redirects,
}

type Jitter = Arc<dyn Fn(Duration) -> Duration + Send + Sync>;

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("dial", &self.dial)
            .field("headers", &self.headers)
            .field("idle", &self.idle)
            .field("give_up", &self.give_up)
            .field("first_pause", &self.first_pause)
            .field("max_pause", &self.max_pause)
            .field("no_retry", &self.no_retry)
            .field("redirects", &self.redirects)
            .finish()
    }
}

fn or(d: Duration, otherwise: Duration) -> Duration {
    if d.is_zero() { otherwise } else { d }
}

/// Time, which tests replace: sleeps, and the waits a body's idle limit makes.
pub(crate) trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    /// Waits `d`, or less once `cancel` ends, saying why it did.
    fn sleep(&self, d: Duration, cancel: Option<&Cancel>) -> Result<(), Ended>;
    fn wait_until(&self, at: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, d: Duration, cancel: Option<&Cancel>) -> Result<(), Ended> {
        match cancel {
            Some(cancel) => cancel.sleep(d),
            None => {
                std::thread::sleep(d);
                Ok(())
            }
        }
    }
    fn wait_until(&self, at: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(tokio::time::sleep_until(at.into()))
    }
}

/// The two threads the network work runs on, shared by every client in the process.
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("netclient")
            .enable_all()
            .build()
            .expect("the network threads can't start")
    })
}

/// Runs `fut` on the network threads and waits for it.
fn block<T: Send + 'static>(fut: impl Future<Output = T> + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    runtime().spawn(async move {
        let _ = tx.send(fut.await);
    });
    rx.recv().expect("the network threads stopped")
}

/// A client's settled options.
pub(crate) struct Inner {
    pub idle: Duration,
    give_up: Duration,
    first_pause: Duration,
    max_pause: Duration,
    log: Log,
    pub no_retry: bool,
    redirects: Redirects,
    pub clock: Arc<dyn Clock>,
    jitter: Option<Jitter>,
    transport: Arc<Transport>,
}

impl Inner {
    pub(crate) fn log(&self, line: &str) {
        (self.log)(line);
    }
}

/// A client with its bounds. Clone it freely: clones share its connections.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// The shared client, logging retries to stderr. Its connections are pooled across a
/// process's calls.
pub fn client() -> &'static Client {
    static SHARED: OnceLock<Client> = OnceLock::new();
    SHARED.get_or_init(|| Client::new(Options::default()))
}

/// Whether sending a request again is safe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Replay {
    /// By its method: GET, HEAD, OPTIONS, TRACE, PUT and DELETE are.
    #[default]
    ByMethod,
    /// Safe although its method says otherwise: a POST whose receiver drops a repeat (a
    /// message with an ID or revision it has seen).
    Idempotent,
    /// Unsafe although its method says otherwise (a PUT carrying the version it
    /// replaces): retried only when nothing of it was sent.
    NoReplay,
}

/// A request to send.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub replay: Replay,
    /// Ends it where it is once this ends: Go's request context.
    pub cancel: Option<Cancel>,
    /// Its body's idle limit, or zero for the client's.
    pub idle: Duration,
}

impl Request {
    pub fn new(method: &str, url: &str) -> Request {
        Request {
            method: method.to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body: None,
            replay: Replay::ByMethod,
            cancel: None,
            idle: Duration::ZERO,
        }
    }
    pub fn get(url: &str) -> Request {
        Request::new("GET", url)
    }
    pub fn post(url: &str, content_type: &str, body: impl Into<Vec<u8>>) -> Request {
        Request::new("POST", url)
            .header("Content-Type", content_type)
            .body(body)
    }
    /// Sets a header, replacing one of that name.
    pub fn header(mut self, name: &str, value: &str) -> Request {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Request {
        self.body = Some(body.into());
        self
    }
    /// Marks it safe to send again after it may have been delivered (Go's `Idempotent`).
    pub fn idempotent(mut self) -> Request {
        self.replay = Replay::Idempotent;
        self
    }
    /// Marks it unsafe to send twice although its method says otherwise (Go's `NoReplay`).
    pub fn no_replay(mut self) -> Request {
        self.replay = Replay::NoReplay;
        self
    }
    /// Ends it once `cancel` ends, from whatever thread ends it, as a Go request's context
    /// does: connecting, waiting for headers, in a retry's pause, or part-way through its
    /// body, which then fails with "context canceled" or "context deadline exceeded".
    pub fn cancel_on(mut self, cancel: &Cancel) -> Request {
        self.cancel = Some(cancel.clone());
        self
    }
    /// Sets this request's body idle limit in place of the client's: a stream that may be
    /// quiet longer than the client allows, such as a watch.
    pub fn idle(mut self, idle: Duration) -> Request {
        self.idle = idle;
        self
    }
}

/// An answer: its status and headers, and its body to read.
#[derive(Debug)]
pub struct Response {
    status: u16,
    status_line: String,
    headers: http::HeaderMap,
    content_length: Option<u64>,
    uncompressed: bool,
    url: String,
    body: Body,
}

impl Response {
    /// The status code: 200.
    pub fn status(&self) -> u16 {
        self.status
    }
    /// The status as Go's `resp.Status` has it: "200 OK".
    pub fn status_line(&self) -> &str {
        &self.status_line
    }
    /// A header's first value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    pub fn headers(&self) -> &http::HeaderMap {
        &self.headers
    }
    /// The body's length when the server gave it and it wasn't unpacked.
    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }
    /// The body was gzip the client asked for, and is read unpacked.
    pub fn uncompressed(&self) -> bool {
        self.uncompressed
    }
    /// The URL this answer came from, after any redirect.
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn body(&mut self) -> &mut Body {
        &mut self.body
    }
    pub fn into_body(self) -> Body {
        self.body
    }
    /// The whole body as text, as Go's `io.ReadAll` and a conversion give it.
    pub fn text(mut self) -> std::io::Result<String> {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut self.body, &mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// A call that failed, as Go's `*url.Error` reads: `Get "https://host/path": <reason>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    op: String,
    url: String,
    fault: Fault,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.op, fault::quote(&self.url), self.fault)
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The failure's own reason, without the method and URL.
    pub fn detail(&self) -> String {
        self.fault.to_string()
    }
    /// The failure says it is a timeout (Go's `url.Error.Timeout`).
    pub fn is_timeout(&self) -> bool {
        self.fault.timeout()
    }
    /// The give-up, when the call kept failing for the whole budget.
    pub fn gave_up(&self) -> Option<&GaveUpError> {
        match &self.fault {
            Fault::GaveUp(gave_up) => Some(gave_up),
            _ => None,
        }
    }
}

/// The stall or give-up a body read failed with, when it was one.
pub fn body_fault(err: &std::io::Error) -> Option<BodyFault<'_>> {
    let carried = err.get_ref()?.downcast_ref::<body::Carried>()?;
    match &carried.0 {
        Fault::Stall(stall) => Some(BodyFault::Stall(stall)),
        Fault::GaveUp(gave_up) => Some(BodyFault::GaveUp(gave_up)),
        _ => None,
    }
}

/// What [`body_fault`] found.
#[derive(Debug)]
pub enum BodyFault<'a> {
    Stall(&'a StallError),
    GaveUp(&'a GaveUpError),
}

/// Paces the retries of one operation: a jittered pause that doubles from `first_pause`
/// up to `max_pause`, given up once `give_up` has passed without progress. The client
/// paces each request with one, and a file-share reader each read.
#[derive(Clone, Default)]
pub struct Backoff {
    pub give_up: Duration,
    pub first_pause: Duration,
    pub max_pause: Duration,
    /// None is the real time.
    pub now: Option<Arc<dyn Fn() -> Instant + Send + Sync>>,
    /// None is between half and all of the pause.
    pub jitter: Option<Arc<dyn Fn(Duration) -> Duration + Send + Sync>>,
    attempt: u32,
    pause: Duration,
    failing: Option<Instant>,
}

/// What [`Backoff::next_pause`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    /// The pause before the next attempt.
    pub pause: Duration,
    /// The next attempt's number.
    pub attempt: u32,
    /// How long it has failed without progress.
    pub tried: Duration,
    /// False once `give_up` has passed without progress.
    pub ok: bool,
}

impl Backoff {
    /// Counts a failure and returns the pause before the next attempt and its number, or
    /// `ok` false and how long it tried once `give_up` has passed without progress.
    pub fn next_pause(&mut self) -> Next {
        let give_up = or(self.give_up, DEFAULT_GIVE_UP);
        let max_pause = or(self.max_pause, DEFAULT_MAX_PAUSE);
        let now = self.now.as_ref().map_or_else(Instant::now, |now| now());
        let failing = *self.failing.get_or_insert(now);
        let tried = now.saturating_duration_since(failing);
        if tried >= give_up {
            return Next {
                pause: Duration::ZERO,
                attempt: self.attempt,
                tried,
                ok: false,
            };
        }
        let left = give_up - tried;
        if self.pause.is_zero() {
            self.pause = or(self.first_pause, DEFAULT_FIRST_PAUSE);
        }
        self.attempt += 1;
        let jittered = match &self.jitter {
            Some(jitter) => jitter(self.pause),
            None => spread(self.pause),
        };
        let pause = jittered.min(left);
        self.pause = (self.pause * 2).min(max_pause);
        Next {
            pause,
            attempt: self.attempt,
            tried,
            ok: true,
        }
    }

    /// The operation is moving again, so a later failure starts a fresh count.
    pub fn progress(&mut self) {
        self.failing = None;
        self.pause = Duration::ZERO;
    }
}

/// Between half and all of a pause, so clients that failed together spread out.
fn spread(d: Duration) -> Duration {
    let half = d.as_nanos() as u64 / 2;
    Duration::from_nanos(half + fastrand::u64(0..=half))
}

/// The line a retry writes: "slow link to <host>: <error>, retrying (n) in <pause>", so a
/// reader sees slow, not down.
pub fn retry_line(host: &str, why: &str, attempt: u32, pause: Duration) -> String {
    format!(
        "slow link to {host}: {why}, retrying ({attempt}) in {}",
        godur::string(godur::round(pause))
    )
}

/// A gateway's answer that the service behind it is briefly unreachable.
pub(crate) fn retry_status(code: u16) -> bool {
    matches!(code, 502..=504)
}

/// Go's `resp.Status`: the code and the reason the server gave.
pub(crate) fn status_line(head: &http::response::Parts) -> String {
    let reason = head
        .extensions
        .get::<hyper::ext::ReasonPhrase>()
        .and_then(|r| std::str::from_utf8(r.as_bytes()).ok().map(str::to_string))
        .or_else(|| head.status.canonical_reason().map(str::to_string))
        .unwrap_or_default();
    format!("{} {}", head.status.as_u16(), reason)
}

/// One request's retry state, shared by its attempts and its body's resumes.
pub(crate) struct Call {
    pub client: Arc<Inner>,
    pub req: Prepared,
    pub host: String,
    replay: Replay,
    backoff: Mutex<Backoff>,
    /// The body's idle limit: the request's, or the client's.
    pub idle: Duration,
    pub cancel: Option<Cancel>,
}

impl Call {
    pub(crate) fn next(&self) -> Result<Duration, GaveUpError> {
        let next = self.backoff.lock().unwrap().next_pause();
        if !next.ok {
            return Err(GaveUpError::new(self.host.clone(), next.tried, ""));
        }
        Ok(next.pause)
    }
    pub(crate) fn attempt(&self) -> u32 {
        self.backoff.lock().unwrap().attempt
    }
    pub(crate) fn progress(&self) {
        self.backoff.lock().unwrap().progress();
    }
    /// Why the caller's Cancel ended, once it has.
    pub(crate) fn ended(&self) -> Option<Ended> {
        self.cancel.as_ref().and_then(Cancel::ended)
    }
    pub(crate) fn once(&self, req: &Prepared) -> (Result<Answer, Fault>, bool) {
        let transport = self.client.transport.clone();
        let req = req.clone();
        let Some(cancel) = &self.cancel else {
            return block(async move { transport.round_trip(&req).await });
        };
        if let Some(why) = cancel.ended() {
            return (Err(Fault::Ended(why)), false);
        }
        let done = cancel.done();
        block(async move {
            tokio::select! {
                biased;
                why = done => (Err(Fault::Ended(why)), true),
                answer = transport.round_trip(&req) => answer,
            }
        })
    }

    fn replayable(&self) -> bool {
        match self.replay {
            Replay::Idempotent => true,
            Replay::NoReplay => false,
            Replay::ByMethod => matches!(
                self.req.method.as_str(),
                "" | "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE"
            ),
        }
    }

    /// Whether a failure may be retried: transient, and safe to send again.
    fn allowed(&self, sent: bool, fault: Option<&Fault>) -> bool {
        if fault.is_some_and(|f| !f.transient()) {
            return false;
        }
        !sent || self.replayable()
    }
}

impl GaveUpError {
    pub(crate) fn with_last(mut self, fault: Fault) -> GaveUpError {
        self.last = fault.to_string();
        self.last_fault.0 = fault;
        self
    }
}

impl Client {
    /// A client with `o`'s bounds. It has no total timeout: each phase is bounded.
    pub fn new(o: Options) -> Client {
        Client::with_time(o, None, None)
    }

    /// A client whose time and jitter a test sets.
    pub(crate) fn with_time(
        o: Options,
        clock: Option<Arc<dyn Clock>>,
        jitter: Option<Jitter>,
    ) -> Client {
        let transport = Arc::new(Transport {
            dial: or(o.dial, DEFAULT_DIAL),
            headers: or(o.headers, DEFAULT_HEADERS),
            pool: Arc::new(Pool::default()),
            dial_faults: Mutex::default(),
        });
        Client {
            inner: Arc::new(Inner {
                idle: or(o.idle, DEFAULT_IDLE),
                give_up: or(o.give_up, DEFAULT_GIVE_UP),
                first_pause: or(o.first_pause, DEFAULT_FIRST_PAUSE),
                max_pause: or(o.max_pause, DEFAULT_MAX_PAUSE),
                log: o
                    .log
                    .unwrap_or_else(|| Arc::new(|line: &str| eprintln!("{line}"))),
                no_retry: o.no_retry,
                redirects: o.redirects,
                clock: clock.unwrap_or_else(|| Arc::new(RealClock)),
                jitter,
                transport,
            }),
        }
    }

    /// Closes the connections kept open between calls.
    pub fn close_idle_connections(&self) {
        self.inner.transport.pool.clear();
    }

    pub fn get(&self, url: &str) -> Result<Response, Error> {
        self.send(Request::get(url))
    }

    pub fn post(
        &self,
        url: &str,
        content_type: &str,
        body: impl Into<Vec<u8>>,
    ) -> Result<Response, Error> {
        self.send(Request::post(url, content_type, body))
    }

    /// Sends `req`, retrying what is safe to retry and following redirects as Go's
    /// client does.
    pub fn send(&self, req: Request) -> Result<Response, Error> {
        let op = op_name(&req.method);
        let fail = |url: &str, fault: Fault| Error {
            op: op.clone(),
            url: url.to_string(),
            fault,
        };
        // Go reads "http:///x" as no host at all; the url crate would take "x" for one.
        if let Some((_, rest)) = req.url.split_once("://")
            && (rest.is_empty() || rest.starts_with('/'))
        {
            return Err(fail(
                &req.url,
                Fault::Other("http: no Host in request URL".to_string()),
            ));
        }
        // Go's transport refuses a header it can't send before it connects.
        if let Some(why) = invalid_header(&req.headers) {
            return Err(fail(&req.url, Fault::Other(why)));
        }
        let mut url = match Url::parse(&req.url) {
            Ok(url) => url,
            Err(e) => {
                let text = format!("parse {}: {}", fault::quote(&req.url), e);
                return Err(fail(&req.url, Fault::Other(text)));
            }
        };
        let mut shown = req.url.clone();
        let initial = url.clone();
        let mut method = req.method.clone();
        let mut body = req.body.clone().map(Bytes::from);
        let mut headers = req.headers.clone();
        let mut via: Vec<Url> = Vec::new();
        let mut strip_sensitive = false;
        // Once a hop drops the body, Go never sends it, or the headers about it, again.
        let mut keep_body = true;
        loop {
            let prepared = Prepared {
                method: method.clone(),
                url: url.clone(),
                headers: headers.clone(),
                body: body.clone(),
            };
            let response = self
                .round_trip(prepared, &req)
                .map_err(|f| fail(&shown, f))?;
            via.push(url.clone());
            let (redirect_method, include_body) = match response.status {
                301..=303 => {
                    let m = if method == "GET" || method == "HEAD" {
                        method.clone()
                    } else {
                        "GET".to_string()
                    };
                    (m, false)
                }
                307 | 308 => (method.clone(), true),
                _ => return Ok(response),
            };
            keep_body &= include_body;
            let Some(location) = response.header("Location").map(str::to_string) else {
                return Ok(response);
            };
            let next = match url.join(&location) {
                Ok(next) => next,
                Err(e) => {
                    let text = format!(
                        "failed to parse Location header {}: {e}",
                        fault::quote(&location)
                    );
                    return Err(fail(&shown, Fault::Other(text)));
                }
            };
            if self.inner.redirects == Redirects::Never {
                return Ok(response);
            }
            if via.len() >= 10 {
                drain(response);
                return Err(fail(
                    &location,
                    Fault::Other("stopped after 10 redirects".to_string()),
                ));
            }
            // The original headers: a credential only to the same host or one under it, and
            // none about a body the redirect drops.
            if !strip_sensitive
                && authority(&initial) != authority(&next)
                && !domain_or_subdomain(&host_of(&next), &host_of(&initial))
            {
                strip_sensitive = true;
            }
            headers = req
                .headers
                .iter()
                .filter(|(k, _)| {
                    !(strip_sensitive && sensitive(k)) && (keep_body || !body_header(k))
                })
                .cloned()
                .collect();
            if let Some(referer) = referer(&url, &next)
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("Referer"))
            {
                headers.push(("Referer".to_string(), referer));
            }
            if !keep_body {
                body = None;
            }
            drain(response);
            method = redirect_method;
            url = next;
            shown = url.to_string();
        }
    }

    /// One hop: Go's transport `RoundTrip`, retrying what is safe to retry.
    fn round_trip(&self, req: Prepared, asked: &Request) -> Result<Response, Fault> {
        let host = match (req.url.host_str(), req.url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            _ => String::new(),
        };
        let inner = &self.inner;
        let clock = inner.clock.clone();
        let call = Arc::new(Call {
            client: inner.clone(),
            req,
            host,
            replay: asked.replay,
            idle: or(asked.idle, inner.idle),
            cancel: asked.cancel.clone(),
            backoff: Mutex::new(Backoff {
                give_up: inner.give_up,
                first_pause: inner.first_pause,
                max_pause: inner.max_pause,
                now: Some(Arc::new(move || clock.now())),
                jitter: inner.jitter.clone(),
                ..Backoff::default()
            }),
        });
        loop {
            let (answer, sent) = call.once(&call.req);
            let (answer, fault) = match answer {
                Ok(answer) if !retry_status(answer.head.status.as_u16()) => {
                    call.backoff.lock().unwrap().failing = None;
                    return Ok(self.respond(answer, &call));
                }
                Ok(answer) => (Some(answer), None),
                Err(fault) => (None, Some(fault)),
            };
            if inner.no_retry || call.ended().is_some() || !call.allowed(sent, fault.as_ref()) {
                return match (answer, fault) {
                    (Some(answer), _) => Ok(self.respond(answer, &call)),
                    (None, Some(fault)) => Err(fault),
                    (None, None) => unreachable!(),
                };
            }
            let why = match (&answer, &fault) {
                (_, Some(fault)) => fault.short(),
                (Some(answer), None) => status_line(&answer.head),
                (None, None) => unreachable!(),
            };
            let pause = match call.next() {
                Ok(pause) => pause,
                Err(gave_up) => {
                    return match (answer, fault) {
                        // A status is the server's answer: the caller reads it as it would have.
                        (Some(answer), _) => {
                            inner.log(&format!(
                                "slow link to {}: {why}, giving up after {}",
                                call.host,
                                godur::string(godur::round(gave_up.tried))
                            ));
                            Ok(self.respond(answer, &call))
                        }
                        (None, Some(fault)) => Err(Fault::GaveUp(gave_up.with_last(fault))),
                        (None, None) => unreachable!(),
                    };
                }
            };
            if let Some(answer) = answer {
                // Drained past the watch, so a gateway's error page doesn't count as progress.
                body::drain_raw(answer, call.clone(), 64 << 10);
            }
            inner.log(&retry_line(&call.host, &why, call.attempt(), pause));
            if let Err(why) = inner.clock.sleep(pause, call.cancel.as_ref()) {
                return Err(Fault::Ended(why));
            }
        }
    }

    /// The caller's answer: its body watched, resumable when the server answers a plain
    /// GET with ranges, and gzip's headers gone once it is unpacked.
    fn respond(&self, answer: Answer, call: &Arc<Call>) -> Response {
        let head = &answer.head;
        let header = |name: http::header::HeaderName| {
            head.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let status = head.status.as_u16();
        let status_line = status_line(head);
        let mut headers = head.headers.clone();
        let gzip = answer.gzip;
        // Go's length for an answer that has no body by its status.
        let mut content_length = match status {
            100..=199 | 204 | 304 => Some(0),
            _ => header(http::header::CONTENT_LENGTH).parse::<u64>().ok(),
        };
        if gzip {
            headers.remove(http::header::CONTENT_ENCODING);
            headers.remove(http::header::CONTENT_LENGTH);
            content_length = None;
        }
        let r = &call.req;
        let mut resume = body::Resumable {
            resumable: false,
            validator: String::new(),
            etag: String::new(),
        };
        let ranged = r
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Range"));
        if r.method == "GET"
            && !ranged
            && status == 200
            && !gzip
            && header(http::header::ACCEPT_RANGES)
                .trim()
                .eq_ignore_ascii_case("bytes")
        {
            resume.resumable = true;
            let etag = header(http::header::ETAG);
            let modified = header(http::header::LAST_MODIFIED);
            if !etag.is_empty() && !etag.starts_with("W/") {
                resume.etag = etag.clone();
                resume.validator = etag;
            } else if !modified.is_empty() {
                resume.validator = modified;
            }
        }
        let body = if r.method == "HEAD" {
            let mut lease = answer.lease;
            lease.release();
            Body::empty()
        } else {
            Body::watch(answer, call.clone(), resume)
        };
        Response {
            status,
            status_line,
            headers,
            content_length,
            uncompressed: gzip,
            url: r.url.to_string(),
            body,
        }
    }
}

/// A redirect's answer is read a little, so a small one leaves its connection for reuse.
fn drain(response: Response) {
    let mut body = response.into_body();
    let _ = std::io::copy(
        &mut std::io::Read::take(&mut body, 2 << 10),
        &mut std::io::sink(),
    );
}

/// Go's `urlErrorOp`: the method with only its first letter capital.
fn op_name(method: &str) -> String {
    let method = if method.is_empty() { "GET" } else { method };
    let mut chars = method.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

fn host_of(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// The headers Go keeps from a redirect to another domain.
fn sensitive(name: &str) -> bool {
    [
        "Authorization",
        "Www-Authenticate",
        "Cookie",
        "Cookie2",
        "Proxy-Authorization",
        "Proxy-Authenticate",
    ]
    .iter()
    .any(|s| s.eq_ignore_ascii_case(name))
}

/// The headers about a body, which Go drops with the body when a redirect turns a POST
/// into a GET.
fn body_header(name: &str) -> bool {
    [
        "Content-Encoding",
        "Content-Language",
        "Content-Location",
        "Content-Type",
    ]
    .iter()
    .any(|s| s.eq_ignore_ascii_case(name))
}

/// A URL's host and port as written, Go's `URL.Host`.
fn authority(url: &Url) -> String {
    match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    }
}

/// Go's `isDomainOrSubdomain`.
fn domain_or_subdomain(sub: &str, parent: &str) -> bool {
    if sub == parent {
        return true;
    }
    // An IPv6 address, or one with a zone, is never a subdomain.
    if sub.contains([':', '%']) {
        return false;
    }
    sub.strip_suffix(parent)
        .is_some_and(|rest| rest.ends_with('.'))
}

/// Go's `refererForURL`: the last URL without its user, unless that would send an https
/// address to an http one.
fn referer(last: &Url, next: &Url) -> Option<String> {
    if last.scheme() == "https" && next.scheme() == "http" {
        return None;
    }
    let mut r = last.clone();
    let _ = r.set_username("");
    let _ = r.set_password(None);
    r.set_fragment(None);
    Some(r.to_string())
}

/// A header name's byte as Go's `httpguts` allows it: a token character.
fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Go's `textproto.CanonicalMIMEHeaderKey`: each word's first letter upper case and the
/// rest lower, or the name as it is when it holds a byte no header name may.
pub(crate) fn canonical_key(name: &str) -> String {
    if !name.bytes().all(token_byte) {
        return name.to_string();
    }
    let mut upper = true;
    name.bytes()
        .map(|b| {
            let c = if upper {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            };
            upper = b == b'-';
            c as char
        })
        .collect()
}

/// Go's `validateHeaders`: why the transport refuses these headers, in its words, if it
/// does. A value may hold any byte but a control character other than a tab.
fn invalid_header(headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        let key = canonical_key(name);
        if name.is_empty() || !name.bytes().all(token_byte) {
            return Some(format!(
                "net/http: invalid header field name {}",
                fault::quote(&key)
            ));
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Some(format!(
                "net/http: invalid header field value for {}",
                fault::quote(&key)
            ));
        }
    }
    None
}

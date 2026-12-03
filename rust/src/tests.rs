//! The Go package's tests, carried over one for one on a small scripted server and a
//! clock the test moves, and the parts of Go's client the crate keeps (redirects, gzip,
//! the error's wording).

use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::task::{Poll, Waker};

/// Time the test moves: waits end only on `advance`, and a sleep moves time on at once,
/// so no test waits on real seconds.
#[derive(Default)]
pub(crate) struct FakeClock {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    offset: Duration,
    slept: Vec<Duration>,
    wakers: Vec<Waker>,
}

fn base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

impl FakeClock {
    pub(crate) fn advance(&self, d: Duration) {
        let wakers = {
            let mut s = self.state.lock().unwrap();
            s.offset += d;
            std::mem::take(&mut s.wakers)
        };
        for w in wakers {
            w.wake();
        }
    }
    fn slept(&self) -> Vec<Duration> {
        self.state.lock().unwrap().slept.clone()
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        base() + self.state.lock().unwrap().offset
    }
    fn sleep(&self, d: Duration, cancel: Option<&crate::Cancel>) -> Result<(), crate::Ended> {
        self.state.lock().unwrap().slept.push(d);
        self.advance(d);
        // As Go's fake clock: time moves on, and the caller's end is said after.
        cancel.and_then(crate::Cancel::ended).map_or(Ok(()), Err)
    }
    fn wait_until(&self, at: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let me = self as *const FakeClock as usize;
        Box::pin(futures::future::poll_fn(move |cx| {
            // SAFETY: every test's clock outlives the client that waits on it.
            let clock = unsafe { &*(me as *const FakeClock) };
            let mut s = clock.state.lock().unwrap();
            if base() + s.offset >= at {
                Poll::Ready(())
            } else {
                s.wakers.push(cx.waker().clone());
                Poll::Pending
            }
        }))
    }
}

const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<String>>>);

impl Logged {
    fn log(&self) -> Log {
        let lines = self.0.clone();
        Arc::new(move |line: &str| lines.lock().unwrap().push(line.to_string()))
    }
    fn all(&self) -> String {
        self.0.lock().unwrap().join("\n")
    }
}

fn test_client(clock: &Arc<FakeClock>, log: &Logged) -> Client {
    test_client_with(clock, log, Options::default())
}

fn test_client_with(clock: &Arc<FakeClock>, log: &Logged, o: Options) -> Client {
    Client::with_time(
        Options {
            idle: IDLE,
            log: Some(log.log()),
            ..o
        },
        Some(clock.clone()),
        Some(Arc::new(|d| d)),
    )
}

/// A request as the scripted server read it.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> String {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
}

type Handler = Arc<dyn Fn(usize, &Seen, &mut TcpStream) + Send + Sync>;

/// A server that runs `handler` for each request, the hit's number first; a handler that
/// returns without answering drops the connection.
struct Server {
    addr: String,
    conns: Arc<AtomicUsize>,
    hits: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn start(handler: impl Fn(usize, &Seen, &mut TcpStream) + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler: Handler = Arc::new(handler);
        let conns = Arc::new(AtomicUsize::new(0));
        let (h, s, c) = (hits.clone(), seen.clone(), conns.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                c.fetch_add(1, Ordering::SeqCst);
                let (handler, hits, seen) = (handler.clone(), h.clone(), s.clone());
                std::thread::spawn(move || serve(stream, &handler, &hits, &seen));
            }
        });
        Server {
            addr,
            conns,
            hits,
            seen,
        }
    }
    fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn serve(mut stream: TcpStream, handler: &Handler, hits: &AtomicUsize, seen: &Mutex<Vec<Seen>>) {
    loop {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        let length: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            .map_or(0, |(_, v)| v.parse().unwrap());
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let req = Seen {
            method,
            target,
            headers,
            body,
        };
        seen.lock().unwrap().push(req.clone());
        let hit = hits.fetch_add(1, Ordering::SeqCst) + 1;
        handler(hit, &req, &mut stream);
        // A handler that shut the connection ends it; otherwise the next request may come.
        if stream.peer_addr().is_err() {
            return;
        }
    }
}

fn answer(stream: &mut TcpStream, status: &str, headers: &[(&str, &str)], body: &[u8]) {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn drop_connection(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

// A body that stops arriving fails once Idle passes with nothing, naming the host.
#[test]
fn stalled_body_fails_after_idle() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, s| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789")
            .unwrap();
        let _ = wait.lock().unwrap().recv();
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let mut resp = test_client(&clock, &log).get(&srv.url()).unwrap();
    let mut first = [0; 10];
    resp.body().read_exact(&mut first).unwrap();
    clock.advance(IDLE - Duration::from_secs(1));
    clock.advance(Duration::from_secs(1));
    let err = resp.body().read(&mut [0; 10]).unwrap_err();
    assert!(
        matches!(body_fault(&err), Some(BodyFault::Stall(_)))
            && err.to_string().contains(&srv.addr),
        "want a stall naming the host, got {err}"
    );
    drop(release);
}

// A body that keeps moving succeeds however long it takes in all.
#[test]
fn slow_moving_body_succeeds() {
    let (next, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, s| {
        s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        for _ in 0..5 {
            wait.lock().unwrap().recv().unwrap();
            s.write_all(b"5\r\nchunk\r\n").unwrap();
        }
        s.write_all(b"0\r\n\r\n").unwrap();
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let mut resp = test_client(&clock, &log).get(&srv.url()).unwrap();
    let mut got = Vec::new();
    for _ in 0..5 {
        next.send(()).unwrap();
        let mut chunk = [0; 5];
        resp.body().read_exact(&mut chunk).unwrap();
        got.extend_from_slice(&chunk);
        clock.advance(IDLE - Duration::from_secs(1)); // five of these are far past Idle in all
    }
    let mut rest = Vec::new();
    resp.body().read_to_end(&mut rest).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), "chunk".repeat(5));
    assert!(rest.is_empty());
}

// A gateway's 503 is retried, with a line that says the link is slow.
#[test]
fn retries_503() {
    let srv = Server::start(|hit, _, s| {
        if hit == 1 {
            answer(s, "503 Service Unavailable", &[], b"busy\n");
        } else {
            answer(s, "200 OK", &[], b"ok");
        }
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let resp = test_client(&clock, &log).get(&srv.url()).unwrap();
    let status = resp.status();
    let body = resp.text().unwrap();
    let want = format!(
        "slow link to {}: 503 Service Unavailable, retrying (1) in 1s",
        srv.addr
    );
    assert_eq!(
        (status, body.as_str(), srv.hits(), log.all()),
        (200, "ok", 2, want)
    );
}

// A POST that reached the server is never sent again, even when its answer is lost.
#[test]
fn post_not_resent_once_sent() {
    let srv = Server::start(|_, _, s| drop_connection(s));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let err = test_client(&clock, &log)
        .post(&srv.url(), "text/plain", "once")
        .unwrap_err();
    assert_eq!((srv.hits(), log.all()), (1, String::new()), "{err}");
}

// A POST marked Idempotent is sent again after a dropped connection.
#[test]
fn idempotent_post_resent() {
    let srv = Server::start(|hit, req, s| {
        if hit == 1 {
            drop_connection(s);
        } else {
            answer(s, "200 OK", &[], &req.body);
        }
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let req = Request::post(&srv.url(), "text/plain", "again").idempotent();
    let body = test_client(&clock, &log).send(req).unwrap().text().unwrap();
    assert_eq!((body.as_str(), srv.hits()), ("again", 2));
    assert!(log.all().contains("retrying (1)"), "{}", log.all());
}

// A POST that failed to connect is sent once it can, since none of it went out.
#[test]
fn post_retried_after_dial_failure() {
    let srv = Server::start(|_, req, s| answer(s, "200 OK", &[], &req.body));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    client
        .inner
        .transport
        .dial_faults
        .lock()
        .unwrap()
        .push_back(Fault::Dial {
            text: "dial tcp 127.0.0.1:1: connection timed out".into(),
            timeout: false,
        });
    let body = client
        .post(&srv.url(), "text/plain", "body")
        .unwrap()
        .text()
        .unwrap();
    assert_eq!((body.as_str(), srv.hits()), ("body", 1));
    assert!(
        log.all()
            .contains("connection timed out, retrying (1) in 1s"),
        "{}",
        log.all()
    );
}

// A body that breaks part-way resumes with a Range request, not from the start.
#[test]
fn range_resume() {
    let data: Vec<u8> = "abcdefghij".repeat(10).into_bytes();
    let d = data.clone();
    let srv = Server::start(move |_, req, s| {
        let range = req.header("Range");
        if range.is_empty() {
            s.write_all(b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\nContent-Length: 100\r\n\r\n").unwrap();
            s.write_all(&d[..40]).unwrap();
            drop_connection(s);
            return;
        }
        let start: usize = range
            .trim_start_matches("bytes=")
            .trim_end_matches('-')
            .parse()
            .unwrap();
        let content_range = format!("bytes {start}-99/100");
        answer(
            s,
            "206 Partial Content",
            &[("ETag", "\"v1\""), ("Content-Range", &content_range)],
            &d[start..],
        );
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let mut resp = test_client(&clock, &log).get(&srv.url()).unwrap();
    let mut got = Vec::new();
    resp.body().read_to_end(&mut got).unwrap();
    assert_eq!(got, data);
    let ranges: Vec<String> = srv
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| format!("{}|{}", r.header("Range"), r.header("If-Range")))
        .collect();
    assert_eq!(ranges, ["|", "bytes=40-|\"v1\""]);
    assert!(
        log.all().contains("resuming at byte 40 (1)"),
        "{}",
        log.all()
    );
}

// A host that never answers is given up on after GiveUp, the error naming it and how
// long it was tried.
#[test]
fn gives_up_after_budget() {
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    for _ in 0..100 {
        client
            .inner
            .transport
            .dial_faults
            .lock()
            .unwrap()
            .push_back(Fault::Dial {
                text: "dial tcp 10.0.0.1:81: no route to host".into(),
                timeout: false,
            });
    }
    let err = client.get("http://home.example:81/x").unwrap_err();
    assert!(err.gave_up().is_some(), "{err}");
    assert!(
        err.to_string()
            .contains("gave up on home.example:81 after 10m"),
        "{err}"
    );
    let pauses = clock.slept();
    assert!(pauses.len() >= 20, "{pauses:?}");
    assert_eq!(
        (pauses[0], pauses[5]),
        (Duration::from_secs(1), DEFAULT_MAX_PAUSE)
    );
}

// A 503 still there at the end is the caller's to read, after a giving-up line.
#[test]
fn gives_up_on_503_with_the_answer() {
    let srv = Server::start(|_, _, s| answer(s, "502 Bad Gateway", &[], b"down\n"));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client_with(
        &clock,
        &log,
        Options {
            give_up: Duration::from_secs(5),
            ..Options::default()
        },
    );
    let resp = client.get(&srv.url()).unwrap();
    assert_eq!(resp.status(), 502);
    assert!(log.all().contains("giving up after 5s"), "{}", log.all());
}

// A NoReplay PUT is not sent again once it went out.
#[test]
fn no_replay_put() {
    let srv = Server::start(|_, _, s| answer(s, "503 Service Unavailable", &[], b"busy\n"));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let req = Request::new("PUT", &srv.url()).body("v2").no_replay();
    let resp = test_client(&clock, &log).send(req).unwrap();
    assert_eq!((resp.status(), srv.hits()), (503, 1));
}

// Go's client follows a redirect, turning a POST into a GET on 302 and keeping a
// credential only for the same host.
#[test]
fn redirects_as_gos_client() {
    let other = Server::start(|_, req, s| {
        let auth = req.header("Authorization");
        answer(
            s,
            "200 OK",
            &[],
            format!("{} {} auth={auth}", req.method, req.target).as_bytes(),
        );
    });
    let to = format!(
        "http://localhost:{}/there",
        other.addr.rsplit(':').next().unwrap()
    );
    let srv = Server::start(move |_, req, s| match req.target.as_str() {
        "/same" => answer(
            s,
            "200 OK",
            &[],
            format!(
                "{} auth={} ref={}",
                req.method,
                req.header("Authorization"),
                req.header("Referer")
            )
            .as_bytes(),
        ),
        "/away" => answer(s, "302 Found", &[("Location", &to)], b""),
        _ => answer(s, "302 Found", &[("Location", "/same")], b""),
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    let req = Request::post(&format!("http://{}/start", srv.addr), "text/plain", "x")
        .header("Authorization", "secret");
    let body = client.send(req).unwrap().text().unwrap();
    assert_eq!(
        body,
        format!("GET auth=secret ref=http://{}/start", srv.addr)
    );
    let req = Request::get(&format!("http://{}/away", srv.addr)).header("Authorization", "secret");
    assert_eq!(
        client.send(req).unwrap().text().unwrap(),
        "GET /there auth="
    );
    // Never: the redirect is the answer.
    let never = test_client_with(
        &clock,
        &log,
        Options {
            redirects: Redirects::Never,
            ..Options::default()
        },
    );
    let resp = never.get(&format!("http://{}/away", srv.addr)).unwrap();
    assert_eq!(resp.status(), 302);
}

#[test]
fn ten_redirects_are_the_limit() {
    let srv =
        Server::start(|hit, _, s| answer(s, "302 Found", &[("Location", &format!("/{hit}"))], b""));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let err = test_client(&clock, &log).get(&srv.url()).unwrap_err();
    assert_eq!(err.to_string(), "Get \"/10\": stopped after 10 redirects");
    assert_eq!(srv.hits(), 10);
}

// Gzip is asked for and unpacked, its headers gone, unless the caller set an encoding.
#[test]
fn gzip_is_asked_for_and_unpacked() {
    let srv = Server::start(|_, req, s| {
        if req.header("Accept-Encoding") == "gzip" {
            let mut packed =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            packed.write_all(b"unpacked").unwrap();
            answer(
                s,
                "200 OK",
                &[("Content-Encoding", "gzip")],
                &packed.finish().unwrap(),
            );
        } else {
            answer(s, "200 OK", &[], req.header("Accept-Encoding").as_bytes());
        }
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    let resp = client.get(&srv.url()).unwrap();
    assert!(resp.uncompressed());
    assert_eq!(
        (resp.header("Content-Encoding"), resp.content_length()),
        (None, None)
    );
    assert_eq!(resp.text().unwrap(), "unpacked");
    let mine = Request::get(&srv.url()).header("Accept-Encoding", "identity");
    assert_eq!(client.send(mine).unwrap().text().unwrap(), "identity");
}

// A failure reads as Go's *url.Error does, and a refused connection isn't a timeout.
#[test]
fn errors_read_as_gos() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = Client::new(Options {
        no_retry: true,
        ..Options::default()
    });
    let err = client
        .post(&format!("http://{addr}/x"), "text/plain", "b")
        .unwrap_err();
    let want = format!(
        "Post \"http://{addr}/x\": dial tcp {addr}: {}: ",
        fault::CONNECT_OP
    );
    assert!(err.to_string().starts_with(&want), "{err}");
    assert!(!err.is_timeout());
    assert!(err.detail().starts_with("dial tcp "), "{}", err.detail());
}

// A connection is kept for the next call to the same host once a body was read through.
#[test]
fn connections_are_reused() {
    let srv = Server::start(|_, _, s| answer(s, "200 OK", &[], b"ok"));
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    for _ in 0..3 {
        assert_eq!(client.get(&srv.url()).unwrap().text().unwrap(), "ok");
    }
    assert_eq!((srv.hits(), srv.conns.load(Ordering::SeqCst)), (3, 1));
}

#[test]
fn backoff_doubles_to_its_cap_and_gives_up() {
    let now = Arc::new(Mutex::new(base()));
    let n = now.clone();
    let mut b = Backoff {
        give_up: Duration::from_secs(10),
        first_pause: Duration::from_secs(1),
        max_pause: Duration::from_secs(4),
        now: Some(Arc::new(move || *n.lock().unwrap())),
        jitter: Some(Arc::new(|d| d)),
        ..Backoff::default()
    };
    let mut pauses = Vec::new();
    loop {
        let next = b.next_pause();
        if !next.ok {
            assert_eq!(next.tried, Duration::from_secs(10));
            break;
        }
        pauses.push(next.pause.as_secs());
        *now.lock().unwrap() += next.pause;
    }
    assert_eq!(pauses, [1, 2, 4, 3]);
    b.progress();
    assert_eq!(b.next_pause().pause, Duration::from_secs(1));
}

#[test]
fn retry_line_is_gos() {
    assert_eq!(
        retry_line("h:1", "EOF", 3, Duration::from_millis(1_549)),
        "slow link to h:1: EOF, retrying (3) in 1.5s"
    );
}

// A cancel from another thread ends a call waiting for its headers, in Go's words.
#[test]
fn cancel_ends_a_wait_for_headers() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, _| {
        let _ = wait.lock().unwrap().recv();
    });
    let cancel = Cancel::new();
    let c = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        c.cancel();
    });
    let client = Client::new(Options::default());
    let err = client
        .send(Request::get(&srv.url()).cancel_on(&cancel))
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("Get \"{}\": context canceled", srv.url())
    );
    assert!(!err.is_timeout());
    drop(release);
}

// A request whose Cancel has already ended sends nothing.
#[test]
fn cancelled_before_sending_sends_nothing() {
    let srv = Server::start(|_, _, s| answer(s, "200 OK", &[], b"ok"));
    let cancel = Cancel::new();
    cancel.cancel();
    let req = Request::post(&srv.url(), "text/plain", "x").cancel_on(&cancel);
    let err = Client::new(Options::default()).send(req).unwrap_err();
    assert_eq!(err.detail(), "context canceled");
    assert_eq!(srv.hits(), 0);
}

// A deadline ends a call as a timeout.
#[test]
fn a_deadline_is_a_timeout() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, _| {
        let _ = wait.lock().unwrap().recv();
    });
    let req = Request::get(&srv.url()).cancel_on(&Cancel::with_timeout(Duration::from_millis(50)));
    let err = Client::new(Options::default()).send(req).unwrap_err();
    assert_eq!(err.detail(), "context deadline exceeded");
    assert!(err.is_timeout());
    drop(release);
}

// A cancel ends a body part-way, after the bytes already read, and ends a read in progress.
#[test]
fn cancel_ends_a_body_read() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, s| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789")
            .unwrap();
        let _ = wait.lock().unwrap().recv();
    });
    let cancel = Cancel::new();
    let mut resp = Client::new(Options::default())
        .send(Request::get(&srv.url()).cancel_on(&cancel))
        .unwrap();
    let mut first = [0; 10];
    resp.body().read_exact(&mut first).unwrap();
    let c = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        c.cancel();
    });
    let err = resp.body().read(&mut [0; 10]).unwrap_err();
    assert_eq!(err.to_string(), "context canceled");
    assert!(body_fault(&err).is_none());
    drop(release);
}

// A cancel ends a retry's pause, which Go's context ends at once.
#[test]
fn cancel_ends_a_retry_pause() {
    let srv = Server::start(|_, _, s| answer(s, "503 Service Unavailable", &[], b"busy"));
    let log = Logged::default();
    let client = Client::with_time(
        Options {
            first_pause: Duration::from_secs(60),
            log: Some(log.log()),
            ..Options::default()
        },
        None,
        Some(Arc::new(|d| d)),
    );
    let cancel = Cancel::new();
    let c = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        c.cancel();
    });
    let err = client
        .send(Request::get(&srv.url()).cancel_on(&cancel))
        .unwrap_err();
    assert_eq!(err.detail(), "context canceled");
    assert_eq!(
        log.all(),
        format!(
            "slow link to {}: 503 Service Unavailable, retrying (1) in 1m0s",
            srv.addr
        )
    );
    assert_eq!(srv.hits(), 1);
}

// A request's idle limit takes the client's place, for its body alone.
#[test]
fn a_requests_idle_limit_replaces_the_clients() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let srv = Server::start(move |_, _, s| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789")
            .unwrap();
        let _ = wait.lock().unwrap().recv();
    });
    let (clock, log) = (Arc::new(FakeClock::default()), Logged::default());
    let client = test_client(&clock, &log);
    let mut resp = client
        .send(Request::get(&srv.url()).idle(Duration::from_secs(300)))
        .unwrap();
    let mut first = [0; 10];
    resp.body().read_exact(&mut first).unwrap();
    // Past the client's 60 s, still within the request's 5 minutes.
    clock.advance(IDLE + Duration::from_secs(1));
    clock.advance(Duration::from_secs(300) - IDLE);
    let err = resp.body().read(&mut [0; 10]).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("no data from {} for 5m0s", srv.addr)
    );
    drop(release);
}

#[test]
fn a_give_up_made_outside_reads_as_netclients_and_keeps_its_source() {
    use std::error::Error as _;
    let last = std::io::Error::other("the network name is no longer available");
    let g = GaveUpError::new(
        "NelsonNAS",
        Duration::from_millis(601_400),
        last.to_string(),
    )
    .with_source(last);
    assert_eq!(
        g.to_string(),
        "gave up on NelsonNAS after 10m1s of retrying a slow or failing link: the network name is no longer available"
    );
    let source = g.source().and_then(|e| e.downcast_ref::<std::io::Error>());
    assert_eq!(source.map(|e| e.kind()), Some(std::io::ErrorKind::Other));
    assert_eq!(g.clone(), g, "a clone is equal, source and all");
}

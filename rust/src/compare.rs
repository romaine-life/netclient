//! The crate's cancelling and per-request idle limit side by side with the Go (ATT-106).
//! The Go's `TestCompareCancel` writes its scripted exchanges and its answers into
//! `CMP_DIR`; this test runs the same exchanges through the crate (a [`Cancel`] where the
//! Go had a context, the idle limit set on the request where the Go set it on the client),
//! prints how many it compared and every difference, and writes its own answers beside the
//! Go's. With no `CMP_DIR` it returns at once, so `cargo test` passes over it. The README
//! says how to run it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{Cancel, Client, Options, Request};

#[derive(serde::Deserialize, Clone)]
struct Step {
    #[serde(default)]
    send: String,
    #[serde(default)]
    wait: u64,
    #[serde(default)]
    hang: bool,
}

#[derive(serde::Deserialize, Clone)]
struct Script {
    #[serde(default)]
    raw: bool,
    steps: Vec<Step>,
}

#[derive(serde::Deserialize, Clone)]
struct Case {
    name: String,
    scripts: Vec<Script>,
    #[serde(default)]
    https: bool,
    method: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    idle: u64,
    first_pause: u64,
    #[serde(default)]
    no_retry: bool,
    #[serde(default)]
    end: String,
    #[serde(default)]
    at: u64,
}

#[derive(serde::Deserialize, serde::Serialize, PartialEq, Debug, Default)]
struct Answer {
    name: String,
    err: String,
    timeout: bool,
    status: String,
    body: String,
    body_err: String,
    log: Vec<String>,
    requests: Vec<String>,
}

/// `127.0.0.1:<port>` as `ADDR`, as the Go side writes it.
fn normal(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("127.0.0.1:") {
        out.push_str(&rest[..i]);
        let after = &rest[i + "127.0.0.1:".len()..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            out.push_str("127.0.0.1:");
        } else {
            out.push_str("ADDR");
        }
        rest = &after[digits..];
    }
    out.push_str(rest);
    out
}

/// The scripted server: connection n runs script n (the last repeating), recording each
/// request's first line and Range header, until it is stopped.
struct Server {
    addr: String,
    seen: Arc<Mutex<Vec<String>>>,
    conns: Arc<Mutex<Vec<TcpStream>>>,
    stopped: Arc<AtomicBool>,
}

fn serve(c: &Case) -> Server {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let conns = Arc::new(Mutex::new(Vec::new()));
    let stopped = Arc::new(AtomicBool::new(false));
    let (scripts, s, cs, st) = (
        c.scripts.clone(),
        seen.clone(),
        conns.clone(),
        stopped.clone(),
    );
    std::thread::spawn(move || {
        for (n, conn) in ln.incoming().enumerate() {
            if st.load(Ordering::SeqCst) {
                return;
            }
            let Ok(conn) = conn else { return };
            cs.lock().unwrap().push(conn.try_clone().unwrap());
            let script = scripts[n.min(scripts.len() - 1)].clone();
            let seen = s.clone();
            std::thread::spawn(move || run_script(conn, &script, &seen));
        }
    });
    Server {
        addr,
        seen,
        conns,
        stopped,
    }
}

fn run_script(mut conn: TcpStream, script: &Script, seen: &Mutex<Vec<String>>) {
    let mut r = BufReader::new(conn.try_clone().unwrap());
    if !script.raw {
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        let (mut range, mut length) = (String::new(), 0u64);
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                break;
            }
            let (k, v) = h.trim().split_once(':').unwrap_or((h.trim(), ""));
            match k.to_ascii_lowercase().as_str() {
                "range" => range = format!(" Range:{}", v.trim()),
                "content-length" => length = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        let _ = std::io::copy(&mut (&mut r).take(length), &mut std::io::sink());
        seen.lock().unwrap().push(format!("{}{range}", line.trim()));
    }
    for s in &script.steps {
        if !s.send.is_empty() {
            // The Go writes the bytes as hex.
            let bytes: Vec<u8> = (0..s.send.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s.send[i..i + 2], 16).unwrap())
                .collect();
            let _ = conn.write_all(&bytes);
        } else if s.wait > 0 {
            std::thread::sleep(Duration::from_millis(s.wait));
        } else if s.hang {
            let _ = std::io::copy(&mut r, &mut std::io::sink());
        }
    }
    // The script's end closes the connection: the server's list holds a second handle.
    let _ = conn.shutdown(std::net::Shutdown::Both);
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wake the accept so it sees it is stopped.
        let _ = TcpStream::connect(&self.addr);
        for c in self.conns.lock().unwrap().iter() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn run(c: &Case) -> Answer {
    let server = serve(c);
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    let client = Client::with_time(
        Options {
            first_pause: Duration::from_millis(c.first_pause),
            no_retry: c.no_retry,
            log: Some(Arc::new(move |line: &str| {
                l.lock().unwrap().push(normal(line))
            })),
            ..Default::default()
        },
        None,
        Some(Arc::new(|d| d)),
    );
    let scheme = if c.https { "https" } else { "http" };
    let mut req = Request::new(&c.method, &format!("{scheme}://{}/x", server.addr));
    if !c.body.is_empty() {
        req = req.body(c.body.as_bytes().to_vec());
    }
    req = req.idle(Duration::from_millis(c.idle));
    let at = Duration::from_millis(c.at);
    let cancel_later = |cancel: Cancel| {
        std::thread::spawn(move || {
            std::thread::sleep(at);
            cancel.cancel();
        });
    };
    let mut parent = None;
    let cancel = match c.end.as_str() {
        "" => None,
        "before" => {
            let cancel = Cancel::new();
            cancel.cancel();
            Some(cancel)
        }
        "cancel" => {
            let cancel = Cancel::new();
            cancel_later(cancel.clone());
            Some(cancel)
        }
        "deadline" => Some(Cancel::with_timeout(at)),
        "parent" => {
            let p = Cancel::new();
            cancel_later(p.clone());
            let child = p.child_with_timeout(Duration::from_secs(3600));
            parent = Some(p);
            Some(child)
        }
        end => panic!("unknown end {end}"),
    };
    if let Some(cancel) = &cancel {
        req = req.cancel_on(cancel);
    }
    let mut a = Answer {
        name: c.name.clone(),
        ..Default::default()
    };
    match client.send(req) {
        Err(e) => {
            a.err = normal(&e.to_string());
            a.timeout = e.is_timeout();
        }
        Ok(mut resp) => {
            a.status = resp.status_line().to_string();
            let mut b = Vec::new();
            if let Err(e) = resp.body().read_to_end(&mut b) {
                a.body_err = normal(&e.to_string());
            }
            a.body = String::from_utf8_lossy(&b).into_owned();
        }
    }
    drop(parent);
    a.log = log.lock().unwrap().clone();
    a.requests = server.seen.lock().unwrap().clone();
    a
}

#[test]
fn compare_cancel_with_go() {
    let Some(dir) = std::env::var("CMP_DIR").ok().filter(|d| !d.is_empty()) else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name)).expect("run the Go's TestCompareCancel first")
    };
    let cases: Vec<Case> = serde_json::from_str(&read("cases.json")).unwrap();
    let go: Vec<Answer> = serde_json::from_str(&read("go.json")).unwrap();
    // Each exchange on its own thread, as the Go runs them, so the waits overlap.
    let handles: Vec<_> = cases
        .into_iter()
        .map(|c| std::thread::spawn(move || run(&c)))
        .collect();
    let rust: Vec<Answer> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    std::fs::write(
        dir.join("rust.json"),
        serde_json::to_string_pretty(&rust).unwrap(),
    )
    .unwrap();
    let mut differ = 0;
    for (g, r) in go.iter().zip(&rust) {
        if g != r {
            differ += 1;
            println!("DIFFERENT {}\n  go:   {g:?}\n  rust: {r:?}", g.name);
        }
    }
    println!(
        "compared {} exchanges with the Go's: {differ} different",
        go.len()
    );
    assert_eq!(go.len(), rust.len());
    assert_eq!(differ, 0, "answers differ from the Go's");
}

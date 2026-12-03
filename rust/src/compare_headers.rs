//! The headers a request sends and how they carry through redirects, side by side with the
//! Go (compare_headers_test.go): the same cases against the same raw scripted server, each
//! request's whole head kept, and the answer. With no `CMP_DIR` it returns at once, so
//! `cargo test` passes over it. The README says how to run it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crate::{Client, Options, Request};

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    method: String,
    #[serde(default)]
    body: String,
    headers: Vec<(String, String)>,
    #[serde(default)]
    replies: Option<Vec<String>>,
    err: String,
    status: String,
    #[serde(default)]
    requests: Option<Vec<String>>,
}

/// compare_headers_test.go's hdrServe: each connection's one request kept, answered with
/// the next reply, closed.
fn serve(
    replies: Vec<String>,
) -> (
    String,
    Arc<Mutex<Vec<String>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (s, st) = (seen.clone(), stopped.clone());
    std::thread::spawn(move || {
        for (n, conn) in ln.incoming().enumerate() {
            if st.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = Vec::new();
            let _ = r.read_until(b'\n', &mut line);
            let (mut heads, mut length) = (Vec::new(), 0usize);
            loop {
                let mut h = Vec::new();
                if r.read_until(b'\n', &mut h).unwrap_or(0) == 0 || h == b"\r\n" {
                    break;
                }
                let h = String::from_utf8_lossy(&h)
                    .trim_end_matches("\r\n")
                    .to_string();
                let (k, v) = h.split_once(':').unwrap_or((&h, ""));
                let v = v.trim_start_matches([' ', '\t']);
                if k.eq_ignore_ascii_case("content-length") {
                    length = v.parse().unwrap_or(0);
                }
                heads.push(format!("{}: {v}", k.to_lowercase()));
            }
            let mut body = vec![0u8; length];
            let _ = r.read_exact(&mut body);
            heads.sort();
            let line = String::from_utf8_lossy(&line)
                .trim_end_matches("\r\n")
                .to_string();
            s.lock().unwrap().push(format!(
                "{line}\n{}\n\n{}",
                heads.join("\n"),
                String::from_utf8_lossy(&body)
            ));
            let reply = replies.get(n).cloned().unwrap_or_else(|| {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
            });
            let _ = conn.write_all(reply.as_bytes());
        }
    });
    (addr, seen, stopped)
}

#[test]
fn headers_and_redirects_are_gos() {
    let Some(dir) = std::env::var("CMP_DIR").ok().filter(|d| !d.is_empty()) else {
        return;
    };
    let cases: Vec<Case> =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/go-headers.json")).unwrap())
            .unwrap();
    let client = Client::new(Options {
        no_retry: true,
        ..Default::default()
    });
    let mut differences = 0;
    for c in &cases {
        let (addr, seen, stopped) = serve(c.replies.clone().unwrap_or_default());
        let mut req = Request::new(&c.method, &format!("http://{addr}/start"));
        for (k, v) in &c.headers {
            req = req.header(k, v);
        }
        if !c.body.is_empty() {
            req = req.body(c.body.as_bytes());
        }
        let (err, status) = match client.send(req) {
            Ok(resp) => {
                let status = resp.status_line().to_string();
                let _ = resp.text();
                (String::new(), status)
            }
            Err(e) => (e.to_string().replace(&addr, "ADDR"), String::new()),
        };
        stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(&addr);
        let requests: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.replace(&addr, "ADDR"))
            .collect();
        let want = c.requests.clone().unwrap_or_default();
        if err != c.err || status != c.status || requests != want {
            differences += 1;
            println!(
                "DIFF {}\n  go:   {:?} {:?} {want:?}\n  rust: {err:?} {status:?} {requests:?}",
                c.name, c.err, c.status
            );
        }
    }
    println!("headers: {} cases, {differences} differences", cases.len());
    assert_eq!(differences, 0);
}

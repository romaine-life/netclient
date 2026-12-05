//! HTTP/2 as Go's transport negotiates it (NETC-1): against a local TLS server, a request
//! goes over HTTP/2 when the server picks h2 by ALPN and over HTTP/1.1 when it offers only
//! that, carries Go's HTTP/2 User-Agent and its body, reuses its connection, and a LIST goes
//! through as the method it is (the reason for HTTP/2: the gateway before OpenBao refuses
//! LIST over HTTP/1.1, and the real OpenBao's LIST is the live proof).

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::conn::TEST_TLS;
use crate::{Client, Options, Request};

/// What the server saw of one request.
#[derive(Clone, Debug, Default)]
struct Seen {
    version: String,
    method: String,
    path: String,
    agent: String,
    encoding: String,
    length: String,
    body: Vec<u8>,
}

/// One test's server: it answers each request with its method, and keeps what it saw and how
/// many connections it took.
struct Server {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

/// The tests change one process-wide TLS setting; one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn server(alpn: &[&[u8]]) -> Server {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    *TEST_TLS.lock().unwrap() = Some(Arc::new(client));

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let port = std_listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (seen2, connections2) = (seen.clone(), connections.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                connections2.fetch_add(1, Ordering::SeqCst);
                let (acceptor, seen) = (acceptor.clone(), seen2.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                    let service =
                        hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let header = |name: &str| {
                                    req.headers()
                                        .get(name)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_string()
                                };
                                let mut s = Seen {
                                    version: format!("{:?}", req.version()),
                                    method: req.method().to_string(),
                                    path: req.uri().path().to_string(),
                                    agent: header("user-agent"),
                                    encoding: header("accept-encoding"),
                                    length: header("content-length"),
                                    body: Vec::new(),
                                };
                                let method = s.method.clone();
                                s.body =
                                    req.into_body().collect().await.unwrap().to_bytes().to_vec();
                                seen.lock().unwrap().push(s);
                                Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(
                                    method,
                                ))))
                            }
                        });
                    let io = TokioIo::new(tls);
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });
    });
    Server {
        port,
        seen,
        connections,
    }
}

fn client() -> Client {
    Client::new(Options {
        no_retry: true,
        ..Default::default()
    })
}

fn call(client: &Client, method: &str, url: &str, body: Option<&str>) -> String {
    let mut req = Request::new(method, url);
    if let Some(b) = body {
        req = req.body(b.as_bytes().to_vec());
    }
    let resp = client.send(req).unwrap();
    assert_eq!(resp.status(), 200);
    resp.text().unwrap()
}

#[test]
fn h2_when_the_server_picks_it() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let s = server(&[b"h2", b"http/1.1"]);
    let c = client();
    let base = format!("https://localhost:{}", s.port);
    assert_eq!(
        call(&c, "LIST", &format!("{base}/v1/secret/metadata/home"), None),
        "LIST"
    );
    assert_eq!(call(&c, "GET", &format!("{base}/a?b=c"), None), "GET");
    assert_eq!(
        call(&c, "POST", &format!("{base}/p"), Some(r#"{"k":"v"}"#)),
        "POST"
    );
    let seen = s.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    for s in &seen {
        assert_eq!(s.version, "HTTP/2.0", "{s:?}");
        assert_eq!(s.agent, "Go-http-client/2.0", "{s:?}");
        assert_eq!(s.encoding, "gzip", "{s:?}");
    }
    assert_eq!(seen[0].path, "/v1/secret/metadata/home");
    assert_eq!(seen[2].length, "9");
    assert_eq!(seen[2].body, br#"{"k":"v"}"#);
    // The connection is kept for the next call, as Go's transport keeps it.
    assert_eq!(s.connections.load(Ordering::SeqCst), 1);
    *TEST_TLS.lock().unwrap() = None;
}

#[test]
fn http1_when_the_server_offers_only_that() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let s = server(&[b"http/1.1"]);
    let c = client();
    assert_eq!(
        call(&c, "LIST", &format!("https://localhost:{}/x", s.port), None),
        "LIST"
    );
    let seen = s.seen.lock().unwrap().clone();
    assert_eq!(seen[0].version, "HTTP/1.1");
    assert_eq!(seen[0].agent, "Go-http-client/1.1");
    *TEST_TLS.lock().unwrap() = None;
}

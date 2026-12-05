//! One attempt of a request over a connection: connecting within the dial limit (TLS
//! included, as Go bounds its handshake by it too), waiting for the headers within the
//! header limit, and a pool of connections kept open between calls to the same host, as
//! Go's transport keeps them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

use crate::fault::{CONNECT_OP, Fault, READ_OP, WRITE_OP, reason};

/// The request one attempt sends.
#[derive(Clone)]
pub(crate) struct Prepared {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
}

/// An answer's headers and its body still to come.
pub(crate) struct Answer {
    pub head: http::response::Parts,
    pub body: hyper::body::Incoming,
    /// Go asked for gzip on the caller's behalf and the server sent it.
    pub gzip: bool,
    pub lease: Lease,
    pub addrs: Addrs,
}

/// The connection's two ends, for Go's "read tcp local->remote" wording.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Addrs {
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
}

impl Addrs {
    pub(crate) fn io_fault(&self, op: &str, err: &std::io::Error) -> Fault {
        let ends = match (self.local, self.peer) {
            (Some(local), Some(peer)) => format!(" {local}->{peer}"),
            _ => String::new(),
        };
        let verb = if op == WRITE_OP { "write" } else { "read" };
        Fault::Io {
            text: format!("{verb} tcp{ends}: {op}: {}", reason(err)),
            timeout: crate::fault::io_timeout(err),
        }
    }
}

/// A pooled connection on loan to one answer: it goes back to the pool once the answer's
/// body has been read to its end, and is closed otherwise.
pub(crate) struct Lease {
    pool: Arc<Pool>,
    key: String,
    sender: Option<Sender>,
}

impl Lease {
    /// The answer's body was read to its end: the connection can carry the next call.
    pub(crate) fn release(&mut self) {
        if let Some(sender) = self.sender.take() {
            self.pool.put(&self.key, sender);
        }
    }
}

struct Sender {
    send: Send,
    addrs: Addrs,
}

/// A connection's sending half: HTTP/2 when the server chose it by ALPN, as Go's transport
/// negotiates it on every TLS connection, HTTP/1.1 otherwise (NETC-1).
enum Send {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Send {
    fn is_ready(&self) -> bool {
        match self {
            Send::H1(s) => s.is_ready(),
            Send::H2(s) => s.is_ready(),
        }
    }

    fn is_h2(&self) -> bool {
        matches!(self, Send::H2(_))
    }

    async fn send_request(
        &mut self,
        req: http::Request<Full<Bytes>>,
    ) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
        match self {
            Send::H1(s) => s.send_request(req).await,
            Send::H2(s) => s.send_request(req).await,
        }
    }
}

#[derive(Default)]
pub(crate) struct Pool {
    idle: Mutex<HashMap<String, Vec<Sender>>>,
}

impl Pool {
    fn take(&self, key: &str) -> Option<Sender> {
        let mut idle = self.idle.lock().unwrap();
        let senders = idle.get_mut(key)?;
        while let Some(sender) = senders.pop() {
            if sender.send.is_ready() {
                return Some(sender);
            }
        }
        None
    }

    fn put(&self, key: &str, sender: Sender) {
        let mut idle = self.idle.lock().unwrap();
        let senders = idle.entry(key.to_string()).or_default();
        // Go's transport keeps two idle connections a host.
        if senders.len() < 2 {
            senders.push(sender);
        }
    }

    pub(crate) fn clear(&self) {
        self.idle.lock().unwrap().clear();
    }
}

/// The transport's fixed settings.
pub(crate) struct Transport {
    pub dial: Duration,
    pub headers: Duration,
    pub pool: Arc<Pool>,
    /// Failures the next dials meet instead of connecting: tests' stand-in for Go's `Base`.
    pub dial_faults: Mutex<std::collections::VecDeque<Fault>>,
}

/// Tests' TLS settings in place of the system's roots (tests_h2.rs), with the same ALPN.
#[cfg(test)]
pub(crate) static TEST_TLS: Mutex<Option<Arc<ClientConfig>>> = Mutex::new(None);

fn tls() -> Result<Arc<ClientConfig>, Fault> {
    #[cfg(test)]
    if let Some(config) = TEST_TLS.lock().unwrap().clone() {
        return Ok(config);
    }
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
                .map_err(|e| format!("cannot use the system's certificates: {e}"))?;
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            // Go's transport offers h2 first on every TLS connection.
            let mut config = config;
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Ok(Arc::new(config))
        })
        .clone()
        .map_err(Fault::Other)
}

/// A plain or TLS stream, as one type for hyper.
enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The pool's key and the host and port to dial.
pub(crate) fn endpoint(url: &Url) -> Result<(String, String, u16), Fault> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(Fault::Other(format!(
            "unsupported protocol scheme {}",
            crate::fault::quote(scheme)
        )));
    }
    let host = match url.host_str() {
        Some(host) if !host.is_empty() => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
        _ => return Err(Fault::Other("http: no Host in request URL".to_string())),
    };
    let port = url.port_or_known_default().unwrap_or(80);
    Ok((format!("{scheme}://{host}:{port}"), host, port))
}

impl Transport {
    /// One attempt. The flag says whether a connection was made, after which some of the
    /// request may have reached the server.
    pub(crate) async fn round_trip(&self, req: &Prepared) -> (Result<Answer, Fault>, bool) {
        let (key, host, port) = match endpoint(&req.url) {
            Ok(endpoint) => endpoint,
            Err(fault) => return (Err(fault), false),
        };
        // A pooled connection the server closed while it sat idle fails before any answer;
        // Go's transport then sends again on a new one, unseen, when that's safe.
        if let Some(sender) = self.pool.take(&key) {
            match self.send(sender, req, &key).await {
                Ok(answer) => return (Ok(answer), true),
                Err((fault, nothing_sent)) => {
                    let safe = nothing_sent
                        || (req.body.as_ref().is_none_or(|b| b.is_empty())
                            && matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE"));
                    if !(safe && matches!(fault, Fault::Eof | Fault::Io { .. })) {
                        return (Err(fault), true);
                    }
                }
            }
        }
        let sender = match self.connect(&req.url, &host, port).await {
            Ok(sender) => sender,
            Err(fault) => return (Err(fault), false),
        };
        (
            self.send(sender, req, &key)
                .await
                .map_err(|(fault, _)| fault),
            true,
        )
    }

    async fn connect(&self, url: &Url, host: &str, port: u16) -> Result<Sender, Fault> {
        if let Some(fault) = self.dial_faults.lock().unwrap().pop_front() {
            return Err(fault);
        }
        let deadline = tokio::time::Instant::now() + self.dial;
        let lookup = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port))).await;
        let addrs: Vec<SocketAddr> = match lookup {
            Err(_) => {
                return Err(Fault::Dial {
                    text: format!("dial tcp: lookup {host}: i/o timeout"),
                    timeout: true,
                });
            }
            Ok(Err(err)) => {
                return Err(Fault::Lookup {
                    text: format!("dial tcp: lookup {host}: {}", lookup_reason(&err)),
                });
            }
            Ok(Ok(addrs)) => addrs.collect(),
        };
        if addrs.is_empty() {
            return Err(Fault::Lookup {
                text: format!("dial tcp: lookup {host}: no such host"),
            });
        }
        let tcp = dial_parallel(addrs, deadline).await?;
        let _ = tcp.set_nodelay(true);
        let _ = socket2::SockRef::from(&tcp).set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(30))
                .with_interval(Duration::from_secs(30)),
        );
        let addrs = Addrs {
            local: tcp.local_addr().ok(),
            peer: tcp.peer_addr().ok(),
        };
        let stream = if url.scheme() == "https" {
            let name = ServerName::try_from(host.to_string())
                .map_err(|e| Fault::Other(format!("tls: {e}")))?;
            let connector = tokio_rustls::TlsConnector::from(tls()?);
            match tokio::time::timeout(self.dial, connector.connect(name, tcp)).await {
                Err(_) => return Err(Fault::TlsTimeout),
                Ok(Err(err)) => return Err(tls_fault(&err, &addrs, host)),
                Ok(Ok(tls)) => Stream::Tls(Box::new(tls)),
            }
        } else {
            Stream::Plain(tcp)
        };
        let h2 =
            matches!(&stream, Stream::Tls(tls) if tls.get_ref().1.alpn_protocol() == Some(b"h2"));
        let send = if h2 {
            let (send, conn) = http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|e| Fault::Other(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Send::H2(send)
        } else {
            let (send, conn) = http1::Builder::new()
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|e| Fault::Other(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Send::H1(send)
        };
        Ok(Sender { send, addrs })
    }

    /// Sends on a connection and waits for the headers. On failure, the flag says nothing
    /// of the request went out.
    async fn send(
        &self,
        mut sender: Sender,
        req: &Prepared,
        key: &str,
    ) -> Result<Answer, (Fault, bool)> {
        let (request, gzip_asked) = build(req, sender.send.is_h2()).map_err(|f| (f, true))?;
        let addrs = sender.addrs;
        let sent = tokio::time::timeout(self.headers, sender.send.send_request(request)).await;
        let response = match sent {
            Err(_) => return Err((Fault::HeaderTimeout, false)),
            Ok(Err(err)) => {
                let nothing_sent = err.is_canceled();
                return Err((hyper_fault(&err, &addrs, false), nothing_sent));
            }
            Ok(Ok(response)) => response,
        };
        let (head, body) = response.into_parts();
        let gzip = gzip_asked
            && head
                .headers
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
        Ok(Answer {
            head,
            body,
            gzip,
            lease: Lease {
                pool: self.pool.clone(),
                key: key.to_string(),
                sender: Some(sender),
            },
            addrs,
        })
    }
}

/// The request as Go's transport writes it: its Host, Go's User-Agent unless the caller
/// set one, a Content-Length for a body (and a zero one for a POST, PUT or PATCH with
/// none), and gzip asked for unless the caller set an encoding or a range.
///
/// Over HTTP/2 the target is the whole URL, which hyper sends as `:scheme`, `:authority` and
/// `:path` with no Host header, and the User-Agent is Go's HTTP/2 transport's.
fn build(req: &Prepared, h2: bool) -> Result<(http::Request<Full<Bytes>>, bool), Fault> {
    let has = |name: &str| {
        req.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    let mut target = req.url.path().to_string();
    if let Some(query) = req.url.query() {
        target.push('?');
        target.push_str(query);
    }
    let host = match (req.url.host_str(), req.url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        _ => String::new(),
    };
    if h2 {
        target = format!("{}://{host}{target}", req.url.scheme());
    }
    let mut builder = http::Request::builder()
        .method(req.method.as_str())
        .uri(target);
    if h2 {
        builder = builder.version(http::Version::HTTP_2);
    } else {
        builder = builder.header(http::header::HOST, host);
    }
    if !has("User-Agent") {
        let agent = if h2 {
            "Go-http-client/2.0"
        } else {
            "Go-http-client/1.1"
        };
        builder = builder.header(http::header::USER_AGENT, agent);
    }
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("Host") || name.eq_ignore_ascii_case("Content-Length") {
            continue;
        }
        // As Go writes it: spaces and tabs at either end trimmed (textproto.TrimString), and
        // any byte outside ASCII sent as it is (send has refused control characters).
        let value = value.trim_matches([' ', '\t', '\r', '\n']);
        let value = http::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|e| Fault::Other(format!("net/http: invalid request: {e}")))?;
        builder = builder.header(name.as_str(), value);
    }
    let body = req.body.clone().unwrap_or_default();
    if req.body.is_some() || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        builder = builder.header(http::header::CONTENT_LENGTH, body.len());
    }
    let gzip = !has("Accept-Encoding") && !has("Range") && req.method != "HEAD";
    if gzip {
        builder = builder.header(http::header::ACCEPT_ENCODING, "gzip");
    }
    let request = builder
        .body(Full::new(body))
        .map_err(|e| Fault::Other(format!("net/http: invalid request: {e}")))?;
    Ok((request, gzip))
}

/// Go's `dialParallel`: the addresses of the first one's family tried in turn, and those
/// of the other family started 300 ms later (or at once if the first family fails
/// sooner); the first connection wins, and when both fail the first family's error is the
/// answer.
async fn dial_parallel(
    addrs: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
) -> Result<TcpStream, Fault> {
    let first_v4 = addrs[0].is_ipv4();
    let (primaries, fallbacks): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.into_iter().partition(|a| a.is_ipv4() == first_v4);
    if fallbacks.is_empty() {
        return dial_serial(primaries, deadline).await;
    }
    let primary_failed = tokio::sync::Notify::new();
    let primary = dial_serial(primaries, deadline);
    let fallback = async {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
            _ = primary_failed.notified() => {}
        }
        dial_serial(fallbacks, deadline).await
    };
    tokio::pin!(primary, fallback);
    let (mut primary_err, mut fallback_done) = (None, false);
    loop {
        tokio::select! {
            r = &mut primary, if primary_err.is_none() => match r {
                Ok(conn) => return Ok(conn),
                // The first family failed before the second began: begin it now.
                Err(e) => {
                    primary_err = Some(e);
                    primary_failed.notify_one();
                }
            },
            r = &mut fallback, if !fallback_done => match r {
                Ok(conn) => return Ok(conn),
                Err(_) => fallback_done = true,
            },
        }
        if fallback_done && let Some(err) = primary_err.take() {
            return Err(err);
        }
    }
}

/// Go's `dialSerial`: each address in turn, each given an equal share of the time left
/// but at least two seconds of it; the first error is the answer when none connects.
async fn dial_serial(
    addrs: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
) -> Result<TcpStream, Fault> {
    let mut first = None;
    let count = addrs.len();
    for (i, addr) in addrs.into_iter().enumerate() {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let timed_out = || Fault::Dial {
            text: format!("dial tcp {addr}: i/o timeout"),
            timeout: true,
        };
        if remaining.is_zero() {
            first.get_or_insert_with(timed_out);
            break;
        }
        let share = remaining / (count - i) as u32;
        let share = if share < Duration::from_secs(2) {
            remaining.min(Duration::from_secs(2))
        } else {
            share
        };
        let result = match tokio::time::timeout(share, connect_one(addr)).await {
            Ok(Ok(conn)) => return Ok(conn),
            Ok(Err(err)) => Fault::Dial {
                text: format!("dial tcp {addr}: {CONNECT_OP}: {}", reason(&err)),
                timeout: crate::fault::io_timeout(&err),
            },
            Err(_) => timed_out(),
        };
        first.get_or_insert(result);
    }
    Err(first.expect("an address was tried"))
}

/// One connection. To a loopback address on Windows, as Go's dialer does, the SYN isn't
/// sent again after a refusal, so a closed local port fails at once rather than in two
/// seconds.
async fn connect_one(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(windows)]
    if addr.ip().is_loopback() {
        no_syn_retransmissions(&socket);
    }
    socket.connect(addr).await
}

#[cfg(windows)]
fn no_syn_retransmissions(socket: &tokio::net::TcpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::WSAIoctl;
    // SIO_TCP_INITIAL_RTO: IOC_IN | IOC_VENDOR | 17.
    const SIO_TCP_INITIAL_RTO: u32 = 0x8000_0000 | 0x1800_0000 | 17;
    #[repr(C)]
    struct InitialRto {
        rtt: u16,
        max_syn_retransmissions: u8,
    }
    // TCP_INITIAL_RTO_UNSPECIFIED_RTT and TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS.
    let params = InitialRto {
        rtt: u16::MAX,
        max_syn_retransmissions: u8::MAX - 1,
    };
    let mut out = 0u32;
    // SAFETY: the socket is open, the input is the struct the ioctl reads, and there is no
    // output buffer or overlapped call. A failure only loses the speed-up, as in Go.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&raw const params).cast(),
            std::mem::size_of::<InitialRto>() as u32,
            std::ptr::null_mut(),
            0,
            &mut out,
            std::ptr::null_mut(),
            None,
        );
    }
}

/// Go's words for a lookup that failed.
fn lookup_reason(err: &std::io::Error) -> String {
    // WSAHOST_NOT_FOUND, WSANO_DATA, and getaddrinfo's EAI_NONAME, which std reports
    // without an OS code.
    match err.raw_os_error() {
        Some(11001 | 11004) => "no such host".to_string(),
        None if err.to_string().contains("not known")
            || err.to_string().contains("No such host") =>
        {
            "no such host".to_string()
        }
        _ => reason(err),
    }
}

/// A failed handshake: Go's words for a refused certificate, and an `OpError` for a
/// connection that broke under it.
fn tls_fault(err: &std::io::Error, addrs: &Addrs, host: &str) -> Fault {
    if let Some(tls) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        let text = match tls {
            rustls::Error::InvalidCertificate(cert) => {
                let why = match cert {
                    rustls::CertificateError::UnknownIssuer => {
                        "x509: certificate signed by unknown authority".to_string()
                    }
                    // Windows' verifier gives Go no detail, so its text ends at the colon.
                    rustls::CertificateError::Expired
                    | rustls::CertificateError::ExpiredContext { .. }
                    | rustls::CertificateError::NotValidYet
                    | rustls::CertificateError::NotValidYetContext { .. } => {
                        let detail = if cfg!(windows) { ": " } else { "" };
                        format!("x509: certificate has expired or is not yet valid{detail}")
                    }
                    rustls::CertificateError::NotValidForNameContext { presented, .. }
                        if !presented.is_empty() =>
                    {
                        format!(
                            "x509: certificate is valid for {}, not {host}",
                            presented.join(", ")
                        )
                    }
                    rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. } => {
                        format!("x509: certificate is not valid for {host}")
                    }
                    other => format!("x509: {other:?}"),
                };
                format!("tls: failed to verify certificate: {why}")
            }
            rustls::Error::AlertReceived(alert) => format!("remote error: tls: {alert:?}"),
            other => format!("tls: {other}"),
        };
        return Fault::Tls { text };
    }
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return Fault::Eof;
    }
    addrs.io_fault(READ_OP, err)
}

/// hyper's failure in Go's words. `in_body` is a failure part-way through an answer.
pub(crate) fn hyper_fault(err: &hyper::Error, addrs: &Addrs, in_body: bool) -> Fault {
    if let Some(io) =
        std::error::Error::source(err).and_then(|e| e.downcast_ref::<std::io::Error>())
    {
        if io.kind() == std::io::ErrorKind::UnexpectedEof {
            return if in_body {
                Fault::UnexpectedEof
            } else {
                Fault::Eof
            };
        }
        let op = READ_OP;
        return addrs.io_fault(op, io);
    }
    if err.is_incomplete_message() || err.is_canceled() || err.is_closed() {
        return if in_body {
            Fault::UnexpectedEof
        } else {
            Fault::Eof
        };
    }
    if err.is_parse() {
        return Fault::Other(format!("net/http: malformed HTTP response: {err}"));
    }
    Fault::Other(err.to_string())
}

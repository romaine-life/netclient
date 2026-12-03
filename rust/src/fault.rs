//! What went wrong with an attempt, in the words Go's net/http used for it, and whether
//! it is a network failure that may pass.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::Ended;
use crate::godur;

/// A body that received nothing for the client's idle limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StallError {
    /// The host the body came from, with its port when the URL gave one.
    pub host: String,
    /// The idle limit that passed.
    pub idle: Duration,
}

impl fmt::Display for StallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no data from {} for {}",
            self.host,
            godur::string(self.idle)
        )
    }
}

impl std::error::Error for StallError {}

/// A request that kept failing until the give-up budget passed without progress. A
/// caller with a retry loop of its own over netclient's `Backoff` (netfs's reads) makes one
/// with [`GaveUpError::new`], keeping its last failure as the source, as Go's `Err` is.
#[derive(Clone, Debug)]
pub struct GaveUpError {
    pub host: String,
    /// How long it was retried.
    pub tried: Duration,
    /// The last failure, in Go's words.
    pub last: String,
    // The last failure's kind, and the caller's own error when it made the give-up; boxed
    // so a give-up keeps a Result small.
    pub(crate) last_fault: Box<(Fault, Option<Arc<dyn std::error::Error + Send + Sync>>)>,
}

impl GaveUpError {
    /// A give-up on `host` after `tried`, whose last failure reads `last`. Its source is
    /// none until [`with_source`](GaveUpError::with_source) gives it one.
    pub fn new(host: impl Into<String>, tried: Duration, last: impl Into<String>) -> GaveUpError {
        let last = last.into();
        GaveUpError {
            host: host.into(),
            tried,
            last_fault: Box::new((Fault::Other(last.clone()), None)),
            last,
        }
    }

    /// The same give-up, holding `err`, its last failure, as the source a caller looks
    /// through (Go's `errors.As` through `Unwrap`).
    pub fn with_source(
        mut self,
        err: impl std::error::Error + Send + Sync + 'static,
    ) -> GaveUpError {
        self.last_fault.1 = Some(Arc::new(err));
        self
    }
}

/// Two give-ups are equal by what they say; the source isn't compared.
impl PartialEq for GaveUpError {
    fn eq(&self, other: &GaveUpError) -> bool {
        self.host == other.host
            && self.tried == other.tried
            && self.last == other.last
            && self.last_fault.0 == other.last_fault.0
    }
}

impl Eq for GaveUpError {}

impl fmt::Display for GaveUpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gave up on {} after {} of retrying a slow or failing link: {}",
            self.host,
            godur::string(godur::round(self.tried)),
            self.last
        )
    }
}

impl std::error::Error for GaveUpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.last_fault
            .1
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// One attempt's failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Connecting failed: refused, unreachable, reset, or the dial limit passed.
    Dial {
        text: String,
        timeout: bool,
    },
    /// The host's name didn't resolve.
    Lookup {
        text: String,
    },
    /// The TLS handshake outlasted the dial limit.
    TlsTimeout,
    /// The TLS handshake was refused: a certificate, a protocol alert.
    Tls {
        text: String,
    },
    /// The headers didn't come within the header limit.
    HeaderTimeout,
    /// The connection closed before an answer.
    Eof,
    /// The connection closed inside an answer.
    UnexpectedEof,
    /// A read or write on the connection failed.
    Io {
        text: String,
        timeout: bool,
    },
    Stall(StallError),
    GaveUp(GaveUpError),
    /// The caller's Cancel ended it: Go's context error, as it stands.
    Ended(Ended),
    /// Anything else: a malformed answer, a bad URL, a redirect refused.
    Other(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Dial { text, .. }
            | Fault::Lookup { text }
            | Fault::Tls { text }
            | Fault::Io { text, .. }
            | Fault::Other(text) => f.write_str(text),
            Fault::TlsTimeout => f.write_str("net/http: TLS handshake timeout"),
            Fault::HeaderTimeout => f.write_str("net/http: timeout awaiting response headers"),
            Fault::Eof => f.write_str("EOF"),
            Fault::UnexpectedEof => f.write_str("unexpected EOF"),
            Fault::Stall(stall) => stall.fmt(f),
            Fault::Ended(why) => why.fmt(f),
            Fault::GaveUp(gave_up) => gave_up.fmt(f),
        }
    }
}

impl Fault {
    /// Go's `transient`: a network failure that may pass. A refused certificate or a
    /// malformed answer won't.
    pub(crate) fn transient(&self) -> bool {
        match self {
            // Go checks the caller's context before it asks; nothing retries past it.
            Fault::Tls { .. } | Fault::Ended(_) => false,
            Fault::Other(text) => [
                "connection reset",
                "forcibly closed",
                "broken pipe",
                "TLS handshake timeout",
                "server closed idle connection",
                "use of closed network connection",
            ]
            .iter()
            .any(|s| text.contains(s)),
            Fault::GaveUp(gave_up) => gave_up.last_fault.0.transient(),
            _ => true,
        }
    }

    /// Go's `url.Error.Timeout`: the failure says it is a timeout.
    pub(crate) fn timeout(&self) -> bool {
        match self {
            Fault::Dial { timeout, .. } | Fault::Io { timeout, .. } => *timeout,
            Fault::TlsTimeout | Fault::HeaderTimeout => true,
            Fault::Ended(why) => why.is_timeout(),
            _ => false,
        }
    }

    /// Go's `shortError`: on one line, at most 160 bytes.
    pub(crate) fn short(&self) -> String {
        short(&self.to_string())
    }
}

pub(crate) fn short(text: &str) -> String {
    let s = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.len() > 160 {
        let mut end = 157;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        return format!("{}...", &s[..end]);
    }
    s
}

/// The system's reason for an error as Go words it: without Rust's "(os error N)", and on
/// Unix lowercased as Go's errno table has it.
pub(crate) fn reason(err: &std::io::Error) -> String {
    let text = err.to_string();
    let text = match err.raw_os_error() {
        Some(code) => text
            .strip_suffix(&format!(" (os error {code})"))
            .unwrap_or(&text)
            .to_string(),
        None => text,
    };
    if cfg!(windows) {
        return text;
    }
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => text,
    }
}

/// The syscall Go names in a failed read, write and connect.
#[cfg(windows)]
pub(crate) const READ_OP: &str = "wsarecv";
#[cfg(not(windows))]
pub(crate) const READ_OP: &str = "read";
#[cfg(windows)]
pub(crate) const WRITE_OP: &str = "wsasend";
#[cfg(not(windows))]
pub(crate) const WRITE_OP: &str = "write";
#[cfg(windows)]
pub(crate) const CONNECT_OP: &str = "connectex";
#[cfg(not(windows))]
pub(crate) const CONNECT_OP: &str = "connect";

/// Whether an I/O error is the connection being reset or dropped, which Go reports as
/// an `OpError` and retries.
pub(crate) fn io_timeout(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

/// Go's `strconv.Quote` for a URL: printable ASCII as it is with `"` and `\` escaped.
pub(crate) fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

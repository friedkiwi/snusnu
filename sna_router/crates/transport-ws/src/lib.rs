//! Authenticated WebSocket hop to the concentrator.
//!
//! This is a blocking transport with bounded waits. Every phase of a
//! connection attempt (DNS excepted, see [`PendingConnect`]), every write and
//! the idle period between received frames has a deadline, so a silent or
//! stalled concentrator produces an error instead of blocking its caller.
//! A router with local packet ports should connect through
//! [`PendingConnect`] so local links stay serviced while the hub connects.

// tungstenite's accept_hdr callback fixes a large HTTP response as its Err
// type; callers cannot change that upstream callback signature.
#![allow(clippy::result_large_err)]

use prost::Message as ProstMessage;
use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::HandshakeError;
use tungstenite::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use tungstenite::http::HeaderName;
use tungstenite::http::HeaderValue;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Message, WebSocket};
use url::Url;

pub mod wire {
    include!(concat!(env!("OUT_DIR"), "/snusnu.control.v1.rs"));
}

pub const SUBPROTOCOL: &str = "snusnu.v1";
pub const SUBPROTOCOL_V2: &str = "snusnu.v2";
pub const MAX_V1_MESSAGE_BYTES: usize = 64 * 1024;
/// Largest `sna_information` or reduced session unit carried by one circuit
/// event. Local adapters still enforce their own link maximum.
pub const MAX_INFORMATION_BYTES: usize = 16 * 1024;
/// Deadline for TCP connect, TLS, the HTTP upgrade and RouterWelcome together.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// A single blocked socket write longer than this ends the connection.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Matches the concentrator's own Ping period.
pub const PING_INTERVAL: Duration = Duration::from_secs(5);
/// Matches the concentrator's read deadline: three missed Ping periods.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on frames queued inside tungstenite but not yet written.
const MAX_WRITE_BUFFER_BYTES: usize = 1 << 20;
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
#[cfg(target_os = "linux")]
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const TRANSPORT_CLOSED: &str = "server closed connection";
const TRANSPORT_UNUSABLE: &str = "connection is no longer usable after a transport failure";
const SOFTWARE_NAME_HEADER: HeaderName = HeaderName::from_static("x-snusnu-software-name");
const SOFTWARE_VERSION_HEADER: HeaderName = HeaderName::from_static("x-snusnu-software-version");

/// How a caller should treat a failed connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryClass {
    /// Network loss, timeouts, restarts: reconnect with ordinary backoff.
    Transient,
    /// The concentrator refused this router (credentials, TLS validation,
    /// protocol mismatch, administrative close): retry only after a long
    /// backoff, since an operator must change something first.
    Rejected,
    /// Local configuration can never succeed.
    Fatal,
}

#[derive(Debug)]
pub enum Error {
    InvalidUrl,
    InsecureRemoteUrl,
    InvalidBearer,
    InvalidSoftwareIdentity,
    Handshake(&'static str),
    Protocol(&'static str),
    MessageTooLarge,
    /// A connect, handshake, write or liveness deadline expired.
    Timeout(&'static str),
    /// The TLS handshake failed, normally because certificate validation
    /// rejected the server.
    Tls(String),
    /// The server sent a WebSocket Close frame with a status code.
    Closed {
        code: u16,
        reason: String,
    },
    WebSocket(tungstenite::Error),
    Decode(prost::DecodeError),
    /// A defect in this router, such as a panic in the connection worker.
    Internal(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => write!(f, "invalid router WebSocket URL"),
            Self::InsecureRemoteUrl => write!(f, "remote router WebSocket must use wss"),
            Self::InvalidBearer => write!(f, "invalid router bearer credential"),
            Self::InvalidSoftwareIdentity => write!(f, "invalid client software identity"),
            Self::Handshake(reason) => write!(f, "WebSocket handshake: {reason}"),
            Self::Protocol(reason) => write!(f, "router protocol: {reason}"),
            Self::MessageTooLarge => write!(f, "router WebSocket message exceeds limit"),
            Self::Timeout(phase) => write!(f, "timed out: {phase}"),
            Self::Tls(reason) => write!(f, "TLS handshake failed: {reason}"),
            Self::Closed { code, reason } if reason.is_empty() => {
                write!(f, "server closed connection with code {code}")
            }
            Self::Closed { code, reason } => {
                write!(f, "server closed connection with code {code}: {reason}")
            }
            Self::WebSocket(error) => write!(f, "WebSocket: {error}"),
            Self::Decode(error) => write!(f, "protobuf: {error}"),
            Self::Internal(reason) => write!(f, "internal router error: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// Close codes the concentrator uses for administrative decisions.
///
/// Assumption (documented in docs/websocket-protocol.md): every private-use
/// code 4000-4999 and 1008 (policy violation) means the server deliberately
/// refused this router, for example because its credential was revoked or it
/// was paused. Transient server conditions use the standard 1001, 1002,
/// 1011, 1012 or 1013 codes instead.
pub fn close_code_is_administrative(code: u16) -> bool {
    code == 1008 || (4000..=4999).contains(&code)
}

impl Error {
    /// Whether a fresh connection may succeed without changing local
    /// configuration. A missing handler (404) may become available while the
    /// concentrator is deployed; rejected credentials must fail promptly.
    pub fn is_retryable(&self) -> bool {
        self.retry_class() == RetryClass::Transient
    }

    pub fn retry_class(&self) -> RetryClass {
        match self {
            Self::InvalidUrl
            | Self::InsecureRemoteUrl
            | Self::InvalidBearer
            | Self::InvalidSoftwareIdentity => RetryClass::Fatal,
            Self::WebSocket(tungstenite::Error::Http(response)) => {
                if matches!(response.status().as_u16(), 400 | 401 | 403 | 426) {
                    RetryClass::Rejected
                } else {
                    RetryClass::Transient
                }
            }
            Self::WebSocket(tungstenite::Error::Tls(_)) | Self::Tls(_) => RetryClass::Rejected,
            Self::WebSocket(
                tungstenite::Error::ConnectionClosed
                | tungstenite::Error::AlreadyClosed
                | tungstenite::Error::Io(_)
                | tungstenite::Error::WriteBufferFull(_),
            ) => RetryClass::Transient,
            Self::WebSocket(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            )) => RetryClass::Transient,
            Self::Protocol(TRANSPORT_CLOSED | TRANSPORT_UNUSABLE) | Self::Timeout(_) => {
                RetryClass::Transient
            }
            Self::Closed { code, .. } if close_code_is_administrative(*code) => {
                RetryClass::Rejected
            }
            Self::Closed { .. } | Self::Internal(_) => RetryClass::Transient,
            Self::Handshake(_)
            | Self::Protocol(_)
            | Self::MessageTooLarge
            | Self::Decode(_)
            | Self::WebSocket(_) => RetryClass::Rejected,
        }
    }
}

impl From<tungstenite::Error> for Error {
    fn from(value: tungstenite::Error) -> Self {
        Self::WebSocket(value)
    }
}

impl From<prost::DecodeError> for Error {
    fn from(value: prost::DecodeError) -> Self {
        Self::Decode(value)
    }
}

/// Deadlines for one connection. The defaults match the concentrator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timeouts {
    pub handshake: Duration,
    pub write: Duration,
    pub ping_interval: Duration,
    pub idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: HANDSHAKE_TIMEOUT,
            write: WRITE_TIMEOUT,
            ping_interval: PING_INTERVAL,
            idle: IDLE_TIMEOUT,
        }
    }
}

/// Everything except the URL and bearer needed to open a connection.
#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub subprotocol: &'static str,
    pub identity: Option<(String, String)>,
    pub timeouts: Timeouts,
}

impl ConnectOptions {
    pub fn v1() -> Self {
        Self {
            subprotocol: SUBPROTOCOL,
            identity: None,
            timeouts: Timeouts::default(),
        }
    }

    pub fn v2() -> Self {
        Self {
            subprotocol: SUBPROTOCOL_V2,
            ..Self::v1()
        }
    }

    pub fn with_identity(mut self, name: &str, version: &str) -> Self {
        self.identity = Some((name.to_owned(), version.to_owned()));
        self
    }
}

pub type Connected = (WsClient, wire::RouterWelcome);

/// A connection attempt running on its own thread. The owning loop polls
/// [`PendingConnect::try_take`] and keeps servicing local links meanwhile.
/// DNS resolution has no portable deadline; it is the only phase that can
/// exceed [`Timeouts::handshake`], and it only delays this worker thread.
pub struct PendingConnect {
    result: mpsc::Receiver<Result<Connected, Error>>,
}

impl PendingConnect {
    pub fn spawn(url: &str, bearer: &str, options: ConnectOptions) -> Self {
        let (sender, result) = mpsc::sync_channel(1);
        let url = url.to_owned();
        let bearer = bearer.to_owned();
        let spawned = thread::Builder::new()
            .name("snusnu-ws-connect".to_owned())
            .spawn({
                let sender = sender.clone();
                move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        WsClient::connect_with_options(&url, &bearer, &options)
                    }))
                    .unwrap_or_else(|panic| Err(Error::Internal(panic_message(&*panic))));
                    let _ = sender.send(result);
                }
            });
        if let Err(error) = spawned {
            let _ = sender.send(Err(Error::WebSocket(tungstenite::Error::Io(error))));
        }
        Self { result }
    }

    /// `None` while the attempt is still running.
    pub fn try_take(&mut self) -> Option<Result<Connected, Error>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(Error::Internal(
                "connection worker ended without a result".to_owned(),
            ))),
        }
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    let detail = panic
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_owned());
    format!("connection worker panicked: {detail}")
}

/// TLS client configuration for `wss://`: the ring provider, safe default
/// protocol versions and the platform's trusted roots (which honour
/// `SSL_CERT_FILE` and `SSL_CERT_DIR`). Built once per process.
fn tls_connector() -> Result<Connector, Error> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            let (added, _ignored) = roots.add_parsable_certificates(native.certs);
            if added == 0 {
                let detail = native
                    .errors
                    .first()
                    .map(|error| format!(": {error}"))
                    .unwrap_or_default();
                return Err(format!("no trusted root certificates found{detail}"));
            }
            // rustls 0.23.48 deprecates the ring provider for lacking
            // post-quantum key exchange. ring stays: aws-lc-rs would add a
            // C toolchain to every release target, and the classical
            // exchange is what the concentrator offers today.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map(|builder| {
                    Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
                })
                .map_err(|error| error.to_string())
        })
        .clone()
        .map(Connector::Rustls)
        .map_err(Error::Tls)
}

/// Shuts the socket down when the handshake deadline passes, so even a peer
/// that trickles bytes cannot stretch the handshake past its deadline.
struct Watchdog {
    cancel: Option<mpsc::Sender<()>>,
    fired: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Watchdog {
    fn arm(stream: &TcpStream, deadline: Instant) -> std::io::Result<Self> {
        let guard = stream.try_clone()?;
        let fired = Arc::new(AtomicBool::new(false));
        let (cancel, cancelled) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("snusnu-ws-deadline".to_owned())
            .spawn({
                let fired = fired.clone();
                move || {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    if let Err(mpsc::RecvTimeoutError::Timeout) = cancelled.recv_timeout(wait) {
                        fired.store(true, Ordering::SeqCst);
                        let _ = guard.shutdown(Shutdown::Both);
                    }
                }
            })?;
        Ok(Self {
            cancel: Some(cancel),
            fired,
            thread: Some(thread),
        })
    }

    fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    /// Stop the timer. Returns false if it had already fired.
    fn disarm(mut self) -> bool {
        self.stop();
        !self.fired()
    }

    fn stop(&mut self) {
        self.cancel.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::Timeout("WebSocket connection handshake"))
    } else {
        Ok(left)
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn io(error: std::io::Error) -> Error {
    Error::WebSocket(tungstenite::Error::Io(error))
}

fn resolve(url: &Url) -> Result<Vec<SocketAddr>, Error> {
    let port = url.port_or_known_default().ok_or(Error::InvalidUrl)?;
    let addresses = match url.host().ok_or(Error::InvalidUrl)? {
        url::Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        url::Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        url::Host::Domain(name) => (name, port).to_socket_addrs().map_err(io)?.collect(),
    };
    if addresses.is_empty() {
        return Err(io(std::io::Error::new(
            ErrorKind::NotFound,
            "concentrator host has no address",
        )));
    }
    Ok(addresses)
}

fn connect_tcp(addresses: &[SocketAddr], deadline: Instant) -> Result<TcpStream, Error> {
    let mut last = None;
    for address in addresses {
        let wait = remaining(deadline)?;
        match TcpStream::connect_timeout(address, wait) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    match last {
        Some(error) if is_timeout(&error) => Err(Error::Timeout("TCP connect")),
        Some(error) => Err(io(error)),
        None => Err(Error::InvalidUrl),
    }
}

fn enable_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE);
    #[cfg(target_os = "linux")]
    let keepalive = keepalive.with_interval(TCP_KEEPALIVE_INTERVAL);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

pub struct WsClient {
    socket: WebSocket<MaybeTlsStream<TcpStream>>,
    max_message_bytes: usize,
    subprotocol: &'static str,
    timeouts: Timeouts,
    last_received: Instant,
    last_ping: Instant,
    /// A write timed out or failed part way, so the stream framing is
    /// unknown, or the connection itself failed or closed: it is not used
    /// again.
    broken: bool,
}

impl WsClient {
    /// The resolved TCP peer, useful for logging the actual upstream IP.
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match self.socket.get_ref() {
            MaybeTlsStream::Plain(stream) => stream.peer_addr(),
            MaybeTlsStream::Rustls(stream) => stream.sock.peer_addr(),
            #[allow(unreachable_patterns)]
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unknown WebSocket stream type",
            )),
        }
    }

    /// Connect using an HTTP Authorization header when a bearer is supplied.
    /// A plaintext `ws` URL is accepted only for loopback development servers.
    pub fn connect(url: &str, bearer: &str) -> Result<Connected, Error> {
        Self::connect_with_options(url, bearer, &ConnectOptions::v1())
    }

    /// Connect with source-LU authenticated circuit opens. Both circuit ends
    /// must select v2 before the server will relay an LU gateway open.
    pub fn connect_v2(url: &str, bearer: &str) -> Result<Connected, Error> {
        Self::connect_with_options(url, bearer, &ConnectOptions::v2())
    }

    /// Report a client's own software identity, without claiming to be the
    /// bundled router. Third-party clients can use any distinct name.
    pub fn connect_with_identity(
        url: &str,
        bearer: &str,
        name: &str,
        version: &str,
    ) -> Result<Connected, Error> {
        Self::connect_with_options(
            url,
            bearer,
            &ConnectOptions::v1().with_identity(name, version),
        )
    }

    pub fn connect_v2_with_identity(
        url: &str,
        bearer: &str,
        name: &str,
        version: &str,
    ) -> Result<Connected, Error> {
        Self::connect_with_options(
            url,
            bearer,
            &ConnectOptions::v2().with_identity(name, version),
        )
    }

    pub fn subprotocol(&self) -> &'static str {
        self.subprotocol
    }

    /// Resolve, connect, upgrade and wait for RouterWelcome. Everything after
    /// DNS shares one `options.timeouts.handshake` deadline. HTTP redirects
    /// are not followed, so the bearer is only ever sent to the configured
    /// host.
    pub fn connect_with_options(
        url: &str,
        bearer: &str,
        options: &ConnectOptions,
    ) -> Result<Connected, Error> {
        let subprotocol = options.subprotocol;
        validate_url(url)?;
        let parsed = Url::parse(url).map_err(|_| Error::InvalidUrl)?;
        let tls = parsed.scheme() == "wss";
        let mut request = url.into_client_request().map_err(|_| Error::InvalidUrl)?;
        if !bearer.is_empty() {
            let auth = HeaderValue::from_str(&format!("Bearer {bearer}"))
                .map_err(|_| Error::InvalidBearer)?;
            request.headers_mut().insert(AUTHORIZATION, auth);
        }
        request.headers_mut().insert(
            SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(subprotocol),
        );
        if let Some((name, version)) = &options.identity {
            let name = HeaderValue::from_str(name).map_err(|_| Error::InvalidSoftwareIdentity)?;
            let version =
                HeaderValue::from_str(version).map_err(|_| Error::InvalidSoftwareIdentity)?;
            request.headers_mut().insert(SOFTWARE_NAME_HEADER, name);
            request
                .headers_mut()
                .insert(SOFTWARE_VERSION_HEADER, version);
        }
        let addresses = resolve(&parsed)?;
        let deadline = Instant::now() + options.timeouts.handshake;
        let stream = connect_tcp(&addresses, deadline)?;
        stream.set_nodelay(true).map_err(io)?;
        enable_keepalive(&stream).map_err(io)?;
        let watchdog = Watchdog::arm(&stream, deadline).map_err(io)?;
        let wait = remaining(deadline)?;
        stream.set_read_timeout(Some(wait)).map_err(io)?;
        stream.set_write_timeout(Some(wait)).map_err(io)?;
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(MAX_V1_MESSAGE_BYTES);
        config.max_frame_size = Some(MAX_V1_MESSAGE_BYTES);
        config.max_write_buffer_size = MAX_WRITE_BUFFER_BYTES;
        let connector = if tls {
            Some(tls_connector()?)
        } else {
            Some(Connector::Plain)
        };
        let (socket, response) =
            match tungstenite::client_tls_with_config(request, stream, Some(config), connector) {
                Ok(connected) => connected,
                Err(HandshakeError::Interrupted(_)) => {
                    return Err(Error::Timeout("WebSocket upgrade"))
                }
                Err(HandshakeError::Failure(_)) if watchdog.fired() => {
                    return Err(Error::Timeout("WebSocket connection handshake"))
                }
                Err(HandshakeError::Failure(tungstenite::Error::Io(error)))
                    if is_timeout(&error) =>
                {
                    return Err(Error::Timeout("WebSocket upgrade"))
                }
                Err(HandshakeError::Failure(tungstenite::Error::Io(error)))
                    if tls && error.kind() == ErrorKind::InvalidData =>
                {
                    return Err(Error::Tls(error.to_string()))
                }
                Err(HandshakeError::Failure(error)) => return Err(error.into()),
            };
        if response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            != Some(subprotocol)
        {
            return Err(Error::Handshake(
                "server selected a different snusnu subprotocol",
            ));
        }
        let now = Instant::now();
        let mut client = Self {
            socket,
            max_message_bytes: MAX_V1_MESSAGE_BYTES,
            subprotocol,
            timeouts: options.timeouts,
            last_received: now,
            last_ping: now,
            broken: false,
        };
        // The watchdog bounds the whole wait even if Pings keep arriving.
        let wait = remaining(deadline)?;
        client
            .tcp_stream()
            .set_read_timeout(Some(wait))
            .map_err(io)?;
        let first = match client.recv() {
            Ok(envelope) => envelope,
            Err(_) if watchdog.fired() => return Err(Error::Timeout("waiting for RouterWelcome")),
            Err(Error::WebSocket(tungstenite::Error::Io(error))) if is_timeout(&error) => {
                return Err(Error::Timeout("waiting for RouterWelcome"))
            }
            Err(error) => return Err(error),
        };
        let welcome = match first.body {
            Some(wire::ws_envelope::Body::Welcome(welcome)) => welcome,
            _ => return Err(Error::Protocol("first message is not RouterWelcome")),
        };
        if !watchdog.disarm() {
            return Err(Error::Timeout("WebSocket connection handshake"));
        }
        validate_welcome(&welcome)?;
        let write_timeout = options.timeouts.write.max(Duration::from_millis(1));
        let stream = client.tcp_stream();
        stream.set_read_timeout(None).map_err(io)?;
        stream.set_write_timeout(Some(write_timeout)).map_err(io)?;
        client.max_message_bytes = welcome.max_message_bytes as usize;
        client.socket.set_config(|config| {
            config.max_message_size = Some(welcome.max_message_bytes as usize);
            config.max_frame_size = Some(welcome.max_message_bytes as usize);
        });
        Ok((client, welcome))
    }

    /// False once the connection failed or closed (`broken`): every later
    /// send or receive fails, and a caller can tell a lost connection from
    /// its own error.
    pub fn is_usable(&self) -> bool {
        !self.broken
    }

    fn check_usable(&self) -> Result<(), Error> {
        if self.broken {
            Err(Error::Protocol(TRANSPORT_UNUSABLE))
        } else {
            Ok(())
        }
    }

    /// Map a socket write failure. A blocked or failed write leaves an
    /// unknown part of a frame on the wire, so the connection is retired.
    fn write_failed(&mut self, error: tungstenite::Error) -> Error {
        self.broken = true;
        match error {
            tungstenite::Error::Io(error) if is_timeout(&error) => {
                Error::Timeout("WebSocket write")
            }
            error => error.into(),
        }
    }

    pub fn send(&mut self, envelope: wire::WsEnvelope) -> Result<(), Error> {
        self.check_usable()?;
        if envelope.body.is_none() {
            return Err(Error::Protocol("empty envelope"));
        }
        let payload = envelope.encode_to_vec();
        if payload.len() > self.max_message_bytes {
            return Err(Error::MessageTooLarge);
        }
        self.socket
            .send(Message::Binary(payload.into()))
            .map_err(|error| self.write_failed(error))
    }

    /// Send a WebSocket Ping when the interval has passed.
    fn maybe_ping(&mut self) -> Result<(), Error> {
        if self.last_ping.elapsed() < self.timeouts.ping_interval {
            return Ok(());
        }
        self.last_ping = Instant::now();
        self.socket
            .send(Message::Ping(Vec::new().into()))
            .map_err(|error| self.write_failed(error))
    }

    /// Wait for the next envelope. An envelope whose body this build does not
    /// know is returned with `body: None` so callers can ignore it; protobuf
    /// skips unknown fields, which keeps later protocol additions harmless.
    pub fn recv(&mut self) -> Result<wire::WsEnvelope, Error> {
        self.check_usable()?;
        loop {
            let message = match self.socket.read() {
                Ok(message) => message,
                // A read timeout leaves the stream as it was
                // (`recv_timeout`); any other failure ends the connection.
                Err(tungstenite::Error::Io(error)) if is_timeout(&error) => return Err(io(error)),
                Err(error) => {
                    self.broken = true;
                    return Err(error.into());
                }
            };
            self.last_received = Instant::now();
            match message {
                Message::Binary(payload) => {
                    if payload.len() > self.max_message_bytes {
                        return Err(Error::MessageTooLarge);
                    }
                    return Ok(wire::WsEnvelope::decode(payload)?);
                }
                Message::Ping(_) | Message::Pong(_) => {
                    // Tungstenite queues Pong automatically; flush it promptly.
                    self.socket
                        .flush()
                        .map_err(|error| self.write_failed(error))?;
                }
                Message::Close(Some(frame)) => {
                    self.broken = true;
                    return Err(Error::Closed {
                        code: frame.code.into(),
                        reason: frame.reason.as_str().chars().take(123).collect(),
                    });
                }
                Message::Close(None) => {
                    self.broken = true;
                    return Err(Error::Protocol(TRANSPORT_CLOSED));
                }
                Message::Text(_) => return Err(Error::Protocol("text message is not allowed")),
                Message::Frame(_) => return Err(Error::Protocol("unexpected raw WebSocket frame")),
            }
        }
    }

    /// Wait for one application envelope, returning `None` on an idle timeout.
    /// A partial WebSocket frame remains buffered for the next call. This also
    /// drives liveness: it sends a Ping every `ping_interval` and fails with
    /// [`Error::Timeout`] once nothing at all has arrived for `idle`.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<wire::WsEnvelope>, Error> {
        self.check_usable()?;
        self.maybe_ping()?;
        self.tcp_stream()
            .set_read_timeout(Some(timeout.max(Duration::from_micros(1))))
            .map_err(io)?;
        let result = self.recv();
        self.tcp_stream().set_read_timeout(None).map_err(io)?;
        match result {
            Ok(envelope) => Ok(Some(envelope)),
            Err(Error::WebSocket(tungstenite::Error::Io(error))) if is_timeout(&error) => {
                if self.last_received.elapsed() >= self.timeouts.idle {
                    self.broken = true;
                    Err(Error::Timeout("no traffic from concentrator"))
                } else {
                    Ok(None)
                }
            }
            Err(error) => Err(error),
        }
    }

    fn tcp_stream(&mut self) -> &mut TcpStream {
        match self.socket.get_mut() {
            MaybeTlsStream::Plain(stream) => stream,
            MaybeTlsStream::Rustls(stream) => &mut stream.sock,
            _ => unreachable!("only plain and rustls streams are enabled"),
        }
    }

    pub fn close(&mut self) -> Result<(), Error> {
        self.socket.close(None)?;
        Ok(())
    }
}

pub fn validate_welcome(welcome: &wire::RouterWelcome) -> Result<(), Error> {
    if welcome.router_id.len() != 16 || welcome.connection_epoch.len() != 16 {
        return Err(Error::Protocol("welcome UUID or epoch is not 16 bytes"));
    }
    if !(1..=80).contains(&welcome.display_name.chars().count()) {
        return Err(Error::Protocol("invalid router display name"));
    }
    let netid = welcome.allowed_netid.as_bytes();
    if netid.is_empty()
        || netid.len() > 8
        || !matches!(netid[0], b'A'..=b'Z' | b'@' | b'#' | b'$')
        || !netid
            .iter()
            .all(|value| matches!(value, b'A'..=b'Z' | b'0'..=b'9' | b'@' | b'#' | b'$'))
    {
        return Err(Error::Protocol("invalid allowed NETID"));
    }
    if welcome.max_message_bytes == 0
        || welcome.max_message_bytes as usize > MAX_V1_MESSAGE_BYTES
        || welcome.max_circuits == 0
    {
        return Err(Error::Protocol("invalid server limits"));
    }
    Ok(())
}

fn validate_url(raw: &str) -> Result<(), Error> {
    let url = Url::parse(raw).map_err(|_| Error::InvalidUrl)?;
    if url.username() != "" || url.password().is_some() || url.fragment().is_some() {
        return Err(Error::InvalidUrl);
    }
    match url.scheme() {
        "wss" => Ok(()),
        "ws" if matches!(url.host_str(), Some("localhost")) => Ok(()),
        "ws" if url
            .host_str()
            .and_then(|host| host.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback()) =>
        {
            Ok(())
        }
        "ws" => Err(Error::InsecureRemoteUrl),
        _ => Err(Error::InvalidUrl),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tls_client_config_names_a_crypto_provider() {
        // rustls has no process-default provider in this build; the client
        // must not rely on one (it panicked before any wss handshake).
        assert!(matches!(
            super::tls_connector(),
            Ok(tungstenite::Connector::Rustls(_))
        ));
    }

    #[test]
    fn wss_attempt_against_a_non_tls_peer_fails_without_panicking() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = std::io::Write::write_all(&mut stream, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        let mut pending = super::PendingConnect::spawn(
            &format!("wss://127.0.0.1:{port}/router/v1/ws"),
            "token",
            super::ConnectOptions::v2(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let result = loop {
            if let Some(result) = pending.try_take() {
                break result;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "wss attempt did not finish"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        peer.join().unwrap();
        // The attempt must reach the TLS handshake and fail there.
        match result {
            Err(super::Error::Tls(_) | super::Error::WebSocket(_)) => {}
            Err(other) => panic!("expected a TLS failure, got: {other}"),
            Ok(_) => panic!("a plain-text peer must not complete a wss handshake"),
        }
    }

    #[test]
    fn worker_panics_are_reported_as_internal_and_retried() {
        let error = super::Error::Internal(super::panic_message(&"boom"));
        assert_eq!(error.retry_class(), super::RetryClass::Transient);
        assert!(error
            .to_string()
            .contains("connection worker panicked: boom"));
    }

    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn rejects_remote_plaintext_and_url_credentials() {
        assert!(matches!(
            validate_url("ws://example.com/router/v1/ws"),
            Err(Error::InsecureRemoteUrl)
        ));
        assert!(validate_url("ws://127.0.0.1/router/v1/ws").is_ok());
        assert!(validate_url("wss://example.com/router/v1/ws").is_ok());
        assert!(matches!(
            validate_url("wss://secret@example.com/router/v1/ws"),
            Err(Error::InvalidUrl)
        ));
    }

    #[test]
    fn validates_server_owned_identity_and_limits() {
        let mut welcome = wire::RouterWelcome {
            router_id: vec![1; 16],
            connection_epoch: vec![2; 16],
            max_message_bytes: MAX_V1_MESSAGE_BYTES as u32,
            max_circuits: 100,
            display_name: "Lab router".into(),
            allowed_netid: "SOLNET".into(),
            max_information_bytes: 16384,
            max_circuit_window_bytes: 262144,
            software_update_available: None,
        };
        assert!(validate_welcome(&welcome).is_ok());
        welcome.allowed_netid = "1BAD".into();
        assert!(matches!(
            validate_welcome(&welcome),
            Err(Error::Protocol(_))
        ));
        welcome.allowed_netid = "SOLNET".into();
        welcome.connection_epoch.pop();
        assert!(matches!(
            validate_welcome(&welcome),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn envelope_is_one_protobuf_websocket_message() {
        let envelope = wire::WsEnvelope {
            body: Some(wire::ws_envelope::Body::PublishRoutes(
                wire::RouteSnapshot {
                    epoch: vec![1; 16],
                    revision: 1,
                    routes: vec![],
                },
            )),
        };
        assert_eq!(
            wire::WsEnvelope::decode(envelope.encode_to_vec().as_slice()).unwrap(),
            envelope
        );
    }

    #[test]
    fn handshake_sends_bearer_and_subprotocol_then_receives_welcome() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept_hdr(
                tcp,
                |request: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    assert_eq!(request.headers()[AUTHORIZATION], "Bearer test-token");
                    assert_eq!(request.headers()[SEC_WEBSOCKET_PROTOCOL], SUBPROTOCOL);
                    assert_eq!(request.headers()[SOFTWARE_NAME_HEADER], "sna_router");
                    assert_eq!(request.headers()[SOFTWARE_VERSION_HEADER], "0.0.1");
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                },
            )
            .unwrap();
            let welcome = wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
                    router_id: vec![7; 16],
                    connection_epoch: vec![8; 16],
                    max_message_bytes: 1024,
                    max_circuits: 16,
                    display_name: "Test router".into(),
                    allowed_netid: "SOLNET".into(),
                    max_information_bytes: 16384,
                    max_circuit_window_bytes: 262144,
                    software_update_available: Some(wire::SoftwareUpdateAvailable {
                        latest_version: "0.1.0".into(),
                    }),
                })),
            };
            socket
                .send(Message::Binary(welcome.encode_to_vec().into()))
                .unwrap();
            let received = socket.read().unwrap();
            let Message::Binary(payload) = received else {
                panic!("expected binary route snapshot");
            };
            let envelope = wire::WsEnvelope::decode(payload).unwrap();
            assert!(matches!(
                envelope.body,
                Some(wire::ws_envelope::Body::PublishRoutes(_))
            ));
        });
        let url = format!("ws://{address}/router/v1/ws");
        let (mut client, welcome) =
            WsClient::connect_with_identity(&url, "test-token", "sna_router", "0.0.1").unwrap();
        assert_eq!(client.peer_addr().unwrap(), address);
        assert_eq!(welcome.router_id, vec![7; 16]);
        assert_eq!(
            welcome.software_update_available.unwrap().latest_version,
            "0.1.0"
        );
        client
            .send(wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::PublishRoutes(
                    wire::RouteSnapshot {
                        epoch: welcome.connection_epoch,
                        revision: 1,
                        routes: vec![],
                    },
                )),
            })
            .unwrap();
        server.join().unwrap();
    }

    #[test]
    fn empty_bearer_omits_authorization_header() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept_hdr(
                tcp,
                |request: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    assert!(!request.headers().contains_key(AUTHORIZATION));
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                },
            )
            .unwrap();
            let welcome = wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
                    router_id: vec![7; 16],
                    connection_epoch: vec![8; 16],
                    max_message_bytes: 1024,
                    max_circuits: 16,
                    display_name: "Unauthenticated test router".into(),
                    allowed_netid: "SOLNET".into(),
                    max_information_bytes: 16384,
                    max_circuit_window_bytes: 262144,
                    software_update_available: None,
                })),
            };
            socket
                .send(Message::Binary(welcome.encode_to_vec().into()))
                .unwrap();
        });
        let url = format!("ws://{address}/router/v1/ws");
        let (_, welcome) = WsClient::connect(&url, "").unwrap();
        assert_eq!(welcome.display_name, "Unauthenticated test router");
        server.join().unwrap();
    }

    /// A stopping router closes the connection without waiting for the
    /// concentrator's close frame: a concentrator that never answers does
    /// not hold the stop.
    #[test]
    fn close_does_not_wait_for_the_server_close_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, released) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept_hdr(
                tcp,
                |_: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                },
            )
            .unwrap();
            let welcome = wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
                    router_id: vec![7; 16],
                    connection_epoch: vec![8; 16],
                    max_message_bytes: 1024,
                    max_circuits: 16,
                    display_name: "Silent concentrator".into(),
                    allowed_netid: "SOLNET".into(),
                    max_information_bytes: 16384,
                    max_circuit_window_bytes: 262144,
                    software_update_available: None,
                })),
            };
            socket
                .send(Message::Binary(welcome.encode_to_vec().into()))
                .unwrap();
            // Never read the close frame, never answer it.
            let _ = released.recv();
        });
        let url = format!("ws://{address}/router/v1/ws");
        let (mut client, _) = WsClient::connect(&url, "").unwrap();
        let started = Instant::now();
        client.close().unwrap();
        drop(client);
        assert!(started.elapsed() < Duration::from_secs(1));
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn v2_handshake_requires_explicit_v2_selection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tungstenite::accept_hdr(
                tcp,
                |request: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    assert_eq!(request.headers()[SEC_WEBSOCKET_PROTOCOL], SUBPROTOCOL_V2);
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                },
            )
            .unwrap();
        });
        let url = format!("ws://{address}/router/v1/ws");
        assert!(WsClient::connect_v2(&url, "test-token").is_err());
        server.join().unwrap();
    }

    #[test]
    fn timed_receive_returns_none_then_reads_next_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept_hdr(
                tcp,
                |_: &tungstenite::handshake::server::Request,
                 mut response: tungstenite::handshake::server::Response| {
                    response.headers_mut().insert(
                        SEC_WEBSOCKET_PROTOCOL,
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(response)
                },
            )
            .unwrap();
            let welcome = wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
                    router_id: vec![7; 16],
                    connection_epoch: vec![8; 16],
                    max_message_bytes: 1024,
                    max_circuits: 16,
                    display_name: "Test router".into(),
                    allowed_netid: "SOLNET".into(),
                    max_information_bytes: 16384,
                    max_circuit_window_bytes: 262144,
                    software_update_available: None,
                })),
            };
            socket
                .send(Message::Binary(welcome.encode_to_vec().into()))
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let update = wire::WsEnvelope {
                body: Some(wire::ws_envelope::Body::IdentityUpdate(
                    wire::RouterIdentityUpdate {
                        display_name: "Renamed router".into(),
                    },
                )),
            };
            socket
                .send(Message::Binary(update.encode_to_vec().into()))
                .unwrap();
        });
        let url = format!("ws://{address}/router/v1/ws");
        let (mut client, _) = WsClient::connect(&url, "test-token").unwrap();
        assert!(client
            .recv_timeout(Duration::from_millis(10))
            .unwrap()
            .is_none());
        let received = client
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        assert!(matches!(
            received.body,
            Some(wire::ws_envelope::Body::IdentityUpdate(_))
        ));
        server.join().unwrap();
    }

    #[test]
    fn retry_policy_distinguishes_credentials_from_pending_deployment() {
        let rejection = |status| {
            Error::WebSocket(tungstenite::Error::Http(Box::new(
                tungstenite::http::Response::builder()
                    .status(status)
                    .body(None)
                    .unwrap(),
            )))
        };
        assert!(!rejection(401).is_retryable());
        assert!(!rejection(403).is_retryable());
        assert!(rejection(404).is_retryable());
        assert!(rejection(503).is_retryable());
    }

    fn accept_v1(listener: &TcpListener) -> WebSocket<TcpStream> {
        let (tcp, _) = listener.accept().unwrap();
        tungstenite::accept_hdr(
            tcp,
            |_: &tungstenite::handshake::server::Request,
             mut response: tungstenite::handshake::server::Response| {
                response.headers_mut().insert(
                    SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static(SUBPROTOCOL),
                );
                Ok(response)
            },
        )
        .unwrap()
    }

    fn send_welcome(socket: &mut WebSocket<TcpStream>, max_message_bytes: u32) {
        let welcome = wire::WsEnvelope {
            body: Some(wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
                router_id: vec![7; 16],
                connection_epoch: vec![8; 16],
                max_message_bytes,
                max_circuits: 16,
                display_name: "Test router".into(),
                allowed_netid: "SOLNET".into(),
                max_information_bytes: 16384,
                max_circuit_window_bytes: 262144,
                software_update_available: None,
            })),
        };
        socket
            .send(Message::Binary(welcome.encode_to_vec().into()))
            .unwrap();
    }

    fn short_timeouts() -> Timeouts {
        Timeouts {
            handshake: Duration::from_millis(300),
            write: Duration::from_millis(200),
            ping_interval: Duration::from_millis(50),
            idle: Duration::from_millis(300),
        }
    }

    #[test]
    fn handshake_times_out_against_listener_that_never_answers() {
        // The kernel completes the TCP handshake from the backlog, but the
        // listener never accepts, so the HTTP upgrade is never answered.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}/router/v1/ws", listener.local_addr().unwrap());
        let options = ConnectOptions {
            timeouts: short_timeouts(),
            ..ConnectOptions::v1()
        };
        let started = Instant::now();
        let result = WsClient::connect_with_options(&url, "token", &options);
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(Error::Timeout(_))),
            "{:?}",
            result.err()
        );
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        assert!(result.err().unwrap().is_retryable());
        drop(listener);
    }

    #[test]
    fn handshake_deadline_covers_a_missing_welcome() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, released) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let _socket = accept_v1(&listener);
            let _ = released.recv_timeout(Duration::from_secs(5));
        });
        let options = ConnectOptions {
            timeouts: short_timeouts(),
            ..ConnectOptions::v1()
        };
        let started = Instant::now();
        let result = WsClient::connect_with_options(&format!("ws://{address}/ws"), "", &options);
        assert!(
            matches!(result, Err(Error::Timeout(_))),
            "{:?}",
            result.err()
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn pending_connect_runs_off_the_calling_thread() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}/router/v1/ws", listener.local_addr().unwrap());
        let options = ConnectOptions {
            timeouts: short_timeouts(),
            ..ConnectOptions::v1()
        };
        let started = Instant::now();
        let mut pending = PendingConnect::spawn(&url, "token", options);
        assert!(pending.try_take().is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
        let result = loop {
            if let Some(result) = pending.try_take() {
                break result;
            }
            assert!(started.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(matches!(result, Err(Error::Timeout(_))));
        drop(listener);
    }

    #[test]
    fn blocked_write_times_out_and_retires_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, released) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut socket = accept_v1(&listener);
            send_welcome(&mut socket, MAX_V1_MESSAGE_BYTES as u32);
            // Never read again, so the client's socket buffers fill up.
            let _ = released.recv_timeout(Duration::from_secs(30));
        });
        let options = ConnectOptions {
            timeouts: Timeouts {
                handshake: Duration::from_secs(5),
                ..short_timeouts()
            },
            ..ConnectOptions::v1()
        };
        let (mut client, _) =
            WsClient::connect_with_options(&format!("ws://{address}/ws"), "", &options).unwrap();
        let envelope = wire::WsEnvelope {
            body: Some(wire::ws_envelope::Body::PublishRoutes(
                wire::RouteSnapshot {
                    epoch: vec![0xaa; 60 * 1024],
                    revision: 1,
                    routes: vec![],
                },
            )),
        };
        let started = Instant::now();
        let error = loop {
            match client.send(envelope.clone()) {
                Ok(()) => assert!(started.elapsed() < Duration::from_secs(20)),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(error, Error::Timeout("WebSocket write")),
            "{error:?}"
        );
        assert!(error.is_retryable());
        // The partially written frame makes the stream unusable.
        assert!(client.send(envelope).is_err());
        assert!(client.recv_timeout(Duration::from_millis(1)).is_err());
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn connection_reset_by_the_server_retires_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut socket = accept_v1(&listener);
            send_welcome(&mut socket, MAX_V1_MESSAGE_BYTES as u32);
            // The server process ends: no close handshake.
            drop(socket);
        });
        let (mut client, _) = WsClient::connect_with_options(
            &format!("ws://{address}/ws"),
            "",
            &ConnectOptions::v1(),
        )
        .unwrap();
        server.join().unwrap();
        assert!(client.is_usable());
        let error = loop {
            match client.recv_timeout(Duration::from_millis(50)) {
                Ok(None) => continue,
                Ok(Some(envelope)) => panic!("unexpected {envelope:?}"),
                Err(error) => break error,
            }
        };
        assert!(error.is_retryable(), "{error:?}");
        // Callers can tell the lost connection from their own failures.
        assert!(!client.is_usable());
        let envelope = wire::WsEnvelope {
            body: Some(wire::ws_envelope::Body::PublishRoutes(
                wire::RouteSnapshot::default(),
            )),
        };
        assert!(matches!(
            client.send(envelope),
            Err(Error::Protocol(TRANSPORT_UNUSABLE))
        ));
    }

    #[test]
    fn read_timeout_keeps_the_connection_usable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, released) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut socket = accept_v1(&listener);
            send_welcome(&mut socket, MAX_V1_MESSAGE_BYTES as u32);
            let _ = released.recv_timeout(Duration::from_secs(30));
        });
        let (mut client, _) = WsClient::connect_with_options(
            &format!("ws://{address}/ws"),
            "",
            &ConnectOptions::v1(),
        )
        .unwrap();
        assert!(client
            .recv_timeout(Duration::from_millis(5))
            .unwrap()
            .is_none());
        assert!(client.is_usable());
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn idle_connection_is_pinged_then_declared_dead() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release, released) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut socket = accept_v1(&listener);
            send_welcome(&mut socket, 1024);
            let first = socket.read().unwrap();
            assert!(matches!(first, Message::Ping(_)), "{first:?}");
            // Stop reading: no Pong is sent and no frame arrives.
            let _ = released.recv_timeout(Duration::from_secs(5));
        });
        let options = ConnectOptions {
            timeouts: short_timeouts(),
            ..ConnectOptions::v1()
        };
        let (mut client, _) =
            WsClient::connect_with_options(&format!("ws://{address}/ws"), "", &options).unwrap();
        let started = Instant::now();
        let error = loop {
            match client.recv_timeout(Duration::from_millis(10)) {
                Ok(None) => assert!(started.elapsed() < Duration::from_secs(3)),
                Ok(Some(envelope)) => panic!("unexpected envelope {envelope:?}"),
                Err(error) => break error,
            }
        };
        assert!(matches!(error, Error::Timeout(_)), "{error:?}");
        assert!(started.elapsed() >= Duration::from_millis(250));
        release.send(()).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn close_code_and_reason_are_reported_and_classified() {
        for (code, class) in [
            (4001u16, RetryClass::Rejected),
            (1008, RetryClass::Rejected),
            (1012, RetryClass::Transient),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut socket = accept_v1(&listener);
                send_welcome(&mut socket, 1024);
                socket
                    .close(Some(tungstenite::protocol::CloseFrame {
                        code: code.into(),
                        reason: "router paused".into(),
                    }))
                    .unwrap();
                let _ = socket.flush();
                while socket.read().is_ok() {}
            });
            let (mut client, _) = WsClient::connect(&format!("ws://{address}/ws"), "").unwrap();
            let error = client.recv().unwrap_err();
            match &error {
                Error::Closed { code: got, reason } => {
                    assert_eq!(*got, code);
                    assert_eq!(reason, "router paused");
                }
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(error.retry_class(), class);
            drop(client);
            server.join().unwrap();
        }
    }

    #[test]
    fn close_codes_follow_the_concentrator_table() {
        // docs/websocket-protocol.md: 4000 revoked, 4001 paused, 4002
        // replaced and 1008 wait long; 1001 stale epoch, 1002 protocol
        // violation, 1011, 1012 and 1013 retry promptly with backoff.
        let class = |code: u16| {
            Error::Closed {
                code,
                reason: String::new(),
            }
            .retry_class()
        };
        for code in [4000, 4001, 4002, 1008] {
            assert_eq!(class(code), RetryClass::Rejected, "close code {code}");
        }
        for code in [1001, 1002, 1011, 1012, 1013] {
            assert_eq!(class(code), RetryClass::Transient, "close code {code}");
        }
    }

    #[test]
    fn unknown_envelope_body_is_returned_empty_instead_of_failing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut socket = accept_v1(&listener);
            send_welcome(&mut socket, 1024);
            // Field 99, length-delimited: a future oneof member.
            socket
                .send(Message::Binary(vec![0x9a, 0x06, 0x01, 0x00].into()))
                .unwrap();
        });
        let (mut client, _) = WsClient::connect(&format!("ws://{address}/ws"), "").unwrap();
        let envelope = client.recv().unwrap();
        assert!(envelope.body.is_none());
        server.join().unwrap();
    }

    #[test]
    fn configuration_errors_are_fatal_and_rejections_wait() {
        assert_eq!(Error::InvalidUrl.retry_class(), RetryClass::Fatal);
        assert_eq!(Error::InsecureRemoteUrl.retry_class(), RetryClass::Fatal);
        assert_eq!(
            Error::Tls("invalid peer certificate".into()).retry_class(),
            RetryClass::Rejected
        );
        assert_eq!(
            Error::Handshake("server selected a different snusnu subprotocol").retry_class(),
            RetryClass::Rejected
        );
        assert!(Error::Protocol(TRANSPORT_CLOSED).is_retryable());
    }

    #[test]
    fn keepalive_enables_probes_with_router_timings() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        enable_keepalive(&stream).unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), TCP_KEEPALIVE_IDLE);
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            TCP_KEEPALIVE_INTERVAL
        );
    }
}

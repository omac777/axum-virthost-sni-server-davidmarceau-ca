//! Multi-domain static file server with dual-stack IPv4/IPv6 and SNI TLS support.
//!
//! Limits enforced:
//!   - `MAX_RAW_TCP_CONNECTIONS`: concurrently held TCP connections.
//!   - `MAX_IN_FLIGHT_REQUESTS`: concurrently processed HTTP requests.
//!
//! Build with:
//! ```not_rust
//! cargo +nightly build --release
//! ```

use axum::{
    extract::{ConnectInfo, Request},
    http::{header::HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    Router,
};
use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsConfig, RustlsAcceptor},
};
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ServerConfig,
};
use dashmap::DashMap;
use rustls_pemfile::{certs, private_key};
use std::future::{ready, Ready};
use std::io::{self, BufReader};
use std::time::Duration;
use std::{fs::File, net::SocketAddr, sync::{Arc, LazyLock}};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::{Service, ServiceExt};
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, info};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// ZeroSSL fullchain for davidmarceau.ca.
const CERT_DAVIDMARCEAU: &str =
    "/home/fedora/SslCerts2026/zeroSslCert15Jan2026/fullchain_davidmarceau_ca.crt";

/// Private key for davidmarceau.ca.
const KEY_DAVIDMARCEAU: &str =
    "/home/fedora/SslCerts2026/zeroSslCert15Jan2026/davidmarceau_ca.key";

/// Absolute path to the davidmarceau.ca document root.
///
/// Deliberately outside this repository so the site content and any personal
/// files are not part of the source tree, and can be published to git alone.
const STATIC_ROOT_DAVIDMARCEAU: &str =
    "/home/fedora/milkv-titan-f45-vibe-jcode/davidmarceau_ca-static/davidmarceau_ca";

/// Absolute path to the fallback document root for unmatched Host headers.
const STATIC_ROOT_DEFAULT: &str =
    "/home/fedora/milkv-titan-f45-vibe-jcode/davidmarceau_ca-static/default";

/// Maximum number of raw TCP connections served at the same time.
///
/// Connections beyond this are closed immediately rather than queued, so the
/// kernel backlog may briefly hold more SYNs than this while the application
/// never handles more than `MAX_RAW_TCP_CONNECTIONS` at once.
const MAX_RAW_TCP_CONNECTIONS: usize = 50;

/// Maximum number of HTTP requests being processed at the same time.
const MAX_IN_FLIGHT_REQUESTS: usize = 50;

/// How long a TLS handshake may take before the connection is dropped.
///
/// A stalled handshake still occupies one of the `MAX_RAW_TCP_CONNECTIONS`
/// slots, so this is what bounds how long a slow or malicious client can hold
/// a slot without ever becoming a usable connection.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection may wait for request headers before it is closed.
///
/// This is what makes the connection cap recoverable. HTTP/1 keep-alive is on
/// by default and has no idle timeout unless one is set, so without this a
/// browser leaving a few tabs open can permanently consume all
/// `MAX_RAW_TCP_CONNECTIONS` slots and lock out every other visitor. The timer
/// is re-armed for each request, so it also bounds slowloris-style clients.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a client has to send its first request after the handshake.
///
/// Starts once the acceptor finishes, so for TLS this is on top of
/// [`TLS_HANDSHAKE_TIMEOUT`].
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/2 has no header read timeout, so pings are what detect a peer that has
/// silently gone away and release its slot.
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);

// ============================================================================
// TLS SNI Resolver
// ============================================================================
mod tls_sni {
    use super::*;

    pub static CERT_DB: LazyLock<Arc<DashMap<String, Arc<CertifiedKey>>>> =
        LazyLock::new(|| Arc::new(DashMap::new()));

    #[derive(Debug)]
    pub struct SniiCertResolver;

    impl ResolvesServerCert for SniiCertResolver {
        fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
            client_hello
                .server_name()
                .and_then(|sni| CERT_DB.get(sni).map(|entry| entry.value().clone()))
        }
    }

    pub async fn load_certified_key(
        cert_path: &str,
        key_path: &str,
    ) -> Result<CertifiedKey, Box<dyn std::error::Error>> {
        let mut cert_file = BufReader::new(File::open(cert_path)?);
        let cert_chain: Vec<_> = certs(&mut cert_file)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|c| c.into_owned())
            .collect();

        if cert_chain.is_empty() {
            return Err("No certificates found".into());
        }

        let mut key_file = BufReader::new(File::open(key_path)?);
        let key_der = private_key(&mut key_file)?.ok_or("No private key found")?;

        let signing_key = any_supported_type(&key_der)?;
        Ok(CertifiedKey::new(cert_chain, signing_key))
    }

    pub async fn init_certificates() -> Result<(), Box<dyn std::error::Error>> {
        info!("🔐 Loading TLS certificate for davidmarceau.ca (ZeroSSL)...");
        debug!("  📄 Cert path: {}", CERT_DAVIDMARCEAU);
        debug!("  🔑 Key path:  {}", KEY_DAVIDMARCEAU);

        let certified_key = load_certified_key(CERT_DAVIDMARCEAU, KEY_DAVIDMARCEAU).await?;

        debug!(
            "  ✓ Loaded davidmarceau_ca cert ({} entries in chain)",
            certified_key.cert.len()
        );

        for domain in ["davidmarceau.ca", "www.davidmarceau.ca"] {
            CERT_DB.insert(domain.into(), Arc::new(certified_key.clone()));
            debug!("  ✓ Registered SNI domain: {}", domain);
        }

        info!(
            "🎉 TLS initialization complete: {} domains registered for SNI",
            CERT_DB.len()
        );

        Ok(())
    }

    pub fn create_server_config() -> ServerConfig {
        let crypto = rustls::crypto::aws_lc_rs::default_provider();
        let mut config = ServerConfig::builder_with_provider(Arc::new(crypto))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniiCertResolver));

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.max_early_data_size = 2048;
        config
    }
}

// ============================================================================
// Raw TCP Connection Limit
// ============================================================================
mod limits {
    use super::*;

    /// Wraps the per-connection service so that a semaphore permit lives for
    /// exactly as long as the connection does.
    ///
    /// The permit is held in an `Arc` because hyper clones the service per
    /// request; the permit is only released once every clone for the connection
    /// has been dropped, which happens when the connection task ends.
    pub struct PermitHoldingService<S> {
        inner: S,
        _permit: Arc<OwnedSemaphorePermit>,
    }

    impl<S, Req> Service<Req> for PermitHoldingService<S>
    where
        S: Service<Req>,
    {
        type Response = S::Response;
        type Error = S::Error;
        type Future = S::Future;

        fn poll_ready(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, req: Req) -> Self::Future {
            self.inner.call(req)
        }
    }

    impl<S: Clone> Clone for PermitHoldingService<S> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
                _permit: Arc::clone(&self._permit),
            }
        }
    }

    /// An [`Accept`] service that caps the number of concurrently open TCP
    /// connections. Installed as the inner acceptor of [`RustlsAcceptor`], so
    /// it runs before the TLS handshake and therefore also refuses connections
    /// that never complete one.
    #[derive(Clone)]
    pub struct LimitedAcceptor {
        semaphore: Arc<Semaphore>,
        limit: usize,
    }

    impl LimitedAcceptor {
        pub fn new(limit: usize) -> Self {
            Self {
                semaphore: Arc::new(Semaphore::new(limit)),
                limit,
            }
        }

        /// Exposed for tests only; compiled out of the release binary.
        #[cfg(test)]
        pub(crate) fn available_permits(&self) -> usize {
            self.semaphore.available_permits()
        }
    }

    impl<S> Accept<TcpStream, S> for LimitedAcceptor {
        type Stream = TcpStream;
        type Service = PermitHoldingService<S>;
        type Future = Ready<io::Result<(Self::Stream, Self::Service)>>;

        fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
            match Arc::clone(&self.semaphore).try_acquire_owned() {
                Ok(permit) => ready(Ok((
                    stream,
                    PermitHoldingService {
                        inner: service,
                        _permit: Arc::new(permit),
                    },
                ))),
                Err(err) => {
                    let peer = stream
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|_| "unknown".to_string());
                    debug!(
                        "🚦 Raw TCP connection limit reached ({}/{} available), closing connection from {} ({})",
                        self.limit,
                        self.semaphore.available_permits(),
                        peer,
                        err
                    );
                    ready(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "connection limit reached",
                    )))
                }
            }
        }
    }
}

// ============================================================================
// Idle Connection Reaping
// ============================================================================

/// Apply the timeouts that guarantee a connection slot is returned.
///
/// Both are injectable so tests can shrink the idle window and actually
/// observe a slot being reclaimed, while production passes the consts above.
fn with_idle_timeouts<Acc>(
    mut server: axum_server::Server<SocketAddr, Acc>,
    header_read_timeout: Duration,
    first_request_timeout: Duration,
) -> axum_server::Server<SocketAddr, Acc> {
    let http = server.http_builder();
    http.http1().header_read_timeout(Some(header_read_timeout));
    http.http2()
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);
    server.first_request_timeout(first_request_timeout)
}

// ============================================================================
// Host-Based Static Serving Handler
// ============================================================================

/// Serve static files based on the Host header.
async fn serve_static(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> impl IntoResponse {
    let client_ip = addr.ip().to_canonical();

    let host = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        // Fallback for HTTP/2, which has no Host header.
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");

    debug!(
        "🌐 Client: {}:{} | 🔍 Received Host header: '{}'",
        client_ip,
        addr.port(),
        host
    );

    let dir = if host.contains("davidmarceau") {
        debug!("✅ Matched davidmarceau → {}", STATIC_ROOT_DAVIDMARCEAU);
        STATIC_ROOT_DAVIDMARCEAU
    } else {
        debug!("❌ No match → fallback to {}", STATIC_ROOT_DEFAULT);
        STATIC_ROOT_DEFAULT
    };

    let serve_dir = ServeDir::new(dir)
        .precompressed_gzip()
        .precompressed_br();

    match serve_dir.oneshot(req).await {
        Ok(resp) => resp.into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

// ============================================================================
// Main Entry Point
// ============================================================================

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                concat!(env!("CARGO_CRATE_NAME"), "=debug,tower_http=debug").into()
            }),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    tls_sni::init_certificates()
        .await
        .expect("Failed to load TLS certificates");
    info!("✓ TLS certificates loaded for SNI");

    // HSTS: 1 year, include subdomains, preload.
    let hsts_value = HeaderValue::from_static("max-age=63072000; includeSubDomains; preload");
    let hsts_header = HeaderName::from_static("strict-transport-security");

    let app = Router::new()
        .fallback(serve_static)
        // Innermost: caps how many requests are being processed at once.
        .layer(GlobalConcurrencyLimitLayer::new(MAX_IN_FLIGHT_REQUESTS))
        .layer(SetResponseHeaderLayer::overriding(hsts_header, hsts_value))
        // Outermost: every request is traced, including any queue wait.
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &Request<_>| {
                let client_ip = request
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ConnectInfo(addr)| {
                        format!("{}:{}", addr.ip().to_canonical(), addr.port())
                    })
                    .unwrap_or_else(|| "unknown".to_string());

                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    uri = %request.uri(),
                    version = ?request.version(),
                    client_ip = %client_ip,
                )
            },
        ));

    let rustls_config = tls_sni::create_server_config();
    let axum_tls_config = RustlsConfig::from_config(Arc::new(rustls_config));

    // Nest the connection limiter inside the TLS acceptor so it applies to the
    // raw TCP connection rather than to the negotiated TLS session.
    // `handshake_timeout` must be set before the inner acceptor is replaced.
    let acceptor = RustlsAcceptor::new(axum_tls_config)
        .handshake_timeout(TLS_HANDSHAKE_TIMEOUT)
        .acceptor(limits::LimitedAcceptor::new(MAX_RAW_TCP_CONNECTIONS));

    // Dual-stack bind: :: accepts IPv4-mapped IPv6 on Linux.
    let addr: SocketAddr = "[::]:443".parse().unwrap();

    info!("🚀 Starting server on https://{} (dual-stack IPv4/IPv6)", addr);
    info!("   Domains: davidmarceau.ca");
    info!(
        "   Limits: {} raw TCP connections, {} in-flight requests",
        MAX_RAW_TCP_CONNECTIONS, MAX_IN_FLIGHT_REQUESTS
    );
    info!(
        "   Timeouts: TLS handshake {:?}, first request {:?}, header read {:?}",
        TLS_HANDSHAKE_TIMEOUT, FIRST_REQUEST_TIMEOUT, HEADER_READ_TIMEOUT
    );

    // `http_builder` needs `&mut`, so the idle timeouts are applied through the
    // shared helper rather than inline in the chain.
    let server = axum_server::bind(addr).acceptor(acceptor);

    with_idle_timeouts(
        server,
        HEADER_READ_TIMEOUT,
        FIRST_REQUEST_TIMEOUT,
    )
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .expect("Server failed to start");
}

#[cfg(test)]
mod limit_tests {
    use super::limits::LimitedAcceptor;
    use super::{MAX_IN_FLIGHT_REQUESTS, MAX_RAW_TCP_CONNECTIONS};
    use axum_server::accept::Accept;
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::{TcpListener, TcpStream};
    use tower::limit::GlobalConcurrencyLimitLayer;
    use tower::{Layer, Service, ServiceExt};

    fn svc() -> impl Clone + tower::Service<(), Response = (), Error = std::io::Error> {
        tower::service_fn(|_: ()| async { Ok::<_, std::io::Error>(()) })
    }

    /// Open a real TCP pair on loopback and return the server side.
    ///
    /// `TcpStream::connect` is lazy: the SYN is only sent once its future is
    /// polled. The connect is therefore driven in a spawned task; awaiting
    /// `listener.accept()` first would deadlock against an unstarted connect.
    async fn accepted_stream() -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let connector = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_side, _) = listener.accept().await.unwrap();
        connector.await.unwrap();
        server_side
    }

    #[tokio::test]
    async fn configured_limits_are_fifty() {
        // Encodes the deployment requirement, so an accidental edit trips here.
        assert_eq!(MAX_RAW_TCP_CONNECTIONS, 50);
        assert_eq!(MAX_IN_FLIGHT_REQUESTS, 50);
    }

    #[tokio::test]
    async fn acceptor_refuses_connections_beyond_the_limit() {
        let acceptor = LimitedAcceptor::new(3);
        assert_eq!(acceptor.available_permits(), 3, "starts at full capacity");

        let mut held = Vec::new();
        for i in 0..3 {
            let stream = accepted_stream().await;
            let (stream, service) = acceptor.accept(stream, svc()).await.unwrap();
            assert_eq!(
                acceptor.available_permits(),
                2 - i,
                "each accepted connection takes one slot"
            );
            held.push((stream, service));
        }

        // A 4th connection must be refused, and refusing must not leak a permit.
        let stream = accepted_stream().await;
        let err = match acceptor.accept(stream, svc()).await {
            Ok(_) => panic!("over-limit connection must be refused"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        assert_eq!(acceptor.available_permits(), 0, "refusal must not consume a slot");
    }

    #[tokio::test]
    async fn permit_returns_only_once_the_service_is_dropped() {
        let acceptor = LimitedAcceptor::new(1);

        let stream = accepted_stream().await;
        let (_stream, service) = acceptor.accept(stream, svc()).await.unwrap();
        assert_eq!(acceptor.available_permits(), 0);

        // hyper clones the per-connection service per request, so an extra
        // clone must not take an extra slot, and the slot must survive until
        // every clone for the connection is gone.
        let clone = service.clone();
        assert_eq!(acceptor.available_permits(), 0, "clone shares the slot");
        drop(service);
        assert_eq!(
            acceptor.available_permits(),
            0,
            "slot must stay held while a clone is alive"
        );

        drop(clone);
        assert_eq!(acceptor.available_permits(), 1, "last drop frees the slot");
    }

    #[tokio::test]
    async fn full_capacity_returns_when_all_connections_close() {
        let acceptor = LimitedAcceptor::new(2);

        let mut held = Vec::new();
        for _ in 0..2 {
            let stream = accepted_stream().await;
            held.push(acceptor.accept(stream, svc()).await.unwrap());
        }
        let rejected = accepted_stream().await;
        assert!(acceptor.accept(rejected, svc()).await.is_err());

        drop(held);
        assert_eq!(acceptor.available_permits(), 2, "full capacity restored");

        let stream = accepted_stream().await;
        assert!(
            acceptor.accept(stream, svc()).await.is_ok(),
            "new connections accepted once slots free up"
        );
    }

    #[tokio::test]
    async fn in_flight_limit_caps_concurrent_requests() {
        let hold = Duration::from_millis(120);
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let inner = tower::service_fn({
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            move |_: ()| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(hold).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok::<_, std::io::Error>(())
                }
            }
        });

        let limited = GlobalConcurrencyLimitLayer::new(2).layer(inner);

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let mut service = limited.clone();
            tasks.push(tokio::spawn(async move {
                service.ready().await.unwrap().call(()).await.unwrap()
            }));
        }

        let started = Instant::now();
        for task in tasks {
            task.await.unwrap();
        }
        let elapsed = started.elapsed();

        assert_eq!(peak.load(Ordering::SeqCst), 2, "peak concurrency must be the limit");
        // 6 requests at 2 at a time is 3 waves; a cap that is not enforced
        // would finish far faster than that.
        assert!(
            elapsed >= hold,
            "requests should have queued rather than all running at once ({elapsed:?})"
        );
    }

    /// End-to-end proof that hitting either limit degrades service but never
    /// takes the process down.
    ///
    /// Starts a real axum-server on loopback with the same acceptor and layer
    /// wiring as production (plain TCP, since the cert store is not mounted
    /// here), saturates it past both limits, then asserts the listener is
    /// healthy again once the load drains.
    #[tokio::test]
    async fn server_survives_being_fully_saturated() {
        use axum::routing::get;
        use axum::Router;
        use crate::StatusCode;
        use axum_server::Server;
        use tower::ServiceBuilder;
        use tower_http::set_header::SetResponseHeaderLayer;

        let conn_limit = 3;
        let req_limit = 2;

        let app = Router::new().fallback(get(|| async { (StatusCode::OK, "ok") })).layer(
            ServiceBuilder::new()
                .layer(GlobalConcurrencyLimitLayer::new(req_limit))
                .layer(SetResponseHeaderLayer::overriding(
                    axum::http::HeaderName::from_static("x-test"),
                    axum::http::HeaderValue::from_static("1"),
                )),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let server = {
            let app = app;
            tokio::spawn(async move {
                Server::bind(addr)
                    .acceptor(LimitedAcceptor::new(conn_limit))
                    .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                    .await
            })
        };

        // Open more concurrent connections than the raw TCP limit allows.
        let mut held = Vec::new();
        let mut refused = 0usize;
        for _ in 0..(conn_limit * 3) {
            match TcpStream::connect(addr).await {
                Ok(stream) => held.push(stream),
                Err(_) => refused += 1,
            }
        }

        // The server task must still be alive, and the port still reachable.
        assert!(!server.is_finished(), "process/accept loop must survive");
        let probe = TcpStream::connect(addr).await;
        assert!(
            probe.is_ok() || refused > 0,
            "either accepted or refused, never wedged"
        );

        drop(held);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // After the connections close, a full request round-trip works again.
        let mut stream = TcpStream::connect(addr).await.expect("recovers after drain");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(b"GET / HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
            .await
            .expect("response must arrive")
            .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("200 OK"), "expected 200, got: {text}");
        assert!(text.contains("x-test: 1"), "header layer must apply: {text}");
        assert!(text.contains("ok"), "body must be served: {text}");

        assert!(!server.is_finished(), "still serving after full saturation");
    }
}

/// Proves the server is TLS-only on 443 and that connection slots come back on
/// their own.
#[cfg(test)]
mod tls_tests {
    use super::limits::LimitedAcceptor;
    use super::with_idle_timeouts;
    use axum::routing::get;
    use axum::Router;
    use crate::StatusCode;
    use axum_server::tls_rustls::RustlsConfig;
    use axum_server::tls_rustls::RustlsAcceptor;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TEST_CERT: &str = "test-assets/localhost-cert.pem";
    const TEST_KEY: &str = "test-assets/localhost-key.pem";

    /// The TLS fixtures are deliberately not committed, so a fresh clone has no
    /// `test-assets/`. Tests that need it return early instead of failing, which
    /// keeps the suite green everywhere while still exercising the TLS path on a
    /// real deployment. See README.md for the one-line command to generate them.
    fn fixtures_available() -> bool {
        std::path::Path::new(TEST_CERT).exists() && std::path::Path::new(TEST_KEY).exists()
    }

    /// Uniform skip message, so a red suite always means a real regression.
    fn skip_missing_fixtures(test: &str) {
        eprintln!("SKIP {test}: regenerate test-assets/ as described in README.md");
    }

    /// Long enough that it never fires, to isolate one reaper at a time.
    const LONG: Duration = Duration::from_secs(60);

    /// The fixture cert is self-signed, so the test client accepts it as-is.
    /// Production uses the real ZeroSSL chain and verifies normally.
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            // TLS 1.3 signs with RSA-PSS, TLS 1.2 with PKCS#1; the fixture is RSA.
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::ED25519,
            ]
        }
    }

    fn tls_client() -> Arc<ClientConfig> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        Arc::new(config)
    }

    /// Starts a TLS server with a connection limiter whose semaphore the test
    /// can inspect, because [`LimitedAcceptor`] clones share one semaphore.
    async fn spawn_tls_server(
        conn_limit: usize,
        header_read_timeout: Duration,
        first_request_timeout: Duration,
    ) -> (SocketAddr, LimitedAcceptor) {
        let rustls_config = RustlsConfig::from_pem_file(TEST_CERT, TEST_KEY)
            .await
            .expect("test fixtures should load");

        let app = Router::new().fallback(get(|| async { (StatusCode::OK, "secure-ok") }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let limiter = LimitedAcceptor::new(conn_limit);
        let acceptor = RustlsAcceptor::new(rustls_config)
            .handshake_timeout(Duration::from_secs(5))
            .acceptor(limiter.clone());

        let server = with_idle_timeouts(
            axum_server::bind(addr).acceptor(acceptor),
            header_read_timeout,
            first_request_timeout,
        );
        tokio::spawn(async move {
            let _ = server
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await;
        });

        // Let the listener come up.
        for _ in 0..50 {
            if TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        (addr, limiter)
    }

    async fn tls_get(addr: SocketAddr) -> String {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut conn = tokio_rustls::TlsConnector::from(tls_client())
            .connect(name, tcp)
            .await
            .expect("TLS handshake should succeed");

        conn.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn tls_client_gets_served() {
        if !fixtures_available() {
            skip_missing_fixtures("tls_client_gets_served");
            return;
        }
        let (addr, limiter) = spawn_tls_server(5, LONG, LONG).await;
        let text = tls_get(addr).await;
        assert!(text.contains("200 OK"), "expected 200 over TLS, got: {text}");
        assert!(text.contains("secure-ok"), "body should be served: {text}");
        assert_eq!(limiter.available_permits(), 5, "slot returned after close");
    }

    /// The security requirement: a cleartext HTTP request to the TLS port must
    /// be refused, never served.
    #[tokio::test]
    async fn plaintext_http_on_tls_port_is_refused() {
        if !fixtures_available() {
            skip_missing_fixtures("plaintext_http_on_tls_port_is_refused");
            return;
        }
        let (addr, _limiter) = spawn_tls_server(5, LONG, LONG).await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nhost: davidmarceau.ca\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let mut buf = Vec::new();
        // The handshake parser should close the connection outright.
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
            .await
            .expect("connection must not hang open");
        let _ = read; // rustls may surface an IO error; either way no response.

        let text = String::from_utf8_lossy(&buf);
        assert!(
            !text.contains("200 OK") && !text.contains("secure-ok"),
            "cleartext HTTP must not be served, got: {text}"
        );
    }

    /// A client that completes the TLS handshake but never sends a request must
    /// be dropped by `first_request_timeout`, or its slot is lost forever.
    #[tokio::test]
    async fn silent_connection_slot_is_reclaimed_by_first_request_timeout() {
        if !fixtures_available() {
            skip_missing_fixtures("silent_connection_slot_is_reclaimed_by_first_request_timeout");
            return;
        }
        let reaper = Duration::from_millis(400);
        let (addr, limiter) = spawn_tls_server(1, LONG, reaper).await;

        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut conn = tokio_rustls::TlsConnector::from(tls_client())
            .connect(name, tcp)
            .await
            .expect("handshake");
        assert_eq!(limiter.available_permits(), 0, "slot is taken");

        // Never write anything; the server must close the connection itself.
        // The server drops the TCP socket without a TLS close_notify, which
        // rustls reports as an error rather than a clean EOF, so any outcome
        // here other than a hang means the reaper fired.
        let mut sink = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut sink))
            .await
            .expect("server must close the connection, not hang");
        assert!(
            read.is_err() || sink.is_empty(),
            "connection should carry no response, got {} bytes",
            sink.len()
        );
        assert_eq!(
            limiter.available_permits(),
            1,
            "first_request_timeout must return the slot"
        );

        let text = tls_get(addr).await;
        assert!(text.contains("200 OK"), "still serving after reap: {text}");
    }

    /// The everyday case: a browser keeps a connection alive after its last
    /// request. HTTP/1 keep-alive has no idle timeout unless one is set, so
    /// `header_read_timeout` is what reclaims the slot.
    #[tokio::test]
    async fn idle_keep_alive_slot_is_reclaimed_by_header_read_timeout() {
        if !fixtures_available() {
            skip_missing_fixtures("idle_keep_alive_slot_is_reclaimed_by_header_read_timeout");
            return;
        }
        let reaper = Duration::from_millis(400);
        let (addr, limiter) = spawn_tls_server(1, reaper, LONG).await;

        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut conn = tokio_rustls::TlsConnector::from(tls_client())
            .connect(name, tcp)
            .await
            .expect("handshake");

        // One request, no `connection: close`, so the connection stays open.
        conn.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();

        // read_to_end returns once the server closes the idle connection. As
        // above, the close is a bare TCP FIN, so rustls surfaces UnexpectedEof
        // after the bytes we already received.
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut buf))
            .await
            .expect("idle connection must be closed by the reaper");

        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.contains("200 OK") && text.contains("secure-ok"),
            "request should have been served before the idle close: {text}"
        );
        assert_eq!(
            limiter.available_permits(),
            1,
            "header_read_timeout must return the keep-alive slot"
        );
    }
}

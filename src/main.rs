mod auth;
mod config;
mod policy;
mod ratelimit;
mod session;
mod tunnel;

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, DATE, HOST, ORIGIN, RETRY_AFTER, SERVER, UPGRADE, WWW_AUTHENTICATE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::auth::{AuthOutcome, AuthService};
use crate::config::Config;
use crate::ratelimit::{AuthRateLimiter, IpConnGuard, IpConnectionLimiter};
use crate::session::{SessionError, SessionGuard, SessionManager, is_valid_conn_id};
use crate::tunnel::{InboundSource, MAX_HTTP_PACKET_SIZE, MAX_WS_MESSAGE_SIZE, run_tunnel};

const PREAMBLE_BYTES: &[u8] = &[0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd];

struct AppState {
    config: Config,
    ratelimit: Arc<AuthRateLimiter>,
    auth: AuthService,
    sessions: Arc<SessionManager>,
    peer_conn_limiter: Arc<IpConnectionLimiter>,
    client_conn_limiter: Arc<IpConnectionLimiter>,
    last_per_ip_limit_log: Mutex<Option<Instant>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClientAddr {
    client_ip: IpAddr,
    peer_ip: IpAddr,
    missing_proxy_header: bool,
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
    _guard: Option<SessionGuard>,
    _conn_guard: Option<IpConnGuard>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::main]
async fn main() {
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let ratelimit = Arc::new(AuthRateLimiter::new(
        config.auth_max_failures,
        config.auth_window,
        config.auth_lockout,
    ));
    let auth = AuthService::new(&config, Arc::clone(&ratelimit));
    let sessions = SessionManager::new(config.max_global_sessions, config.max_user_sessions);

    let listen_addr = config.listen_addr;
    let max_tcp_connections = config.max_tcp_connections;
    let max_tcp_per_ip = config.max_tcp_per_ip;
    let peer_conn_limiter = IpConnectionLimiter::new(max_tcp_per_ip);
    let client_conn_limiter = IpConnectionLimiter::new(max_tcp_per_ip);

    let state = Arc::new(AppState {
        config,
        ratelimit,
        auth,
        sessions,
        peer_conn_limiter,
        client_conn_limiter,
        last_per_ip_limit_log: Mutex::new(None),
    });

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {listen_addr}: {e}");
            std::process::exit(1);
        }
    };

    let tcp_semaphore = Arc::new(Semaphore::new(max_tcp_connections));
    let last_tcp_limit_log = Mutex::new(None);

    eprintln!(
        "rdgw listening on {listen_addr} users_count={} max_tcp={max_tcp_connections} max_tcp_per_ip={max_tcp_per_ip} max_global={} max_per_user={} max_auth_failures={} lockout={}s basic_enabled={} debug={}",
        state.config.users.len(),
        state.config.max_global_sessions,
        state.config.max_user_sessions,
        state.config.auth_max_failures,
        state.config.auth_lockout.as_secs(),
        state.config.allow_basic,
        state.config.debug
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                eprintln!("shutdown signal received, stopping listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("accept error: {e}");
                        continue;
                    }
                };
                let peer_ip = peer_addr.ip();
                let Ok(permit) = tcp_semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    log_tcp_limit_throttled(&last_tcp_limit_log, "MAX_TCP_CONNECTIONS_REACHED", peer_ip, max_tcp_connections);
                    continue;
                };
                let peer_guard = if !state.config.is_trusted_proxy(peer_ip) {
                    let Some(guard) = state.peer_conn_limiter.try_acquire(peer_ip) else {
                        drop(stream);
                        drop(permit);
                        log_tcp_limit_throttled(&state.last_per_ip_limit_log, "MAX_TCP_PER_IP_REACHED", peer_ip, max_tcp_per_ip);
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _peer_guard = peer_guard;
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        let state = Arc::clone(&state);
                        async move {
                            Ok::<_, Infallible>(handle_http(req, peer_addr, state).await)
                        }
                    });
                    if let Err(err) = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(io, service)
                        .with_upgrades()
                        .await
                    {
                        if !err.is_incomplete_message() {
                            eprintln!("http1 connection error from {}: {err}", peer_ip);
                        }
                    }
                });
            }
        }
    }
}

fn log_tcp_limit_throttled(last_log: &Mutex<Option<Instant>>, tag: &str, ip: IpAddr, limit: usize) {
    let now = Instant::now();
    let mut guard = last_log.lock().expect("tcp limit log mutex poisoned");
    if guard.is_none_or(|prev| now.duration_since(prev) >= Duration::from_secs(5)) {
        *guard = Some(now);
        eprintln!("[SECURITY] {tag} ip={ip} limit={limit}");
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn resolve_client_addr(headers: &HeaderMap, peer_ip: IpAddr, config: &Config) -> ClientAddr {
    if !config.is_trusted_proxy(peer_ip) {
        return ClientAddr {
            client_ip: peer_ip,
            peer_ip,
            missing_proxy_header: false,
        };
    }

    let xff_raw = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let xri_raw = headers.get("x-real-ip").and_then(|v| v.to_str().ok());

    if let Some(xff) = xff_raw {
        let mut rightmost_valid: Option<IpAddr> = None;
        for part in xff.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                if rightmost_valid.is_none() {
                    rightmost_valid = Some(ip);
                }
                if !config.is_trusted_proxy(ip) {
                    return ClientAddr {
                        client_ip: ip,
                        peer_ip,
                        missing_proxy_header: false,
                    };
                }
            }
        }
        // If X-Forwarded-For is present and all hops are trusted, prefer its rightmost IP
        // rather than falling back to X-Real-IP (which some proxies do not overwrite).
        if let Some(ip) = rightmost_valid {
            return ClientAddr {
                client_ip: ip,
                peer_ip,
                missing_proxy_header: false,
            };
        }
    }

    if let Some(xri) = xri_raw {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            return ClientAddr {
                client_ip: ip,
                peer_ip,
                missing_proxy_header: false,
            };
        }
    }

    ClientAddr {
        client_ip: peer_ip,
        peer_ip,
        missing_proxy_header: true,
    }
}

fn sanitize_log_field(input: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_len));
    for ch in input.chars() {
        if out.len() >= max_len {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}

async fn handle_http(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<AppState>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let addr = resolve_client_addr(req.headers(), peer_addr.ip(), &state.config);
    let method = req.method().as_str().to_string();

    if addr.missing_proxy_header {
        eprintln!(
            "[WARN] trusted proxy peer_ip={} did not forward X-Forwarded-For or X-Real-IP; using peer_ip as client_ip",
            addr.peer_ip
        );
    }

    // Check ban status only (no request-rate increment) before parsing/auth
    if let Err(retry_after) = state.ratelimit.check_ip_banned(addr.client_ip) {
        eprintln!(
            "[SECURITY] BLOCKED_BANNED_IP client_ip={} peer_ip={} method={method} retry_after={retry_after}s",
            addr.client_ip, addr.peer_ip
        );
        return rate_limited_response(retry_after);
    }

    // Enforce concurrent connection/stream limit per resolved client_ip (crucial behind reverse proxy)
    let Some(client_conn_guard) = state.client_conn_limiter.try_acquire(addr.client_ip) else {
        log_tcp_limit_throttled(
            &state.last_per_ip_limit_log,
            "MAX_CLIENT_CONNS_PER_IP_REACHED",
            addr.client_ip,
            state.config.max_tcp_per_ip,
        );
        return rate_limited_response(5);
    };

    let conn_id = req
        .headers()
        .get("rdg-connection-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();

    if state.config.debug {
        let path_safe = sanitize_log_field(req.uri().path(), 128);
        let conn_safe = sanitize_log_field(&conn_id, 64);
        let upgrade_safe = sanitize_log_field(
            req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or(""),
            32,
        );
        eprintln!(
            "[DEBUG] http {method} {path_safe:?} client_ip={} peer_ip={} conn_id={conn_safe:?} upgrade={upgrade_safe:?} has_auth={}",
            addr.client_ip,
            addr.peer_ip,
            req.headers().contains_key(hyper::header::AUTHORIZATION)
        );
    }

    if !matches!(
        method.as_str(),
        "RDG_IN_DATA" | "RPC_IN_DATA" | "RDG_OUT_DATA" | "RPC_OUT_DATA"
    ) {
        if let Err(retry_after) = state.ratelimit.check_invalid_request_rate(addr.client_ip) {
            return rate_limited_response(retry_after);
        }
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    if !is_valid_conn_id(&conn_id) {
        if let Err(retry_after) = state.ratelimit.check_invalid_request_rate(addr.client_ip) {
            return rate_limited_response(retry_after);
        }
        return text_response(StatusCode::BAD_REQUEST, "invalid or missing Rdg-Connection-Id");
    }

    let auth_header = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if matches!(method.as_str(), "RDG_IN_DATA" | "RPC_IN_DATA") {
        let authed_user = match state.auth.authenticate_header(
            addr.client_ip,
            addr.peer_ip,
            &conn_id,
            "IN",
            auth_header.as_deref(),
        ) {
            AuthOutcome::Authenticated(user) => user,
            AuthOutcome::Challenge(cha) => return unauth_response(Some(&cha), state.config.allow_basic),
            AuthOutcome::Unauthorized => return unauth_response(None, state.config.allow_basic),
            AuthOutcome::RateLimited(secs) => return rate_limited_response(secs),
        };

        let claimed = match state
            .sessions
            .claim_in(&conn_id, &authed_user, addr.client_ip, Duration::from_secs(2))
            .await
        {
            Ok(c) => c,
            Err(SessionError::WaitersQuotaExceeded) => {
                eprintln!(
                    "[SECURITY] {method} WaitersQuotaExceeded client_ip={} peer_ip={} conn_id={conn_id}",
                    addr.client_ip, addr.peer_ip
                );
                return rate_limited_response(5);
            }
            Err(SessionError::NotFound) => {
                if state.config.debug {
                    eprintln!(
                        "[DEBUG] {method} ClaimIn not found client_ip={} conn_id={conn_id}",
                        addr.client_ip
                    );
                }
                return unauth_response(None, state.config.allow_basic);
            }
            Err(e) => {
                eprintln!(
                    "[SECURITY] {method} ClaimIn rejected client_ip={} peer_ip={} conn_id={conn_id} err={e:?}",
                    addr.client_ip, addr.peer_ip
                );
                return text_response(StatusCode::FORBIDDEN, "invalid or unauthorized connection id");
            }
        };

        let body = req.into_body();
        let allowlist = state.config.allowlist.clone();
        let debug = state.config.debug;
        let owner = claimed.owner;
        let out_tx = claimed.out_tx;
        let sessions = Arc::clone(&state.sessions);
        let session_id = conn_id.clone();
        let client_ip = addr.client_ip;

        tokio::spawn(async move {
            let _conn_guard = client_conn_guard;
            if let Err(e) = run_tunnel(
                InboundSource::Http(body),
                out_tx,
                allowlist,
                owner.clone(),
                client_ip,
                session_id.clone(),
                debug,
                None,
                None,
            )
            .await
            {
                if debug {
                    eprintln!("[DEBUG] IN session ended client_ip={client_ip} user={owner:?}: {e}");
                }
            }
            sessions.remove(&session_id);
        });

        return Response::builder()
            .status(StatusCode::OK)
            .header(SERVER, "Microsoft-HTTPAPI/2.0")
            .header(DATE, http_date_now())
            .header(CONTENT_LENGTH, "0")
            .body(empty_body())
            .unwrap();
    }

    // RDG_OUT_DATA / RPC_OUT_DATA requires authentication
    let username = match state.auth.authenticate_header(
        addr.client_ip,
        addr.peer_ip,
        &conn_id,
        "OUT",
        auth_header.as_deref(),
    ) {
        AuthOutcome::Authenticated(user) => user,
        AuthOutcome::Challenge(cha) => return unauth_response(Some(&cha), state.config.allow_basic),
        AuthOutcome::Unauthorized => return unauth_response(None, state.config.allow_basic),
        AuthOutcome::RateLimited(secs) => return rate_limited_response(secs),
    };

    // Optional WebSocket upgrade
    let is_ws_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    if is_ws_upgrade {
        if !is_allowed_ws_origin(&req, &state.config.allow_origins) {
            return text_response(StatusCode::FORBIDDEN, "disallowed websocket origin");
        }
        let Some(ws_key) = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
        else {
            return text_response(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
        };

        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(128);
        let guard = match state
            .sessions
            .register(&conn_id, &username, addr.client_ip, out_tx.clone(), true)
        {
            Ok(g) => g,
            Err(SessionError::GlobalQuotaExceeded | SessionError::UserQuotaExceeded) => {
                eprintln!(
                    "[SECURITY] session quota exceeded client_ip={} user={username:?}",
                    addr.client_ip
                );
                return rate_limited_response(10);
            }
            Err(_) => {
                return text_response(StatusCode::BAD_REQUEST, "invalid or duplicate connection id");
            }
        };

        let accept_key = derive_accept_key(ws_key.as_bytes());
        let on_upgrade = hyper::upgrade::on(&mut req);
        let allowlist = state.config.allowlist.clone();
        let debug = state.config.debug;
        let owner = username.clone();
        let client_ip = addr.client_ip;
        let session_id = conn_id.clone();

        tokio::spawn(async move {
            let _guard = guard;
            let _conn_guard = client_conn_guard;
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut ws_config = WebSocketConfig::default();
            ws_config.max_message_size = Some(MAX_WS_MESSAGE_SIZE);
            ws_config.max_frame_size = Some(MAX_WS_MESSAGE_SIZE);
            ws_config.max_write_buffer_size = MAX_HTTP_PACKET_SIZE;
            let ws = WebSocketStream::from_raw_socket(
                TokioIo::new(upgraded),
                Role::Server,
                Some(ws_config),
            )
            .await;
            let (mut ws_tx, ws_rx) = ws.split();
            let ws_activity = Arc::new(Notify::new());
            let ws_dead = Arc::new(Notify::new());
            let ws_activity_writer = Arc::clone(&ws_activity);
            let ws_dead_writer = Arc::clone(&ws_dead);

            let writer_task = tokio::spawn(async move {
                let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
                let mut missed_pongs: u32 = 0;
                loop {
                    tokio::select! {
                        _ = ping_interval.tick() => {
                            missed_pongs += 1;
                            if missed_pongs > 6 {
                                ws_dead_writer.notify_one();
                                break;
                            }
                            if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                                ws_dead_writer.notify_one();
                                break;
                            }
                        }
                        _ = ws_activity_writer.notified() => {
                            missed_pongs = 0;
                        }
                        maybe_chunk = out_rx.recv() => {
                            let Some(chunk) = maybe_chunk else { break; };
                            if ws_tx.send(Message::Binary(chunk.to_vec().into())).await.is_err() {
                                ws_dead_writer.notify_one();
                                break;
                            }
                        }
                    }
                }
            });

            if let Err(e) = run_tunnel(
                InboundSource::WebSocket(ws_rx),
                out_tx,
                allowlist,
                owner.clone(),
                client_ip,
                session_id,
                debug,
                Some(ws_activity),
                Some(ws_dead),
            )
            .await
            {
                if debug {
                    eprintln!("[DEBUG] WebSocket session ended client_ip={client_ip} user={owner:?}: {e}");
                }
            }
            writer_task.abort();
        });

        return Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(UPGRADE, "websocket")
            .header(CONNECTION, "Upgrade")
            .header("Sec-WebSocket-Accept", accept_key)
            .body(empty_body())
            .unwrap();
    }

    // Standard HTTP/1.1 streaming RDG_OUT_DATA
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(128);
    let guard = match state
        .sessions
        .register(&conn_id, &username, addr.client_ip, out_tx.clone(), false)
    {
        Ok(g) => g,
        Err(SessionError::GlobalQuotaExceeded | SessionError::UserQuotaExceeded) => {
            eprintln!(
                "[SECURITY] session quota exceeded client_ip={} user={username:?}",
                addr.client_ip
            );
            return rate_limited_response(10);
        }
        Err(_) => {
            return text_response(StatusCode::BAD_REQUEST, "invalid or duplicate connection id");
        }
    };

    if out_tx.try_send(Bytes::from_static(PREAMBLE_BYTES)).is_err() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "stream init failed");
    }

    eprintln!(
        "[SESSION] START client_ip={} peer_ip={} user={username:?} conn_id={conn_id}",
        addr.client_ip, addr.peer_ip
    );

    let stream_body = ChannelBody {
        rx: out_rx,
        _guard: Some(guard),
        _conn_guard: Some(client_conn_guard),
    }
    .boxed();

    Response::builder()
        .status(StatusCode::OK)
        .header(SERVER, "Microsoft-HTTPAPI/2.0")
        .header(DATE, http_date_now())
        .body(stream_body)
        .unwrap()
}

fn is_allowed_ws_origin(req: &Request<Incoming>, allow_origins: &[String]) -> bool {
    let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Native mstsc.exe does not send an Origin header.
        return true;
    };
    let origin_lower = origin.trim().to_ascii_lowercase();
    if !allow_origins.is_empty() {
        return allow_origins.iter().any(|allowed| allowed == &origin_lower);
    }
    let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host_lower = host.trim().to_ascii_lowercase();
    origin_lower == format!("https://{host_lower}") || origin_lower == format!("http://{host_lower}")
}

fn empty_body() -> BoxBody<Bytes, Infallible> {
    Full::new(Bytes::new()).boxed()
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(status)
        .header(SERVER, "Microsoft-HTTPAPI/2.0")
        .header(CONNECTION, "close")
        .header(CONTENT_LENGTH, msg.len().to_string())
        .body(Full::new(Bytes::from_static(msg.as_bytes())).boxed())
        .unwrap()
}

fn unauth_response(challenge: Option<&str>, allow_basic: bool) -> Response<BoxBody<Bytes, Infallible>> {
    let mut builder = Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(SERVER, "Microsoft-HTTPAPI/2.0")
        .header(CONTENT_LENGTH, "0");

    if let Some(cha) = challenge {
        builder = builder.header(WWW_AUTHENTICATE, cha);
    } else {
        builder = builder.header(WWW_AUTHENTICATE, "NTLM");
        if allow_basic {
            builder = builder.header(WWW_AUTHENTICATE, r#"Basic realm="RDGW""#);
        }
    }

    builder.body(empty_body()).unwrap()
}

fn rate_limited_response(retry_after_secs: u64) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(SERVER, "Microsoft-HTTPAPI/2.0")
        .header(CONNECTION, "close")
        .header(RETRY_AFTER, retry_after_secs.to_string())
        .header(CONTENT_LENGTH, "0")
        .body(empty_body())
        .unwrap()
}

fn http_date_now() -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let wday = DAYS[(days + 4).rem_euclid(7) as usize];

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let month = MONTHS[(m - 1) as usize];

    format!("{wday}, {d:02} {month} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_ipnets;
    use crate::policy::TargetAllowlist;
    use hyper::header::HeaderValue;

    fn test_config(proxies: &str) -> Config {
        Config {
            listen_addr: "127.0.0.1:13389".parse().unwrap(),
            users: Default::default(),
            allowlist: TargetAllowlist::parse("192.168.1.50").unwrap(),
            trusted_proxies: parse_ipnets(proxies).unwrap(),
            max_tcp_connections: 256,
            max_tcp_per_ip: 32,
            max_global_sessions: 64,
            max_user_sessions: 2,
            auth_max_failures: 3,
            auth_window: Duration::from_secs(60),
            auth_lockout: Duration::from_secs(300),
            allow_basic: false,
            allow_origins: Vec::new(),
            debug: false,
        }
    }

    #[test]
    fn resolves_client_ip_from_trusted_proxy_and_ignores_spoofing_from_untrusted_peer() {
        let cfg = test_config("127.0.0.1/32,172.16.0.0/12,192.168.0.0/16");
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 203.0.113.77"));

        // Untrusted peer cannot spoof X-Forwarded-For
        let untrusted = resolve_client_addr(&headers, "198.51.100.9".parse().unwrap(), &cfg);
        assert_eq!(untrusted.client_ip, "198.51.100.9".parse::<IpAddr>().unwrap());

        // Trusted Docker proxy resolves rightmost untrusted IP
        let trusted_pub = resolve_client_addr(&headers, "172.18.0.2".parse().unwrap(), &cfg);
        assert_eq!(trusted_pub.client_ip, "203.0.113.77".parse::<IpAddr>().unwrap());
        assert!(!trusted_pub.missing_proxy_header);

        // LAN client behind trusted proxy resolves via X-Real-IP even when 192.168.0.0/16 is trusted
        let mut lan_headers = HeaderMap::new();
        lan_headers.insert("x-forwarded-for", HeaderValue::from_static("192.168.1.25"));
        lan_headers.insert("x-real-ip", HeaderValue::from_static("192.168.1.25"));
        let trusted_lan = resolve_client_addr(&lan_headers, "172.18.0.2".parse().unwrap(), &cfg);
        assert_eq!(trusted_lan.client_ip, "192.168.1.25".parse::<IpAddr>().unwrap());

        // Trusted proxy without forwarded headers flags missing_proxy_header
        let missing = resolve_client_addr(&HeaderMap::new(), "172.18.0.2".parse().unwrap(), &cfg);
        assert_eq!(missing.client_ip, "172.18.0.2".parse::<IpAddr>().unwrap());
        assert!(missing.missing_proxy_header);

        // Specific reverse proxy IP (192.168.1.253) + Docker NAT hop (172.19.0.1) resolves LAN client
        let specific_cfg = test_config("127.0.0.1/32,172.16.0.0/12,192.168.1.253/32");
        let mut hop_headers = HeaderMap::new();
        hop_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("192.168.1.50, 172.19.0.1"),
        );
        hop_headers.insert("x-real-ip", HeaderValue::from_static("172.19.0.1"));
        let resolved = resolve_client_addr(&hop_headers, "192.168.1.253".parse().unwrap(), &specific_cfg);
        assert_eq!(resolved.client_ip, "192.168.1.50".parse::<IpAddr>().unwrap());

        // Spoofed X-Real-IP cannot override X-Forwarded-For when all XFF entries are trusted
        let mut spoof_headers = HeaderMap::new();
        spoof_headers.insert("x-forwarded-for", HeaderValue::from_static("192.168.1.25"));
        spoof_headers.insert("x-real-ip", HeaderValue::from_static("8.8.8.8"));
        let spoof_res = resolve_client_addr(&spoof_headers, "172.18.0.2".parse().unwrap(), &cfg);
        assert_eq!(spoof_res.client_ip, "192.168.1.25".parse::<IpAddr>().unwrap());
    }
}

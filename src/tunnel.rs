use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::stream::SplitStream;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use crate::policy::{TargetAllowlist, resolve_and_validate_target};

pub const MAX_HTTP_PACKET_SIZE: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_WS_MESSAGE_SIZE: usize = MAX_HTTP_PACKET_SIZE; // 4 MiB
pub const MAX_INBOUND_BUFFER_SIZE: usize = MAX_HTTP_PACKET_SIZE + 8; // 4 MiB + 8-byte lookahead header
const MAX_RDP_READ_BUFFER: usize = 256 * 1024;
const MAX_CHANNELS_PER_TUNNEL: usize = 5;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const OUTBOUND_SEND_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_PORT: u16 = 3391;

pub enum InboundSource {
    Http(Incoming),
    WebSocket(SplitStream<WebSocketStream<TokioIo<Upgraded>>>),
    #[cfg(test)]
    TestChunks(std::collections::VecDeque<Bytes>),
}

struct PacketReader {
    source: InboundSource,
    buf: BytesMut,
    eof: bool,
    ws_activity: Option<Arc<Notify>>,
}

impl PacketReader {
    fn new(source: InboundSource, ws_activity: Option<Arc<Notify>>) -> Self {
        Self {
            source,
            buf: BytesMut::with_capacity(8192),
            eof: false,
            ws_activity,
        }
    }

    fn append_bounded(&mut self, chunk: &[u8]) -> io::Result<()> {
        let new_len = self.buf.len().checked_add(chunk.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "inbound buffer size overflow")
        })?;
        if new_len > MAX_INBOUND_BUFFER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inbound buffer exceeded maximum packet limit",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    async fn read_more(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        match &mut self.source {
            InboundSource::Http(incoming) => {
                while let Some(frame_res) = incoming.frame().await {
                    let frame = frame_res.map_err(|e| io::Error::other(format!("http body error: {e}")))?;
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            self.append_bounded(&data)?;
                            return Ok(true);
                        }
                    }
                }
                self.eof = true;
                Ok(false)
            }
            InboundSource::WebSocket(ws_rx) => {
                use futures_util::StreamExt;
                while let Some(msg_res) = ws_rx.next().await {
                    let msg = msg_res.map_err(|e| io::Error::other(format!("websocket read error: {e}")))?;
                    match msg {
                        Message::Binary(data) => {
                            if let Some(notify) = &self.ws_activity {
                                notify.notify_one();
                            }
                            let slice: &[u8] = data.as_ref();
                            if slice.len() > MAX_WS_MESSAGE_SIZE {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "websocket message too large",
                                ));
                            }
                            if !slice.is_empty() {
                                self.append_bounded(slice)?;
                                return Ok(true);
                            }
                        }
                        Message::Close(_) => {
                            self.eof = true;
                            return Ok(false);
                        }
                        Message::Ping(_) | Message::Pong(_) => {
                            if let Some(notify) = &self.ws_activity {
                                notify.notify_one();
                            }
                            continue;
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected non-binary websocket frame",
                            ));
                        }
                    }
                }
                self.eof = true;
                Ok(false)
            }
            #[cfg(test)]
            InboundSource::TestChunks(chunks) => {
                while let Some(chunk) = chunks.pop_front() {
                    if !chunk.is_empty() {
                        self.append_bounded(&chunk)?;
                        return Ok(true);
                    }
                }
                self.eof = true;
                Ok(false)
            }
        }
    }

    async fn read_exact(&mut self, len: usize) -> io::Result<Bytes> {
        while self.buf.len() < len {
            if !self.read_more().await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading MS-TSGU packet",
                ));
            }
        }
        Ok(self.buf.split_to(len).freeze())
    }

    async fn read_packet(&mut self) -> io::Result<(u8, Bytes)> {
        let header = self.read_exact(8).await?;
        let ptype = header[0];
        let total_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if !(8..=MAX_HTTP_PACKET_SIZE).contains(&total_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MS-TSGU packet length: {total_len}"),
            ));
        }
        let body = self.read_exact(total_len - 8).await?;
        Ok((ptype, body))
    }
}

async fn write_http_packet(out: &mpsc::Sender<Bytes>, ptype: u8, body: &[u8]) -> io::Result<()> {
    let total_len = 8usize
        .checked_add(body.len())
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;

    let mut pkt = BytesMut::with_capacity(8 + body.len());
    pkt.extend_from_slice(&[ptype, 0, 0, 0]);
    pkt.extend_from_slice(&total_len.to_le_bytes());
    pkt.extend_from_slice(body);

    match tokio::time::timeout(OUTBOUND_SEND_TIMEOUT, out.send(pkt.freeze())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "outbound stream closed")),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "outbound send timeout (stalled client)",
        )),
    }
}

fn parse_channel_target(body: &[u8]) -> io::Result<(String, u16)> {
    if body.len() < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "channel request packet too short",
        ));
    }
    let port = u16::from_le_bytes([body[2], body[3]]);

    let mut code_units = Vec::with_capacity((body.len() - 8) / 2);
    for chunk in body[8..].chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        code_units.push(unit);
    }
    let host = String::from_utf16(&code_units)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 target host"))?;
    Ok((host.trim().to_string(), port))
}

async fn wait_notify(notify: Option<&Notify>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

async fn read_packet_with_timeout(
    reader: &mut PacketReader,
    timeout_dur: Duration,
    ws_dead: Option<&Notify>,
) -> io::Result<(u8, Bytes)> {
    tokio::select! {
        _ = wait_notify(ws_dead) => {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "websocket keepalive timeout"))
        }
        res = tokio::time::timeout(timeout_dur, reader.read_packet()) => {
            match res {
                Ok(pkt) => pkt,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "tunnel idle timeout")),
            }
        }
    }
}

pub async fn run_tunnel(
    source: InboundSource,
    out_tx: mpsc::Sender<Bytes>,
    allowlist: TargetAllowlist,
    username: String,
    client_ip: IpAddr,
    conn_id: String,
    debug: bool,
    ws_activity: Option<Arc<Notify>>,
    ws_dead: Option<Arc<Notify>>,
) -> io::Result<()> {
    let mut reader = PacketReader::new(source, ws_activity);

    // 1. HTTP_HANDSHAKE_REQUEST (0x01) -> HTTP_HANDSHAKE_RESPONSE (0x02)
    let (ptype, _) = read_packet_with_timeout(&mut reader, HANDSHAKE_TIMEOUT, ws_dead.as_deref()).await?;
    if ptype != 0x01 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected handshake request (0x01), got {ptype:#x}"),
        ));
    }
    let handshake_resp = [
        0u8, 0, 0, 0, // error code
        1, 0, // major, minor version
        0, 0, // server version
        0, 0, // ExtendedAuth
    ];
    write_http_packet(&out_tx, 0x02, &handshake_resp).await?;

    // 2. HTTP_TUNNEL_CREATE_REQUEST (0x04) -> HTTP_TUNNEL_CREATE_RESPONSE (0x05)
    let (ptype, _) = read_packet_with_timeout(&mut reader, HANDSHAKE_TIMEOUT, ws_dead.as_deref()).await?;
    if ptype != 0x04 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected tunnel create (0x04), got {ptype:#x}"),
        ));
    }
    let tunnel_resp = [
        0u8, 0, // server version
        0, 0, 0, 0, // status code
        3, 0, // fields present (tunnel id + caps)
        0, 0, // reserved
        0x0a, 0, 0, 0, // tunnel id
        0x3f, 0, 0, 0, // caps flag
    ];
    write_http_packet(&out_tx, 0x05, &tunnel_resp).await?;

    // 3. HTTP_TUNNEL_AUTH_REQUEST (0x06) -> HTTP_TUNNEL_AUTH_RESPONSE (0x07)
    let (ptype, _) = read_packet_with_timeout(&mut reader, HANDSHAKE_TIMEOUT, ws_dead.as_deref()).await?;
    if ptype != 0x06 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected tunnel auth (0x06), got {ptype:#x}"),
        ));
    }
    let auth_resp = [
        0u8, 0, 0, 0, // error code
        0x07, 0, // flags
        0, 0, // reserved
        0, 0, 0, 0x80, // redir flags
        0, 0, 0, 0, // idle timeout
        0, 0, // HTTP blob len
    ];
    write_http_packet(&out_tx, 0x07, &auth_resp).await?;

    // 4. Channel loop (1 active RDP channel at a time, capped against target brute-force)
    let mut channel_count = 0usize;
    loop {
        let (ptype, body) = match read_packet_with_timeout(&mut reader, TUNNEL_IDLE_TIMEOUT, ws_dead.as_deref()).await {
            Ok(pkt) => pkt,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                eprintln!("[SESSION] IDLE_TIMEOUT client_ip={client_ip} user={username:?} conn_id={conn_id}");
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if ptype != 0x08 {
            return Ok(());
        }
        channel_count += 1;
        if channel_count > MAX_CHANNELS_PER_TUNNEL {
            eprintln!(
                "[SECURITY] MAX_CHANNELS_EXCEEDED client_ip={client_ip} user={username:?} conn_id={conn_id} count={channel_count}"
            );
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "maximum channels per tunnel exceeded",
            ));
        }

        let (target_host, port) = parse_channel_target(&body)?;
        let dial_addr = resolve_and_validate_target(&allowlist, &target_host, port)
            .await
            .map_err(|reason| {
                eprintln!(
                    "[POLICY] BLOCKED client_ip={client_ip} user={username:?} target={target_host:?}:{port} conn_id={conn_id} reason={reason:?}"
                );
                io::Error::new(io::ErrorKind::PermissionDenied, reason)
            })?;

        let mut rand_cookie = [0u8; 20];
        getrandom::fill(&mut rand_cookie)
            .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;

        let mut channel_resp = Vec::with_capacity(16 + rand_cookie.len());
        channel_resp.extend_from_slice(&[
            0, 0, 0, 0, // error code
            7, 0, // fields present
            0, 0, // reserved
            1, 0, 0, 0, // channel id
        ]);
        channel_resp.extend_from_slice(&UDP_PORT.to_le_bytes());
        channel_resp.extend_from_slice(&20u16.to_le_bytes());
        channel_resp.extend_from_slice(&rand_cookie);
        write_http_packet(&out_tx, 0x09, &channel_resp).await?;

        let rdp_stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(dial_addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "RDP dial timeout"))??;
        let _ = rdp_stream.set_nodelay(true);

        eprintln!(
            "[TUNNEL] OPEN client_ip={client_ip} user={username:?} target={target_host}:{port} resolved={dial_addr} conn_id={conn_id}"
        );

        let (mut rdp_read, mut rdp_write) = rdp_stream.into_split();
        let out_tx_clone = out_tx.clone();
        let tunnel_start = Instant::now();
        let last_activity_ms = Arc::new(AtomicU64::new(0));
        let last_activity_rdp = Arc::clone(&last_activity_ms);

        let mut rdp_to_out = tokio::spawn(async move {
            let mut stuck = BytesMut::with_capacity(65536);
            let mut buf = vec![0u8; 65536];
            loop {
                let n = rdp_read.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                last_activity_rdp.store(tunnel_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                if stuck.len().saturating_add(n) > MAX_RDP_READ_BUFFER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "RDP read buffer overflow",
                    ));
                }
                stuck.extend_from_slice(&buf[..n]);

                while stuck.len() >= 5 {
                    let mut real_size = ((stuck[2] as usize) << 8) | (stuck[3] as usize);
                    real_size &= 0x3fff;
                    if (stuck[1] & 0x80) != 0 {
                        real_size = (((stuck[1] & 0x7f) as usize) << 8) | (stuck[2] as usize);
                    }
                    if stuck[1] == 0x03 && stuck[2] == 0x03 {
                        real_size = (((stuck[3] as usize) << 8) | (stuck[4] as usize)) + 5;
                    }
                    if real_size == 0 || real_size > 0xffff {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid RDP frame size: {real_size}"),
                        ));
                    }
                    if stuck.len() < real_size {
                        break;
                    }

                    let frame = stuck.split_to(real_size);
                    let mut payload = BytesMut::with_capacity(2 + real_size);
                    payload.extend_from_slice(&(real_size as u16).to_le_bytes());
                    payload.extend_from_slice(&frame);
                    write_http_packet(&out_tx_clone, 0x0a, &payload).await?;
                }
            }
        });

        let idle_sleep = tokio::time::sleep(TUNNEL_IDLE_TIMEOUT);
        tokio::pin!(idle_sleep);
        let mut channel_closed = false;
        while !channel_closed {
            tokio::select! {
                _ = wait_notify(ws_dead.as_deref()) => {
                    rdp_to_out.abort();
                    let _ = rdp_write.shutdown().await;
                    eprintln!("[SESSION] WS_KEEPALIVE_TIMEOUT client_ip={client_ip} user={username:?} conn_id={conn_id}");
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "websocket keepalive timeout"));
                }
                _ = &mut idle_sleep => {
                    let last_ms = last_activity_ms.load(Ordering::Relaxed);
                    let now_ms = tunnel_start.elapsed().as_millis() as u64;
                    let elapsed = Duration::from_millis(now_ms.saturating_sub(last_ms));
                    if elapsed >= TUNNEL_IDLE_TIMEOUT {
                        rdp_to_out.abort();
                        let _ = rdp_write.shutdown().await;
                        eprintln!("[SESSION] IDLE_TIMEOUT client_ip={client_ip} user={username:?} conn_id={conn_id}");
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "tunnel idle timeout"));
                    }
                    idle_sleep
                        .as_mut()
                        .reset(Instant::now() + TUNNEL_IDLE_TIMEOUT.saturating_sub(elapsed));
                }
                res = &mut rdp_to_out => {
                    if debug {
                        eprintln!("[DEBUG] rdp_to_out finished client_ip={client_ip} user={username:?} conn_id={conn_id}");
                    }
                    match res {
                        Ok(Ok(())) => return Ok(()),
                        Ok(Err(e)) => return Err(e),
                        Err(e) => return Err(io::Error::other(format!("rdp task join error: {e}"))),
                    }
                }
                pkt = reader.read_packet() => {
                    last_activity_ms.store(tunnel_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    idle_sleep.as_mut().reset(Instant::now() + TUNNEL_IDLE_TIMEOUT);
                    let (ptype, body) = match pkt {
                        Ok(p) => p,
                        Err(e) => {
                            rdp_to_out.abort();
                            let _ = rdp_write.shutdown().await;
                            return Err(e);
                        }
                    };
                    if ptype == 0x0a {
                        if body.len() < 2 {
                            rdp_to_out.abort();
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "data packet too short"));
                        }
                        let size = u16::from_le_bytes([body[0], body[1]]) as usize;
                        if size == 0 || size + 2 > body.len() {
                            rdp_to_out.abort();
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid data payload length"));
                        }
                        if let Err(e) = rdp_write.write_all(&body[2..2 + size]).await {
                            rdp_to_out.abort();
                            return Err(e);
                        }
                    } else if ptype == 0x10 {
                        rdp_to_out.abort();
                        let _ = rdp_write.shutdown().await;
                        write_http_packet(&out_tx, 0x11, &[0, 0, 0, 0]).await?;
                        eprintln!("[TUNNEL] CLOSE client_ip={client_ip} user={username:?} conn_id={conn_id}");
                        channel_closed = true;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf16le_channel_target() {
        let mut body = vec![0u8; 8];
        body[2..4].copy_from_slice(&3389u16.to_le_bytes());
        for ch in "10.0.10.20".encode_utf16() {
            body.extend_from_slice(&ch.to_le_bytes());
        }
        body.extend_from_slice(&[0, 0]);
        let (host, port) = parse_channel_target(&body).unwrap();
        assert_eq!(host, "10.0.10.20");
        assert_eq!(port, 3389);
    }

    #[tokio::test]
    async fn rejects_inbound_chunks_exceeding_max_buffer_before_extending() {
        let mut hdr = vec![0x0au8, 0, 0, 0];
        hdr.extend_from_slice(&(MAX_HTTP_PACKET_SIZE as u32).to_le_bytes());

        let mut chunks = std::collections::VecDeque::new();
        let mut first = Vec::with_capacity(8 + 2 * 1024 * 1024);
        first.extend_from_slice(&hdr);
        first.resize(8 + 2 * 1024 * 1024, 0x41);
        chunks.push_back(Bytes::from(first));
        // Second chunk pushes buffered payload past MAX_INBOUND_BUFFER_SIZE (4 MiB + 8)
        chunks.push_back(Bytes::from(vec![0x42u8; 2 * 1024 * 1024 + 64]));

        let mut reader = PacketReader::new(InboundSource::TestChunks(chunks), None);
        let err = reader.read_packet().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(reader.buf.len() <= MAX_INBOUND_BUFFER_SIZE);
    }

    #[tokio::test]
    async fn rejects_oversized_packet_length_header() {
        let mut hdr = vec![0x0au8, 0, 0, 0];
        hdr.extend_from_slice(&((MAX_HTTP_PACKET_SIZE as u32) + 1).to_le_bytes());

        let mut chunks = std::collections::VecDeque::new();
        chunks.push_back(Bytes::from(hdr));

        let mut reader = PacketReader::new(InboundSource::TestChunks(chunks), None);
        let err = reader.read_packet().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use rand::RngCore as _;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpSocket, TcpStream, lookup_host},
    sync::watch,
};

use super::global_ctx::{ArcGlobalCtx, GlobalCtxEvent};
use crate::tunnel::build_url_from_socket_addr;

/// Default STUN servers verified to support RFC 5389 over TCP in Chongqing Mobile CGNAT.
pub const DEFAULT_TCP_STUN_KEEPALIVE_SERVERS: &[&str] = &[
    "fwa.lifesizecloud.com:3478",
    "stun.antisip.com:3478",
    "stunserver2025.stunprotocol.org:3478",
    "stun.freeswitch.org:3478",
];

pub const DEFAULT_KEEPALIVE_INTERVAL_SECS: u32 = 25;
pub const MIN_KEEPALIVE_INTERVAL_SECS: u32 = 5;
pub const MAX_KEEPALIVE_INTERVAL_SECS: u32 = 300;

const DEFAULT_STUN_PORT: u16 = 3478;
const STUN_HEADER_SIZE: usize = 20;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST_TYPE: u16 = 0x0001;
const STUN_BINDING_SUCCESS_TYPE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const MAX_TCP_FRAME_BYTES: usize = 4096;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const ADDR_IN_USE_RETRY_DELAY: Duration = Duration::from_secs(2);
const MAX_ADDR_IN_USE_RETRIES: u32 = 4;
const MAX_UNANSWERED_PROBES: u32 = 3;
const MAX_CONSECUTIVE_CONNECT_FAILURES: u32 = 2;
const STALE_CLEAR_FAILURE_THRESHOLD: u32 = 3;
const ROUND_BACKOFF_SECS: &[u64] = &[3, 6, 12, 30];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunFrameError {
    InvalidHeaderType(u16),
    FrameTooLarge(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunParseError {
    TooShort,
    InvalidHeaderType(u16),
    UnexpectedMessageType(u16),
    TransactionIdMismatch,
    TruncatedBody,
    NoValidMappedAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeError {
    Timeout,
    Eof,
    Reset,
    Io(String),
    FramingLost,
    InvalidResponse(StunParseError),
}

pub fn default_tcp_stun_servers() -> Vec<String> {
    DEFAULT_TCP_STUN_KEEPALIVE_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn clamp_keepalive_interval(seconds: u32) -> Duration {
    let clamped = if seconds == 0 {
        DEFAULT_KEEPALIVE_INTERVAL_SECS
    } else {
        seconds.clamp(MIN_KEEPALIVE_INTERVAL_SECS, MAX_KEEPALIVE_INTERVAL_SECS)
    };
    Duration::from_secs(clamped as u64)
}

pub fn generate_transaction_id() -> [u8; 12] {
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    tx_id
}

pub fn encode_binding_request(tx_id: [u8; 12]) -> [u8; STUN_HEADER_SIZE] {
    let mut buf = [0u8; STUN_HEADER_SIZE];
    buf[0..2].copy_from_slice(&STUN_BINDING_REQUEST_TYPE.to_be_bytes());
    buf[2..4].copy_from_slice(&0u16.to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    buf[8..20].copy_from_slice(&tx_id);
    buf
}

pub fn stun_frame_len(header: &[u8]) -> Result<Option<usize>, StunFrameError> {
    if header.len() < STUN_HEADER_SIZE {
        return Ok(None);
    }

    let raw_type = u16::from_be_bytes([header[0], header[1]]);
    if (raw_type & 0xC000) != 0 {
        return Err(StunFrameError::InvalidHeaderType(raw_type));
    }

    let body_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    let total_len = STUN_HEADER_SIZE + body_len;
    if total_len > MAX_TCP_FRAME_BYTES {
        return Err(StunFrameError::FrameTooLarge(total_len));
    }

    Ok(Some(total_len))
}

fn is_usable_mapped_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_broadcast() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn parse_address_attribute(
    val: &[u8],
    xor_mapped: bool,
    tx_id: &[u8; 12],
) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }

    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_mapped {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };
    if port == 0 {
        return None;
    }

    match family {
        0x01 => {
            if val.len() < 8 {
                return None;
            }
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = if xor_mapped {
                Ipv4Addr::from(raw_ip ^ STUN_MAGIC_COOKIE)
            } else {
                Ipv4Addr::from(raw_ip)
            };
            let addr = IpAddr::V4(ip);
            is_usable_mapped_ip(addr).then_some(SocketAddr::new(addr, port))
        }
        0x02 => {
            if val.len() < 20 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&val[4..20]);
            if xor_mapped {
                let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    bytes[i] ^= magic_bytes[i];
                }
                for i in 0..12 {
                    bytes[4 + i] ^= tx_id[i];
                }
            }
            let ip = Ipv6Addr::from(bytes);
            let addr = IpAddr::V6(ip);
            is_usable_mapped_ip(addr).then_some(SocketAddr::new(addr, port))
        }
        _ => None,
    }
}

pub fn parse_binding_response(
    frame: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<SocketAddr, StunParseError> {
    if frame.len() < STUN_HEADER_SIZE {
        return Err(StunParseError::TooShort);
    }

    let raw_type = u16::from_be_bytes([frame[0], frame[1]]);
    if (raw_type & 0xC000) != 0 {
        return Err(StunParseError::InvalidHeaderType(raw_type));
    }
    if raw_type != STUN_BINDING_SUCCESS_TYPE {
        return Err(StunParseError::UnexpectedMessageType(raw_type));
    }

    let msg_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    let end = STUN_HEADER_SIZE + msg_len;
    if frame.len() < end {
        return Err(StunParseError::TruncatedBody);
    }

    let magic_cookie = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
    let is_rfc5389 = magic_cookie == STUN_MAGIC_COOKIE;

    let mut frame_tx_id = [0u8; 12];
    frame_tx_id.copy_from_slice(&frame[8..20]);
    if &frame_tx_id != expected_tx_id {
        return Err(StunParseError::TransactionIdMismatch);
    }

    let mut xor_mapped = None;
    let mut mapped = None;
    let mut offset = STUN_HEADER_SIZE;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        let attr_len = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let attr_val = &frame[offset..offset + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS if is_rfc5389 => {
                if let Some(addr) = parse_address_attribute(attr_val, true, &frame_tx_id) {
                    xor_mapped = Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if mapped.is_none() {
                    mapped = parse_address_attribute(attr_val, false, &frame_tx_id);
                }
            }
            _ => {}
        }

        // RFC 5389 pads attributes on 4-byte boundaries.
        offset += (attr_len + 3) & !3;
    }

    xor_mapped
        .or(mapped)
        .ok_or(StunParseError::NoValidMappedAddress)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerEntry {
    raw: String,
    host: String,
    port: u16,
    tcp_unsupported: bool,
}

fn parse_server_entry(raw: &str) -> Option<ServerEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Only IPv4 / hostname STUN servers are supported for IPv4 TCP keepalive.
    if trimmed.starts_with('[') {
        return None;
    }

    let (host, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        let Ok(port) = p.parse::<u16>() else {
            return None;
        };
        if port == 0 {
            return None;
        }
        (h.trim(), port)
    } else {
        (trimmed, DEFAULT_STUN_PORT)
    };

    if host.is_empty() {
        return None;
    }

    Some(ServerEntry {
        raw: trimmed.to_string(),
        host: host.to_string(),
        port,
        tcp_unsupported: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RotateAction {
    RetrySame { delay: Duration },
    SwitchServer { new_index: usize, delay: Duration },
    ResetAndBackoff { new_index: usize, delay: Duration },
}

#[derive(Debug)]
struct ServerRotator {
    servers: Vec<ServerEntry>,
    current_idx: usize,
    addr_in_use_retries: u32,
    consecutive_connect_failures: u32,
    unanswered_probes: u32,
    round_backoff_idx: usize,
}

impl ServerRotator {
    fn from_strings(raw_servers: &[String]) -> Option<Self> {
        let servers: Vec<ServerEntry> = raw_servers
            .iter()
            .filter_map(|s| parse_server_entry(s))
            .collect();
        if servers.is_empty() {
            return None;
        }
        Some(Self {
            servers,
            current_idx: 0,
            addr_in_use_retries: 0,
            consecutive_connect_failures: 0,
            unanswered_probes: 0,
            round_backoff_idx: 0,
        })
    }

    fn current(&self) -> &ServerEntry {
        &self.servers[self.current_idx]
    }

    fn record_success(&mut self) {
        self.addr_in_use_retries = 0;
        self.consecutive_connect_failures = 0;
        self.unanswered_probes = 0;
        self.round_backoff_idx = 0;
    }

    fn on_addr_in_use(&mut self) -> RotateAction {
        if self.addr_in_use_retries < MAX_ADDR_IN_USE_RETRIES {
            self.addr_in_use_retries += 1;
            return RotateAction::RetrySame {
                delay: ADDR_IN_USE_RETRY_DELAY,
            };
        }
        self.addr_in_use_retries = 0;
        // Local 4-tuple collision must never blacklist a TCP STUN server as unsupported.
        self.advance_to_next(false)
    }

    fn on_established_connection_lost(&mut self) -> RotateAction {
        self.addr_in_use_retries = 0;
        self.consecutive_connect_failures = 0;
        self.unanswered_probes = 0;
        RotateAction::RetrySame {
            delay: RECONNECT_DELAY,
        }
    }

    fn on_connection_refused(&mut self) -> RotateAction {
        self.addr_in_use_retries = 0;
        self.advance_to_next(true)
    }

    fn on_unanswered_probe(&mut self, server_answered_before: bool) -> RotateAction {
        if server_answered_before {
            // Half-open keepalive timeout on a server that already answered: rebuild quickly on the same server.
            return self.on_established_connection_lost();
        }
        self.unanswered_probes += 1;
        if self.unanswered_probes < MAX_UNANSWERED_PROBES {
            return RotateAction::RetrySame {
                delay: RECONNECT_DELAY,
            };
        }
        self.unanswered_probes = 0;
        self.advance_to_next(true)
    }

    fn on_transient_failure(&mut self) -> RotateAction {
        self.addr_in_use_retries = 0;
        self.consecutive_connect_failures += 1;
        if self.consecutive_connect_failures < MAX_CONSECUTIVE_CONNECT_FAILURES {
            return RotateAction::RetrySame {
                delay: RECONNECT_DELAY,
            };
        }
        self.consecutive_connect_failures = 0;
        self.advance_to_next(false)
    }

    fn advance_to_next(&mut self, mark_current_unsupported: bool) -> RotateAction {
        if mark_current_unsupported {
            self.servers[self.current_idx].tcp_unsupported = true;
        }
        self.consecutive_connect_failures = 0;
        self.unanswered_probes = 0;

        let len = self.servers.len();
        for offset in 1..=len {
            let candidate = (self.current_idx + offset) % len;
            if !self.servers[candidate].tcp_unsupported {
                let wrapped = candidate <= self.current_idx;
                self.current_idx = candidate;
                if wrapped {
                    return RotateAction::ResetAndBackoff {
                        new_index: self.current_idx,
                        delay: self.next_round_backoff(),
                    };
                }
                return RotateAction::SwitchServer {
                    new_index: self.current_idx,
                    delay: RECONNECT_DELAY,
                };
            }
        }

        for entry in &mut self.servers {
            entry.tcp_unsupported = false;
        }
        self.current_idx = 0;
        RotateAction::ResetAndBackoff {
            new_index: 0,
            delay: self.next_round_backoff(),
        }
    }

    fn next_round_backoff(&mut self) -> Duration {
        let idx = self
            .round_backoff_idx
            .min(ROUND_BACKOFF_SECS.len().saturating_sub(1));
        let secs = ROUND_BACKOFF_SECS[idx];
        if self.round_backoff_idx + 1 < ROUND_BACKOFF_SECS.len() {
            self.round_backoff_idx += 1;
        }
        Duration::from_secs(secs)
    }
}

fn is_addr_in_use(err: &io::Error) -> bool {
    err.kind() == ErrorKind::AddrInUse || err.raw_os_error() == Some(10048)
}

fn is_connection_refused(err: &io::Error) -> bool {
    err.kind() == ErrorKind::ConnectionRefused || err.raw_os_error() == Some(10061)
}

async fn resolve_server_ipv4(host: &str, port: u16) -> io::Result<SocketAddrV4> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(SocketAddrV4::new(ip, port));
    }

    let addrs = lookup_host((host, port)).await?;
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            return Ok(v4);
        }
    }
    Err(io::Error::new(
        ErrorKind::AddrNotAvailable,
        format!("no ipv4 address resolved for {host}:{port}"),
    ))
}

async fn connect_from_local_port(
    local_bind_addr: SocketAddrV4,
    remote_addr: SocketAddrV4,
    timeout_dur: Duration,
) -> io::Result<TcpStream> {
    // Use socket2 directly without OS/HTTP proxy so the TCP SYN leaves from local_bind_addr.port()
    // through the same NAT path as peer traffic.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    socket.set_reuse_port(true)?;
    socket.set_nodelay(true)?;
    socket.bind(&SockAddr::from(local_bind_addr))?;

    let tokio_sock = TcpSocket::from_std_stream(socket.into());
    let stream = tokio::time::timeout(timeout_dur, tokio_sock.connect(SocketAddr::V4(remote_addr)))
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "tcp stun connect timeout"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn send_and_read_binding(
    stream: &mut TcpStream,
    read_buf: &mut Vec<u8>,
    timeout_dur: Duration,
) -> Result<SocketAddr, ProbeError> {
    let tx_id = generate_transaction_id();
    let req = encode_binding_request(tx_id);

    tokio::time::timeout(timeout_dur, stream.write_all(&req))
        .await
        .map_err(|_| ProbeError::Timeout)?
        .map_err(map_io_probe_err)?;

    let deadline = tokio::time::Instant::now() + timeout_dur;
    loop {
        if let Some(frame_len) =
            stun_frame_len(read_buf).map_err(|_| ProbeError::FramingLost)?
        {
            if read_buf.len() >= frame_len {
                let frame: Vec<u8> = read_buf.drain(..frame_len).collect();
                match parse_binding_response(&frame, &tx_id) {
                    Ok(addr) => return Ok(addr),
                    Err(StunParseError::TransactionIdMismatch) => continue,
                    Err(err) => return Err(ProbeError::InvalidResponse(err)),
                }
            }
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(ProbeError::Timeout);
        }

        let mut chunk = [0u8; 1024];
        let n = tokio::time::timeout(deadline - now, stream.read(&mut chunk))
            .await
            .map_err(|_| ProbeError::Timeout)?
            .map_err(map_io_probe_err)?;
        if n == 0 {
            return Err(ProbeError::Eof);
        }
        read_buf.extend_from_slice(&chunk[..n]);
    }
}

fn map_io_probe_err(err: io::Error) -> ProbeError {
    match err.kind() {
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            ProbeError::Reset
        }
        ErrorKind::TimedOut => ProbeError::Timeout,
        _ => ProbeError::Io(err.to_string()),
    }
}

async fn wait_or_cancel(delay: Duration, cancel: &mut watch::Receiver<bool>) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => false,
        res = cancel.changed() => res.is_err() || *cancel.borrow(),
    }
}

fn update_mapped_endpoint(
    global_ctx: &ArcGlobalCtx,
    local_listener: &url::Url,
    current_mapped: &mut Option<url::Url>,
    new_addr: SocketAddr,
    server: &str,
) {
    let mapped_url = build_url_from_socket_addr(&new_addr.to_string(), "tcp");
    if current_mapped.as_ref() != Some(&mapped_url) {
        let old = current_mapped.replace(mapped_url.clone());
        global_ctx.set_dynamic_mapped_listener(local_listener.clone(), mapped_url.clone());
        global_ctx.issue_event(GlobalCtxEvent::ListenerPortMappingEstablished {
            local_listener: local_listener.clone(),
            mapped_listener: mapped_url.clone(),
            backend: "tcp-stun".to_string(),
        });
        tracing::info!(
            %local_listener,
            old_mapped_listener = ?old.as_ref().map(|u| u.as_str()),
            new_mapped_listener = %mapped_url,
            stun_server = %server,
            "tcp stun mapped public listener updated"
        );
    } else {
        tracing::debug!(
            %local_listener,
            mapped_listener = %mapped_url,
            stun_server = %server,
            "tcp stun keepalive refreshed"
        );
    }
}

fn clear_stale_mapped_endpoint(
    global_ctx: &ArcGlobalCtx,
    local_listener: &url::Url,
    current_mapped: &mut Option<url::Url>,
    reason: &str,
) {
    if let Some(old) = current_mapped.take() {
        global_ctx.remove_dynamic_mapped_listener(local_listener);
        tracing::warn!(
            %local_listener,
            expired_mapped_listener = %old,
            reason,
            "removed stale dynamic tcp stun mapped listener"
        );
    }
}

pub async fn run_tcp_stun_keepalive(
    global_ctx: ArcGlobalCtx,
    local_listener: url::Url,
    local_bind_addr: SocketAddrV4,
    servers: Vec<String>,
    keepalive_interval: Duration,
    mut cancel: watch::Receiver<bool>,
) {
    let Some(mut rotator) = ServerRotator::from_strings(&servers) else {
        tracing::warn!(
            %local_listener,
            "tcp stun keepalive enabled but no valid tcp stun servers configured"
        );
        return;
    };

    tracing::info!(
        %local_listener,
        %local_bind_addr,
        interval_secs = keepalive_interval.as_secs(),
        server_count = rotator.servers.len(),
        "starting fixed-port tcp stun keepalive"
    );

    let mut current_mapped: Option<url::Url> = None;
    let mut consecutive_failures: u32 = 0;
    let mut last_success_at: Option<Instant> = None;
    let stale_timeout = keepalive_interval.saturating_mul(3);

    loop {
        if *cancel.borrow() {
            break;
        }

        let server = rotator.current().clone();
        let remote_addr = match tokio::select! {
            res = resolve_server_ipv4(&server.host, server.port) => res,
            res = cancel.changed() => {
                if res.is_err() || *cancel.borrow() {
                    break;
                }
                continue;
            }
        } {
            Ok(addr) => addr,
            Err(err) => {
                consecutive_failures += 1;
                tracing::warn!(
                    %local_listener,
                    stun_server = %server.raw,
                    ?err,
                    "failed to resolve tcp stun server"
                );
                if consecutive_failures >= STALE_CLEAR_FAILURE_THRESHOLD
                    || last_success_at.is_some_and(|t| t.elapsed() >= stale_timeout)
                {
                    clear_stale_mapped_endpoint(
                        &global_ctx,
                        &local_listener,
                        &mut current_mapped,
                        "dns resolution failed",
                    );
                }
                let action = rotator.on_transient_failure();
                let delay = match action {
                    RotateAction::RetrySame { delay }
                    | RotateAction::SwitchServer { delay, .. }
                    | RotateAction::ResetAndBackoff { delay, .. } => delay,
                };
                if wait_or_cancel(delay, &mut cancel).await {
                    break;
                }
                continue;
            }
        };

        let mut stream = match tokio::select! {
            res = connect_from_local_port(local_bind_addr, remote_addr, CONNECT_TIMEOUT) => res,
            res = cancel.changed() => {
                if res.is_err() || *cancel.borrow() {
                    break;
                }
                continue;
            }
        } {
            Ok(stream) => stream,
            Err(err) => {
                consecutive_failures += 1;
                let action = if is_addr_in_use(&err) {
                    tracing::debug!(
                        %local_listener,
                        %local_bind_addr,
                        stun_server = %server.raw,
                        ?err,
                        "local 4-tuple still in TIME_WAIT/in-use, retrying same tcp stun server"
                    );
                    rotator.on_addr_in_use()
                } else if is_connection_refused(&err) {
                    tracing::warn!(
                        %local_listener,
                        stun_server = %server.raw,
                        ?err,
                        "tcp stun server refused tcp connection"
                    );
                    rotator.on_connection_refused()
                } else {
                    tracing::warn!(
                        %local_listener,
                        stun_server = %server.raw,
                        ?err,
                        "failed to connect to tcp stun server"
                    );
                    rotator.on_transient_failure()
                };

                if consecutive_failures >= STALE_CLEAR_FAILURE_THRESHOLD
                    || last_success_at.is_some_and(|t| t.elapsed() >= stale_timeout)
                {
                    clear_stale_mapped_endpoint(
                        &global_ctx,
                        &local_listener,
                        &mut current_mapped,
                        "connect failures exceeded threshold",
                    );
                }

                let delay = match action {
                    RotateAction::RetrySame { delay } => delay,
                    RotateAction::SwitchServer { new_index, delay } => {
                        tracing::info!(
                            %local_listener,
                            next_server = %rotator.servers[new_index].raw,
                            "switching to backup tcp stun server"
                        );
                        delay
                    }
                    RotateAction::ResetAndBackoff { new_index, delay } => {
                        tracing::warn!(
                            %local_listener,
                            next_server = %rotator.servers[new_index].raw,
                            backoff_secs = delay.as_secs(),
                            "all tcp stun servers failed, backing off before next round"
                        );
                        delay
                    }
                };
                if wait_or_cancel(delay, &mut cancel).await {
                    break;
                }
                continue;
            }
        };

        let mut read_buf = Vec::with_capacity(512);
        let mut server_answered_on_conn = false;

        loop {
            let probe_res = tokio::select! {
                res = send_and_read_binding(&mut stream, &mut read_buf, PROBE_TIMEOUT) => res,
                res = cancel.changed() => {
                    if res.is_err() || *cancel.borrow() {
                        drop(stream);
                        clear_stale_mapped_endpoint(
                            &global_ctx,
                            &local_listener,
                            &mut current_mapped,
                            "shutdown",
                        );
                        return;
                    }
                    continue;
                }
            };

            match probe_res {
                Ok(SocketAddr::V4(mapped_v4)) => {
                    server_answered_on_conn = true;
                    consecutive_failures = 0;
                    last_success_at = Some(Instant::now());
                    rotator.record_success();
                    update_mapped_endpoint(
                        &global_ctx,
                        &local_listener,
                        &mut current_mapped,
                        SocketAddr::V4(mapped_v4),
                        &server.raw,
                    );

                    if wait_or_cancel(keepalive_interval, &mut cancel).await {
                        drop(stream);
                        clear_stale_mapped_endpoint(
                            &global_ctx,
                            &local_listener,
                            &mut current_mapped,
                            "shutdown",
                        );
                        return;
                    }
                }
                Ok(SocketAddr::V6(_)) => {
                    tracing::warn!(
                        %local_listener,
                        stun_server = %server.raw,
                        "received unexpected ipv6 mapped address from ipv4 tcp stun connection"
                    );
                    drop(stream);
                    break;
                }
                Err(err) => {
                    // Destroy old socket first so the 4-tuple starts tearing down before rebind.
                    drop(stream);
                    consecutive_failures += 1;

                    let action = match err {
                        ProbeError::Timeout | ProbeError::InvalidResponse(_) => {
                            tracing::warn!(
                                %local_listener,
                                stun_server = %server.raw,
                                ?err,
                                server_answered_on_conn,
                                "tcp stun binding probe unanswered or invalid"
                            );
                            rotator.on_unanswered_probe(server_answered_on_conn)
                        }
                        ProbeError::Eof | ProbeError::Reset | ProbeError::FramingLost => {
                            if server_answered_on_conn {
                                tracing::debug!(
                                    %local_listener,
                                    stun_server = %server.raw,
                                    ?err,
                                    "tcp stun keepalive connection closed by peer, will reconnect"
                                );
                                rotator.on_established_connection_lost()
                            } else {
                                tracing::warn!(
                                    %local_listener,
                                    stun_server = %server.raw,
                                    ?err,
                                    "tcp stun connection dropped before answering"
                                );
                                rotator.on_transient_failure()
                            }
                        }
                        ProbeError::Io(ref msg) => {
                            tracing::warn!(
                                %local_listener,
                                stun_server = %server.raw,
                                err = %msg,
                                "tcp stun io error"
                            );
                            if server_answered_on_conn {
                                rotator.on_established_connection_lost()
                            } else {
                                rotator.on_transient_failure()
                            }
                        }
                    };

                    if consecutive_failures >= STALE_CLEAR_FAILURE_THRESHOLD
                        || last_success_at.is_some_and(|t| t.elapsed() >= stale_timeout)
                    {
                        clear_stale_mapped_endpoint(
                            &global_ctx,
                            &local_listener,
                            &mut current_mapped,
                            "keepalive probe failures exceeded threshold",
                        );
                    }

                    let delay = match action {
                        RotateAction::RetrySame { delay } => delay,
                        RotateAction::SwitchServer { new_index, delay } => {
                            tracing::info!(
                                %local_listener,
                                next_server = %rotator.servers[new_index].raw,
                                "switching tcp stun server after probe failures"
                            );
                            delay
                        }
                        RotateAction::ResetAndBackoff { new_index, delay } => {
                            tracing::warn!(
                                %local_listener,
                                next_server = %rotator.servers[new_index].raw,
                                backoff_secs = delay.as_secs(),
                                "all tcp stun servers failed during probe, backing off"
                            );
                            delay
                        }
                    };
                    if wait_or_cancel(delay, &mut cancel).await {
                        clear_stale_mapped_endpoint(
                            &global_ctx,
                            &local_listener,
                            &mut current_mapped,
                            "shutdown",
                        );
                        return;
                    }
                    break;
                }
            }
        }
    }

    clear_stale_mapped_endpoint(
        &global_ctx,
        &local_listener,
        &mut current_mapped,
        "shutdown",
    );
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    };

    use tokio::net::TcpListener;

    use super::*;
    use crate::common::global_ctx::tests::get_mock_global_ctx;

    fn build_stun_response(
        msg_type: u16,
        magic_cookie: u32,
        tx_id: [u8; 12],
        attrs: Vec<(u16, Vec<u8>)>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for (attr_type, val) in attrs {
            body.extend_from_slice(&attr_type.to_be_bytes());
            body.extend_from_slice(&(val.len() as u16).to_be_bytes());
            body.extend_from_slice(&val);
            let pad = (4 - (val.len() % 4)) % 4;
            body.resize(body.len() + pad, 0);
        }
        let mut packet = Vec::with_capacity(STUN_HEADER_SIZE + body.len());
        packet.extend_from_slice(&msg_type.to_be_bytes());
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&magic_cookie.to_be_bytes());
        packet.extend_from_slice(&tx_id);
        packet.extend_from_slice(&body);
        packet
    }

    fn encode_ipv4_attr(addr: SocketAddrV4, xor: bool) -> Vec<u8> {
        let port = if xor {
            addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
        } else {
            addr.port()
        };
        let ip = if xor {
            u32::from(*addr.ip()) ^ STUN_MAGIC_COOKIE
        } else {
            u32::from(*addr.ip())
        };
        let mut out = vec![0x00, 0x01];
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&ip.to_be_bytes());
        out
    }

    #[test]
    fn encode_binding_request_matches_rfc5389() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = encode_binding_request(tx_id);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &tx_id);
        assert_eq!(stun_frame_len(&req).unwrap(), Some(20));
    }

    #[test]
    fn parse_response_prefers_xor_mapped_and_skips_padded_unknown_attrs() {
        let tx_id = [9u8; 12];
        let expected_xor: SocketAddrV4 = "183.228.145.74:54321".parse().unwrap();
        let fallback_mapped: SocketAddrV4 = "10.0.0.2:11010".parse().unwrap();

        let pkt = build_stun_response(
            STUN_BINDING_SUCCESS_TYPE,
            STUN_MAGIC_COOKIE,
            tx_id,
            vec![
                (0x8022, b"coturn".to_vec()), // 6 bytes + 2 padding bytes
                (ATTR_MAPPED_ADDRESS, encode_ipv4_attr(fallback_mapped, false)),
                (ATTR_XOR_MAPPED_ADDRESS, encode_ipv4_attr(expected_xor, true)),
            ],
        );

        let parsed = parse_binding_response(&pkt, &tx_id).unwrap();
        assert_eq!(parsed, SocketAddr::V4(expected_xor));
    }

    #[test]
    fn parse_response_falls_back_to_mapped_address() {
        let tx_id = [7u8; 12];
        let fallback_mapped: SocketAddrV4 = "183.228.145.74:41000".parse().unwrap();
        let pkt = build_stun_response(
            STUN_BINDING_SUCCESS_TYPE,
            STUN_MAGIC_COOKIE,
            tx_id,
            vec![(ATTR_MAPPED_ADDRESS, encode_ipv4_attr(fallback_mapped, false))],
        );

        let parsed = parse_binding_response(&pkt, &tx_id).unwrap();
        assert_eq!(parsed, SocketAddr::V4(fallback_mapped));
    }

    #[test]
    fn parse_response_rejects_malformed_or_mismatched_packets() {
        let tx_id = [3u8; 12];

        assert_eq!(
            parse_binding_response(&[0u8; 10], &tx_id),
            Err(StunParseError::TooShort)
        );

        let wrong_tx = build_stun_response(
            STUN_BINDING_SUCCESS_TYPE,
            STUN_MAGIC_COOKIE,
            [4u8; 12],
            vec![(
                ATTR_XOR_MAPPED_ADDRESS,
                encode_ipv4_attr("1.2.3.4:1234".parse().unwrap(), true),
            )],
        );
        assert_eq!(
            parse_binding_response(&wrong_tx, &tx_id),
            Err(StunParseError::TransactionIdMismatch)
        );

        let error_resp = build_stun_response(0x0111, STUN_MAGIC_COOKIE, tx_id, vec![]);
        assert_eq!(
            parse_binding_response(&error_resp, &tx_id),
            Err(StunParseError::UnexpectedMessageType(0x0111))
        );

        let mut bad_frame_header = [0u8; STUN_HEADER_SIZE];
        bad_frame_header[0..2].copy_from_slice(&0xC001u16.to_be_bytes());
        assert_eq!(
            stun_frame_len(&bad_frame_header),
            Err(StunFrameError::InvalidHeaderType(0xC001))
        );

        let mut huge_frame_header = [0u8; STUN_HEADER_SIZE];
        huge_frame_header[0..2].copy_from_slice(&STUN_BINDING_SUCCESS_TYPE.to_be_bytes());
        huge_frame_header[2..4].copy_from_slice(&5000u16.to_be_bytes());
        assert_eq!(
            stun_frame_len(&huge_frame_header),
            Err(StunFrameError::FrameTooLarge(5020))
        );
    }

    #[test]
    fn server_rotator_never_blacklists_on_addr_in_use_and_resets_after_full_round() {
        let servers = vec![
            "s1.example.com:3478".to_string(),
            "s2.example.com:3478".to_string(),
        ];
        let mut rotator = ServerRotator::from_strings(&servers).unwrap();

        for _ in 0..MAX_ADDR_IN_USE_RETRIES {
            assert_eq!(
                rotator.on_addr_in_use(),
                RotateAction::RetrySame {
                    delay: ADDR_IN_USE_RETRY_DELAY
                }
            );
            assert!(!rotator.servers[0].tcp_unsupported);
        }
        // Exceeding local 4-tuple retries rotates without marking tcp_unsupported.
        assert_eq!(
            rotator.on_addr_in_use(),
            RotateAction::SwitchServer {
                new_index: 1,
                delay: RECONNECT_DELAY
            }
        );
        assert!(!rotator.servers[0].tcp_unsupported);

        // ConnectionRefused marks s2 as unsupported and wraps back to s1.
        assert_eq!(
            rotator.on_connection_refused(),
            RotateAction::ResetAndBackoff {
                new_index: 0,
                delay: Duration::from_secs(3)
            }
        );
        assert!(rotator.servers[1].tcp_unsupported);
        assert!(!rotator.servers[0].tcp_unsupported);

        // Repeated unanswered probes mark s1 unsupported too, triggering full reset & backoff.
        for _ in 1..MAX_UNANSWERED_PROBES {
            assert_eq!(
                rotator.on_unanswered_probe(false),
                RotateAction::RetrySame {
                    delay: RECONNECT_DELAY
                }
            );
        }
        assert_eq!(
            rotator.on_unanswered_probe(false),
            RotateAction::ResetAndBackoff {
                new_index: 0,
                delay: Duration::from_secs(6)
            }
        );
        assert!(!rotator.servers[0].tcp_unsupported);
        assert!(!rotator.servers[1].tcp_unsupported);

        rotator.record_success();
        assert_eq!(rotator.round_backoff_idx, 0);
    }

    #[tokio::test]
    async fn tcp_stun_keepalive_discovers_updates_and_clears_dynamic_listener() {
        let local_listener_sock = socket2::Socket::new(
            Domain::IPV4,
            Type::STREAM,
            Some(Protocol::TCP),
        )
        .unwrap();
        local_listener_sock.set_nonblocking(true).unwrap();
        local_listener_sock.set_reuse_address(true).unwrap();
        local_listener_sock
            .bind(&SockAddr::from("127.0.0.1:0".parse::<SocketAddr>().unwrap()))
            .unwrap();
        local_listener_sock.listen(16).unwrap();
        let local_std: std::net::TcpListener = local_listener_sock.into();
        let local_port = local_std.local_addr().unwrap().port();
        let _local_listener = TcpListener::from_std(local_std).unwrap();

        let mock_stun_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_stun_addr = mock_stun_listener.local_addr().unwrap();

        let reported_port = Arc::new(AtomicU16::new(41001));
        let reported_port_c = reported_port.clone();
        let server_task = tokio::spawn(async move {
            let (mut stream, peer) = mock_stun_listener.accept().await.unwrap();
            assert_eq!(peer.port(), local_port);

            let mut buf = [0u8; STUN_HEADER_SIZE];
            while stream.read_exact(&mut buf).await.is_ok() {
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&buf[8..20]);
                let port = reported_port_c.load(Ordering::Relaxed);
                let resp = build_stun_response(
                    STUN_BINDING_SUCCESS_TYPE,
                    STUN_MAGIC_COOKIE,
                    tx_id,
                    vec![(
                        ATTR_XOR_MAPPED_ADDRESS,
                        encode_ipv4_attr(
                            SocketAddrV4::new(Ipv4Addr::new(183, 228, 145, 74), port),
                            true,
                        ),
                    )],
                );
                // Write in two chunks to exercise TCP reassembly across fragmented frames.
                stream.write_all(&resp[..10]).await.unwrap();
                stream.write_all(&resp[10..]).await.unwrap();
            }
        });

        let global_ctx = get_mock_global_ctx();
        let local_url: url::Url = format!("tcp://0.0.0.0:{local_port}").parse().unwrap();
        let bind_addr: SocketAddrV4 = format!("127.0.0.1:{local_port}").parse().unwrap();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let keepalive_task = tokio::spawn(run_tcp_stun_keepalive(
            global_ctx.clone(),
            local_url.clone(),
            bind_addr,
            vec![mock_stun_addr.to_string()],
            Duration::from_millis(120),
            cancel_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let list = global_ctx.get_dynamic_mapped_listeners();
                if list == vec!["tcp://183.228.145.74:41001".parse().unwrap()] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        reported_port.store(41002, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let list = global_ctx.get_dynamic_mapped_listeners();
                if list == vec!["tcp://183.228.145.74:41002".parse().unwrap()] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        let _ = cancel_tx.send(true);
        keepalive_task.await.unwrap();
        assert!(global_ctx.get_dynamic_mapped_listeners().is_empty());
        server_task.await.unwrap();
    }
}

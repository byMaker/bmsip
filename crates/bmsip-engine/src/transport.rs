//! MODULE_CONTRACT: Unified non-blocking SIP transport driver supporting UDP, TCP, and `rustls` TLS 1.2–1.3 (`SipTransportDriver`).
//! INVARIANTS: `#![forbid(unsafe_code)]`; non-blocking TCP connect and TCP/TLS I/O never stall the 20 ms RTP media loop; reuses active client connections for NAT-safe inbound SIP requests; protects the primary registrar peer from LRU eviction; responds to RFC 5626 `\r\n\r\n` keep-alives with `\r\n`; drops all stale TCP/TLS sockets immediately on `rebind()`, while ephemeral UDP rebinds (`new_sip_port == 0`) drain the prior UDP socket for 35 s so in-flight responses complete cleanly.
//! RFC_REFS: RFC 3261 Section 18; RFC 5626 Section 4.4.1; RFC 5922.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bmsip_core::sip::{
    SipStreamFramer, SipTransport, StreamFrame, StreamWriteQueue, RFC5626_KEEPALIVE_PING,
    RFC5626_KEEPALIVE_PONG,
};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

use crate::error::EngineError;
use crate::tls::{build_client_config, build_server_config, resolve_server_name, TlsConfig};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const UDP_WARN_MIN_INTERVAL: Duration = Duration::from_secs(5);
const UDP_DRAIN_DURATION: Duration = Duration::from_secs(35);
const RFC5626_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const MAX_STREAM_PEERS: usize = 64;
const MAX_PENDING_CONNECTS: usize = 16;
const MAX_QUEUED_WRITES_PER_PENDING: usize = 32;

enum TlsRole {
    Client(ClientConnection),
    Server(ServerConnection),
}

impl TlsRole {
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.read_tls(rd),
            Self::Server(s) => s.read_tls(rd),
        }
    }

    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.write_tls(wr),
            Self::Server(s) => s.write_tls(wr),
        }
    }

    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        match self {
            Self::Client(c) => c.process_new_packets(),
            Self::Server(s) => s.process_new_packets(),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_write(),
            Self::Server(s) => s.wants_write(),
        }
    }

    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(c) => c.is_handshaking(),
            Self::Server(s) => s.is_handshaking(),
        }
    }

    fn read_plaintext(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.reader().read(buf),
            Self::Server(s) => s.reader().read(buf),
        }
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(c) => c.writer().write(buf),
            Self::Server(s) => s.writer().write(buf),
        }
    }
}

struct StreamPeer {
    stream: TcpStream,
    tls: Option<TlsRole>,
    framer: SipStreamFramer,
    plain_tx: StreamWriteQueue,
    is_outbound: bool,
    connected_at: Instant,
    next_keepalive_at: Instant,
    last_activity: Instant,
}

struct PendingConnect {
    rx: Receiver<Result<TcpStream, String>>,
    queued_writes: VecDeque<Vec<u8>>,
    tls_host_hint: Option<String>,
}

struct PeerDriveOutput {
    messages: Vec<Vec<u8>>,
    closed: bool,
    warning: Option<String>,
}

fn drain_tls_plaintext(
    role: &mut TlsRole,
    framer: &mut SipStreamFramer,
    progressed: &mut bool,
    closed: &mut bool,
    fatal_frame_err: &mut bool,
    warning: &mut Option<String>,
) -> bool {
    let mut plain_buf = [0u8; 8192];
    loop {
        match role.read_plaintext(&mut plain_buf) {
            Ok(0) => return true,
            Ok(n) => {
                *progressed = true;
                if let Err(err) = framer.push(&plain_buf[..n]) {
                    *warning = Some(format!("SIP TLS framing error: {err}"));
                    *closed = true;
                    *fatal_frame_err = true;
                    return false;
                }
            }
            Err(e) if is_would_block(&e) => return true,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                *closed = true;
                return false;
            }
            Err(err) => {
                *warning = Some(format!("TLS plaintext read error: {err}"));
                *closed = true;
                return false;
            }
        }
    }
}

impl StreamPeer {
    fn new(stream: TcpStream, tls: Option<TlsRole>, is_outbound: bool, now: Instant) -> Self {
        Self {
            stream,
            tls,
            framer: SipStreamFramer::new(),
            plain_tx: StreamWriteQueue::default(),
            is_outbound,
            connected_at: now,
            next_keepalive_at: now + RFC5626_KEEPALIVE_INTERVAL,
            last_activity: now,
        }
    }

    fn has_pending_io(&self) -> bool {
        !self.plain_tx.is_empty()
            || self
                .tls
                .as_ref()
                .is_some_and(|t| t.is_handshaking() || t.wants_write())
    }

    fn enqueue_plaintext(&mut self, bytes: Vec<u8>, now: Instant) {
        self.last_activity = now;
        self.plain_tx.push(bytes);
    }

    fn drive_io(&mut self, now: Instant) -> PeerDriveOutput {
        let mut messages = Vec::new();
        let mut closed = false;
        let mut warning = None;

        for _ in 0..8 {
            let mut progressed = false;

            // 1. Read incoming bytes from TCP socket (decrypting via rustls when TLS is enabled).
            let mut fatal_frame_err = false;
            if let Some(role) = self.tls.as_mut() {
                let mut tls_fatal_err = false;
                loop {
                    match role.read_tls(&mut self.stream) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(_) => {
                            progressed = true;
                            if let Err(err) = role.process_new_packets() {
                                warning = Some(format!("TLS handshake/record error: {err}"));
                                closed = true;
                                tls_fatal_err = true;
                                break;
                            }
                            // Drain plaintext inside the read_tls loop so records >16 KiB never stall rustls.
                            if !drain_tls_plaintext(
                                role,
                                &mut self.framer,
                                &mut progressed,
                                &mut closed,
                                &mut fatal_frame_err,
                                &mut warning,
                            ) {
                                tls_fatal_err = true;
                                break;
                            }
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(err) => {
                            warning = Some(format!("TLS TCP read error: {err}"));
                            closed = true;
                            tls_fatal_err = true;
                            break;
                        }
                    }
                }

                if !tls_fatal_err && !fatal_frame_err {
                    let _ = drain_tls_plaintext(
                        role,
                        &mut self.framer,
                        &mut progressed,
                        &mut closed,
                        &mut fatal_frame_err,
                        &mut warning,
                    );
                }
            } else {
                let mut buf = [0u8; 8192];
                loop {
                    match self.stream.read(&mut buf) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(n) => {
                            progressed = true;
                            if let Err(err) = self.framer.push(&buf[..n]) {
                                warning = Some(format!("SIP TCP framing error: {err}"));
                                closed = true;
                                fatal_frame_err = true;
                                break;
                            }
                        }
                        Err(e) if is_would_block(&e) => break,
                        Err(err) => {
                            warning = Some(format!("SIP TCP read error: {err}"));
                            closed = true;
                            break;
                        }
                    }
                }
            }

            // 2. Deframe complete SIP messages (including messages received right before TCP EOF).
            if !fatal_frame_err {
                match self.framer.drain_frames() {
                    Ok(frames) => {
                        for frame in frames {
                            match frame {
                                StreamFrame::Message(msg) => {
                                    if !closed {
                                        self.next_keepalive_at = now + RFC5626_KEEPALIVE_INTERVAL;
                                    }
                                    messages.push(msg);
                                }
                                StreamFrame::KeepAlivePing => {
                                    if !closed {
                                        self.plain_tx.push(RFC5626_KEEPALIVE_PONG.to_vec());
                                        progressed = true;
                                    }
                                }
                                StreamFrame::KeepAlivePong => {
                                    if !closed {
                                        self.next_keepalive_at = now + RFC5626_KEEPALIVE_INTERVAL;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        warning = Some(format!("SIP stream frame error: {err}"));
                        closed = true;
                    }
                }
            }

            // 3. Emit periodic RFC 5626 CRLF keep-alive ping on idle outbound connections.
            let handshaking = self.tls.as_ref().is_some_and(TlsRole::is_handshaking);
            if !closed
                && self.is_outbound
                && !handshaking
                && now >= self.next_keepalive_at
                && self.plain_tx.is_empty()
            {
                self.framer.note_keepalive_ping_sent();
                self.plain_tx.push(RFC5626_KEEPALIVE_PING.to_vec());
                self.next_keepalive_at = now + RFC5626_KEEPALIVE_INTERVAL;
                progressed = true;
            }

            // 4. Flush outbound plaintext and TLS ciphertext to TCP socket without blocking.
            if !closed {
                if let Some(role) = self.tls.as_mut() {
                    if !role.is_handshaking() {
                        while let Some(slice) = self.plain_tx.front_slice() {
                            match role.write_plaintext(slice) {
                                Ok(0) => break,
                                Ok(n) => {
                                    self.plain_tx.consume(n);
                                    progressed = true;
                                }
                                Err(e) if is_would_block(&e) => break,
                                Err(err) => {
                                    warning = Some(format!("TLS write error: {err}"));
                                    closed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !closed {
                        while role.wants_write() {
                            match role.write_tls(&mut self.stream) {
                                Ok(0) => break,
                                Ok(_) => {
                                    progressed = true;
                                }
                                Err(e) if is_would_block(&e) => break,
                                Err(err) => {
                                    warning = Some(format!("TLS TCP write error: {err}"));
                                    closed = true;
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    while let Some(slice) = self.plain_tx.front_slice() {
                        match self.stream.write(slice) {
                            Ok(0) => break,
                            Ok(n) => {
                                self.plain_tx.consume(n);
                                progressed = true;
                            }
                            Err(e) if is_would_block(&e) => break,
                            Err(err) => {
                                warning = Some(format!("SIP TCP write error: {err}"));
                                closed = true;
                                break;
                            }
                        }
                    }
                }
            }

            if progressed {
                self.last_activity = now;
            }
            if closed || !progressed {
                break;
            }
        }

        PeerDriveOutput {
            messages,
            closed,
            warning,
        }
    }
}

/// Multi-transport SIP network driver supporting UDP, TCP, and TLS (`rustls`).
pub(crate) struct SipTransportDriver {
    mode: SipTransport,
    udp_socket: Option<UdpSocket>,
    draining_udp: Option<(UdpSocket, Instant)>,
    tcp_listener: Option<TcpListener>,
    connections: HashMap<SocketAddr, StreamPeer>,
    pending_connects: HashMap<SocketAddr, PendingConnect>,
    pending_rx: VecDeque<(SocketAddr, Vec<u8>)>,
    tls_client_cfg: Option<Arc<ClientConfig>>,
    tls_server_cfg: Option<Arc<ServerConfig>>,
    tls_server_name: Option<String>,
    default_domain: String,
    protected_peer: SocketAddr,
    local_addr: SocketAddr,
    last_udp_warn_at: Option<Instant>,
}

impl SipTransportDriver {
    /// Binds a new SIP transport driver for `mode` (`Udp`, `Tcp`, or `Tls`).
    pub(crate) fn new(
        mode: SipTransport,
        bind_ip: IpAddr,
        sip_port: u16,
        remote_probe: SocketAddr,
        default_domain: String,
        tls_config: &TlsConfig,
    ) -> Result<Self, EngineError> {
        let (tls_client_cfg, tls_server_cfg) = if mode == SipTransport::Tls {
            (
                Some(build_client_config(tls_config)?),
                build_server_config(tls_config)?,
            )
        } else {
            (None, None)
        };

        let (udp_socket, tcp_listener, local_addr) =
            bind_transport_sockets(mode, bind_ip, sip_port, remote_probe)?;

        Ok(Self {
            mode,
            udp_socket,
            draining_udp: None,
            tcp_listener,
            connections: HashMap::new(),
            pending_connects: HashMap::new(),
            pending_rx: VecDeque::new(),
            tls_client_cfg,
            tls_server_cfg,
            tls_server_name: tls_config.server_name.clone(),
            default_domain,
            protected_peer: remote_probe,
            local_addr,
            last_udp_warn_at: None,
        })
    }

    /// Returns the advertised local SIP socket address (`reachable_ip:port`).
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns `true` when any TCP/TLS peer has queued writes, pending connects, unread buffered frames, or an active TLS handshake in flight.
    pub(crate) fn has_pending_io(&self) -> bool {
        !self.pending_rx.is_empty()
            || !self.pending_connects.is_empty()
            || self.connections.values().any(StreamPeer::has_pending_io)
    }

    /// Returns `true` if a live TCP/TLS peer connection is currently tracked for `addr`.
    pub(crate) fn has_connection(&self, addr: SocketAddr) -> bool {
        self.connections.contains_key(&addr) || self.pending_connects.contains_key(&addr)
    }

    /// Rebinds sockets onto `new_bind_ip:new_sip_port`, dropping stale TCP/TLS connections immediately
    /// and draining the prior ephemeral UDP socket for 35 s so in-flight responses still arrive.
    pub(crate) fn rebind(
        &mut self,
        new_bind_ip: IpAddr,
        new_sip_port: u16,
        remote_probe: SocketAddr,
    ) -> Result<SocketAddr, EngineError> {
        // Release old fixed-port sockets before rebinding so rebinding the same port (e.g. 5060)
        // on a new interface does not hit EADDRINUSE; preserve ephemeral UDP sockets briefly to drain.
        let prev_ephemeral_udp = if self.mode == SipTransport::Udp && new_sip_port == 0 {
            self.udp_socket.take()
        } else {
            self.draining_udp = None;
            self.udp_socket = None;
            None
        };
        self.tcp_listener = None;
        self.connections.clear();
        self.pending_connects.clear();
        self.pending_rx.clear();
        let (udp_socket, tcp_listener, local_addr) =
            bind_transport_sockets(self.mode, new_bind_ip, new_sip_port, remote_probe)?;
        if let Some(old_sock) = prev_ephemeral_udp {
            if old_sock.local_addr().ok() != Some(local_addr) {
                self.draining_udp = Some((old_sock, Instant::now() + UDP_DRAIN_DURATION));
            }
        }
        self.udp_socket = udp_socket;
        self.tcp_listener = tcp_listener;
        self.protected_peer = remote_probe;
        self.local_addr = local_addr;
        Ok(local_addr)
    }

    fn evict_lru_peer(&mut self) {
        if self.connections.len() < MAX_STREAM_PEERS {
            return;
        }
        let candidate = self
            .connections
            .iter()
            .filter(|(addr, _)| **addr != self.protected_peer)
            .min_by_key(|(_, peer)| peer.last_activity)
            .map(|(addr, _)| *addr)
            .or_else(|| {
                self.connections
                    .iter()
                    .min_by_key(|(_, peer)| peer.last_activity)
                    .map(|(addr, _)| *addr)
            });
        if let Some(evict_key) = candidate {
            self.connections.remove(&evict_key);
        }
    }

    /// Sends one SIP message over UDP, TCP, or TLS to `dest` without ever blocking the worker thread on TCP connect.
    pub(crate) fn send(
        &mut self,
        dest: SocketAddr,
        bytes: &[u8],
        tls_host_hint: Option<&str>,
        now: Instant,
    ) -> Result<(), String> {
        match self.mode {
            SipTransport::Udp => {
                let Some(sock) = self.udp_socket.as_ref() else {
                    return Err("UDP socket unavailable".to_string());
                };
                sock.send_to(bytes, dest)
                    .map(|_| ())
                    .map_err(|err| format!("SIP UDP send to {dest} failed: {err}"))
            }
            SipTransport::Tcp | SipTransport::Tls => {
                if let Some(peer) = self.connections.get_mut(&dest) {
                    peer.enqueue_plaintext(bytes.to_vec(), now);
                    let out = peer.drive_io(now);
                    for msg in out.messages {
                        self.pending_rx.push_back((dest, msg));
                    }
                    if out.closed {
                        self.connections.remove(&dest);
                        if let Some(warn) = out.warning {
                            return Err(warn);
                        }
                    }
                    return Ok(());
                }

                if let Some(pending) = self.pending_connects.get_mut(&dest) {
                    if pending.queued_writes.len() >= MAX_QUEUED_WRITES_PER_PENDING {
                        return Err(format!(
                            "SIP TCP/TLS outbound queue full while connecting to {dest}"
                        ));
                    }
                    if pending.tls_host_hint.is_none() {
                        pending.tls_host_hint = tls_host_hint.map(str::to_string);
                    }
                    pending.queued_writes.push_back(bytes.to_vec());
                    return Ok(());
                }

                if self.pending_connects.len() >= MAX_PENDING_CONNECTS {
                    return Err(format!(
                        "too many concurrent outbound TCP/TLS connects ({MAX_PENDING_CONNECTS})"
                    ));
                }

                let (tx, rx) = mpsc::sync_channel::<Result<TcpStream, String>>(1);
                let spawn_res = thread::Builder::new()
                    .name("bmsip-tcp-conn".to_string())
                    .spawn(move || {
                        let res = TcpStream::connect_timeout(&dest, TCP_CONNECT_TIMEOUT)
                            .map_err(|err| format!("SIP TCP connect to {dest} failed: {err}"));
                        let _ = tx.send(res);
                    });
                if let Err(err) = spawn_res {
                    return Err(format!(
                        "failed to spawn non-blocking TCP connect worker for {dest}: {err}"
                    ));
                }
                let mut queued_writes = VecDeque::new();
                queued_writes.push_back(bytes.to_vec());
                self.pending_connects.insert(
                    dest,
                    PendingConnect {
                        rx,
                        queued_writes,
                        tls_host_hint: tls_host_hint.map(str::to_string),
                    },
                );
                Ok(())
            }
        }
    }

    /// Polls all inbound UDP datagrams or TCP/TLS peer streams, completing pending connects, driving TLS handshakes, and flushing queued writes.
    pub(crate) fn poll_rx(&mut self, now: Instant) -> (Vec<(SocketAddr, Vec<u8>)>, Vec<String>) {
        let mut received: Vec<(SocketAddr, Vec<u8>)> = self.pending_rx.drain(..).collect();
        let mut warnings = Vec::new();

        if self.mode == SipTransport::Udp {
            if let Some(sock) = self.udp_socket.as_ref() {
                drain_udp_socket(
                    sock,
                    now,
                    &mut self.last_udp_warn_at,
                    &mut received,
                    &mut warnings,
                );
            }
            if let Some((old_sock, expire_at)) = self.draining_udp.as_ref() {
                if now < *expire_at {
                    drain_udp_socket(
                        old_sock,
                        now,
                        &mut self.last_udp_warn_at,
                        &mut received,
                        &mut warnings,
                    );
                } else {
                    self.draining_udp = None;
                }
            }
            return (received, warnings);
        }

        // Complete any non-blocking outbound TCP connects without stalling the media loop.
        let pending_addrs: Vec<SocketAddr> = self.pending_connects.keys().copied().collect();
        for dest in pending_addrs {
            let status = match self.pending_connects.get(&dest) {
                Some(p) => p.rx.try_recv(),
                None => continue,
            };
            match status {
                Ok(Ok(stream)) => {
                    let pending = self.pending_connects.remove(&dest);
                    let queued = pending
                        .as_ref()
                        .map(|p| p.queued_writes.clone())
                        .unwrap_or_default();
                    let hint = pending.and_then(|p| p.tls_host_hint);
                    match self.finish_outbound_peer(dest, stream, hint.as_deref(), now) {
                        Ok(mut peer) => {
                            for msg_bytes in queued {
                                peer.enqueue_plaintext(msg_bytes, now);
                            }
                            let out = peer.drive_io(now);
                            for msg in out.messages {
                                received.push((dest, msg));
                            }
                            if let Some(warn) = out.warning {
                                warnings.push(format!("peer {dest}: {warn}"));
                            }
                            if !out.closed {
                                self.evict_lru_peer();
                                self.connections.insert(dest, peer);
                            }
                        }
                        Err(err) => warnings.push(err),
                    }
                }
                Ok(Err(err)) => {
                    self.pending_connects.remove(&dest);
                    warnings.push(err);
                }
                Err(TryRecvError::Disconnected) => {
                    self.pending_connects.remove(&dest);
                    warnings.push(format!("SIP TCP connect worker disconnected for {dest}"));
                }
                Err(TryRecvError::Empty) => {}
            }
        }

        // Accept any new inbound TCP/TLS connections.
        let mut accepted = Vec::new();
        if let Some(listener) = self.tcp_listener.as_ref() {
            loop {
                match listener.accept() {
                    Ok((stream, peer_addr)) => accepted.push((stream, peer_addr)),
                    Err(e) if is_would_block(&e) => break,
                    Err(err) => {
                        warnings.push(format!("SIP TCP accept error: {err}"));
                        break;
                    }
                }
            }
        }
        for (stream, peer_addr) in accepted {
            let _ = stream.set_nonblocking(true);
            let _ = stream.set_nodelay(true);
            let tls_role = if self.mode == SipTransport::Tls {
                match self.tls_server_cfg.as_ref() {
                    Some(cfg) => match ServerConnection::new(Arc::clone(cfg)) {
                        Ok(conn) => Some(TlsRole::Server(conn)),
                        Err(err) => {
                            warnings.push(format!(
                                "failed to initialize inbound TLS session from {peer_addr}: {err}"
                            ));
                            continue;
                        }
                    },
                    None => {
                        warnings.push(format!(
                            "rejected inbound TLS connection from {peer_addr}: no server certificate configured"
                        ));
                        continue;
                    }
                }
            } else {
                None
            };
            self.evict_lru_peer();
            self.connections
                .insert(peer_addr, StreamPeer::new(stream, tls_role, false, now));
        }

        // Drive I/O on all active TCP/TLS peers and reap timed-out handshakes / idle non-registrar sockets.
        let peer_addrs: Vec<SocketAddr> = self.connections.keys().copied().collect();
        let mut dead_peers = Vec::new();
        for addr in peer_addrs {
            if let Some(peer) = self.connections.get_mut(&addr) {
                let out = peer.drive_io(now);
                for msg in out.messages {
                    received.push((addr, msg));
                }
                if let Some(warn) = out.warning {
                    warnings.push(format!("peer {addr}: {warn}"));
                }
                if out.closed {
                    dead_peers.push(addr);
                } else if peer.tls.as_ref().is_some_and(TlsRole::is_handshaking)
                    && now.saturating_duration_since(peer.connected_at) >= TLS_HANDSHAKE_TIMEOUT
                {
                    warnings.push(format!("peer {addr}: TLS handshake timed out"));
                    dead_peers.push(addr);
                } else if addr != self.protected_peer
                    && now.saturating_duration_since(peer.last_activity) >= STREAM_IDLE_TIMEOUT
                {
                    dead_peers.push(addr);
                }
            }
        }
        for addr in dead_peers {
            self.connections.remove(&addr);
        }

        (received, warnings)
    }

    fn finish_outbound_peer(
        &self,
        dest: SocketAddr,
        stream: TcpStream,
        tls_host_hint: Option<&str>,
        now: Instant,
    ) -> Result<StreamPeer, String> {
        stream
            .set_nonblocking(true)
            .map_err(|err| format!("failed to set TCP nonblocking: {err}"))?;
        let _ = stream.set_nodelay(true);

        let tls_role = if self.mode == SipTransport::Tls {
            let cfg = self
                .tls_client_cfg
                .as_ref()
                .ok_or_else(|| "missing rustls ClientConfig".to_string())?;
            let fallback_domain =
                (dest == self.protected_peer).then_some(self.default_domain.as_str());
            let server_name = resolve_server_name(
                self.tls_server_name.as_deref(),
                tls_host_hint,
                fallback_domain,
                dest,
            )
            .map_err(|e| e.to_string())?;
            let conn = ClientConnection::new(Arc::clone(cfg), server_name)
                .map_err(|err| format!("TLS ClientConnection init failed for {dest}: {err}"))?;
            Some(TlsRole::Client(conn))
        } else {
            None
        };

        Ok(StreamPeer::new(stream, tls_role, true, now))
    }
}

fn bind_transport_sockets(
    mode: SipTransport,
    bind_ip: IpAddr,
    sip_port: u16,
    remote_probe: SocketAddr,
) -> Result<(Option<UdpSocket>, Option<TcpListener>, SocketAddr), EngineError> {
    match mode {
        SipTransport::Udp => {
            let sock = UdpSocket::bind((bind_ip, sip_port))?;
            sock.set_nonblocking(true)?;
            let local = sock.local_addr()?;
            let reachable_ip = resolve_reachable_ip(local.ip(), remote_probe)?;
            Ok((
                Some(sock),
                None,
                SocketAddr::new(reachable_ip, local.port()),
            ))
        }
        SipTransport::Tcp | SipTransport::Tls => {
            let listener = TcpListener::bind((bind_ip, sip_port))?;
            listener.set_nonblocking(true)?;
            let local = listener.local_addr()?;
            let reachable_ip = resolve_reachable_ip(local.ip(), remote_probe)?;
            Ok((
                None,
                Some(listener),
                SocketAddr::new(reachable_ip, local.port()),
            ))
        }
    }
}

fn resolve_reachable_ip(bound_ip: IpAddr, remote_probe: SocketAddr) -> Result<IpAddr, EngineError> {
    if bound_ip.is_unspecified() {
        let probe_bind: SocketAddr = if bound_ip.is_ipv6() || remote_probe.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let probe = UdpSocket::bind(probe_bind)?;
        probe.connect(remote_probe)?;
        Ok(probe.local_addr()?.ip())
    } else {
        Ok(bound_ip)
    }
}

fn drain_udp_socket(
    sock: &UdpSocket,
    now: Instant,
    last_udp_warn_at: &mut Option<Instant>,
    received: &mut Vec<(SocketAddr, Vec<u8>)>,
    warnings: &mut Vec<String>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((len, src_addr)) => {
                let slice = &buf[..len];
                // RFC 5626 §3.5.1 / RFC 3261 §7.5: answer 4-byte CRLF ping with 2-byte CRLF pong
                // (zero amplification: 2B < 4B) and silently absorb CRLF-only keep-alive datagrams.
                if slice == RFC5626_KEEPALIVE_PING {
                    let _ = sock.send_to(RFC5626_KEEPALIVE_PONG, src_addr);
                    continue;
                }
                if slice.iter().all(|&b| b == b'\r' || b == b'\n') {
                    continue;
                }
                received.push((src_addr, slice.to_vec()));
            }
            Err(e) if is_would_block(&e) => break,
            Err(err) => {
                let should_warn = last_udp_warn_at.is_none_or(|prev| {
                    now.saturating_duration_since(prev) >= UDP_WARN_MIN_INTERVAL
                });
                if should_warn {
                    *last_udp_warn_at = Some(now);
                    warnings.push(format!("SIP UDP recv error: {err}"));
                }
                break;
            }
        }
    }
}

fn is_would_block(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_ephemeral_rebind_drains_late_responses_on_previous_port() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let probe_addr = probe_sock.local_addr().unwrap();
        let mut driver = SipTransportDriver::new(
            SipTransport::Udp,
            IpAddr::from([127, 0, 0, 1]),
            0,
            probe_addr,
            "127.0.0.1".to_string(),
            &TlsConfig::default(),
        )
        .unwrap();

        let old_addr = driver.local_addr();
        let new_addr = driver
            .rebind(IpAddr::from([127, 0, 0, 1]), 0, probe_addr)
            .unwrap();
        assert_ne!(old_addr, new_addr);

        let payload = b"SIP/2.0 487 Request Terminated\r\nContent-Length: 0\r\n\r\n";
        probe_sock.send_to(payload, old_addr).unwrap();
        let (msgs, warnings) = driver.poll_rx(Instant::now());
        assert!(warnings.is_empty());
        assert!(msgs
            .iter()
            .any(|(src, bytes)| *src == probe_addr && bytes == payload));
    }
}

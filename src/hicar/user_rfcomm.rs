//! User-space RFCOMM/SDP bridge for kernels without `rfcomm.ko` (ER6).
//!
//! Replaces HelloCar's kernel-RFCOMM / BlueZ-ProfileManager1 / sdptool paths
//! with the `hicar-rfcomm` crate:
//! - outbound DLCs: kernel L2CAP PSM 3 connect + user-space TS07.10 client
//!   handshake, then a socketpair stream handed to the backend;
//! - inbound DLCs: kernel L2CAP PSM 3 listener + user-space TS07.10 server;
//!   one L2CAP connection is an RFCOMM multiplexer that may carry several DLCs
//!   (e.g. control + business); each established DLCI gets its own socketpair
//!   stream, chosen by DLCI (dlci / 2 = server channel);
//! - SDP: the BlueZ SDP server answers FE35/FE36 records registered through
//!   ProfileManager1.RegisterProfile (the legacy user-space PSM 1 server is
//!   kept for reference only); outbound discovery is a user-space SDP client
//!   query (replaces /usr/bin/sdptool).
#![cfg(unix)]

use super::Result;
use hicar_rfcomm::l2cap;
use hicar_rfcomm::rfcomm::{ClientSession, Event, ServerSession};
use hicar_rfcomm::sdp::{build_search_attr_request, parse_channel_from_response, SdpServer};
use std::collections::BTreeMap;
use std::io;
use std::io::Read;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const PUMP_POLL_MS: i32 = 200;

fn set_nonblocking(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

fn poll_fds(fds: &mut [libc::pollfd], timeout_ms: i32) -> i32 {
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) }
}

/// One L2CAP seqpacket write, retrying on POLLOUT while EAGAIN.
fn send_pkt(l2: &OwnedFd, frame: &[u8]) -> io::Result<()> {
    loop {
        let n = unsafe {
            libc::send(
                l2.as_raw_fd(),
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n == frame.len() as isize {
            return Ok(());
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                let mut p = libc::pollfd { fd: l2.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                poll_fds(std::slice::from_mut(&mut p), 1000);
                continue;
            }
            return Err(e);
        }
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short L2CAP write"));
    }
}

fn recv_pkt(l2: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe {
        libc::recv(l2.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Write all bytes to a nonblocking stream fd (socketpair end), waiting on POLLOUT.
fn write_all_fd(fd: i32, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                poll_fds(std::slice::from_mut(&mut p), 1000);
                continue;
            }
            return Err(e);
        }
        return Err(io::Error::new(io::ErrorKind::WriteZero, "bridge write zero"));
    }
    Ok(())
}

// ---------- Outbound dial (client role: car dials the phone) ----------

/// One in-progress outbound user-space RFCOMM dial. The `OwnedFd` is the
/// stream (socketpair) end for the backend; `ready()` mirrors the old
/// `rfcomm_ready` (None = still connecting/handshaking).
pub struct Dial {
    sock: Option<OwnedFd>,
    ready: Receiver<Result<()>>,
    started: Instant,
}

impl Dial {
    pub fn ready(&self) -> Option<bool> {
        match self.ready.try_recv() {
            Ok(Ok(())) => Some(true),
            Ok(Err(_)) => Some(false),
            Err(TryRecvError::Empty) => {
                if self.started.elapsed() >= HANDSHAKE_TIMEOUT { Some(false) } else { None }
            }
            Err(TryRecvError::Disconnected) => Some(false),
        }
    }
    pub fn into_fd(mut self) -> OwnedFd {
        self.sock.take().expect("dial socket")
    }
}

/// Start a user-space RFCOMM dial to `peer` on `channel` (1..=30).
pub fn dial(peer: &str, channel: u16) -> Result<Dial> {
    if !(1..=30).contains(&channel) {
        return Err("invalid outgoing RFCOMM channel".into());
    }
    let (a, b) = UnixStream::pair().map_err(|_| "cannot create RFCOMM bridge pair")?;
    let sock: OwnedFd = a.into();
    let (tx, rx) = mpsc::channel::<Result<()>>();
    let peer_owned = peer.to_string();
    thread::Builder::new()
        .name("rfcomm-dial".into())
        .spawn(move || {
            if let Err(e) = dial_worker(&peer_owned, channel as u8, b, &tx) {
                let _ = tx.send(Err(e));
            }
        })
        .map_err(|_| "cannot spawn RFCOMM dial worker")?;
    Ok(Dial { sock: Some(sock), ready: rx, started: Instant::now() })
}

fn dial_worker(
    peer: &str,
    channel: u8,
    sock: UnixStream,
    ready: &mpsc::Sender<Result<()>>,
) -> Result<()> {
    let l2 = l2cap::connect_rfcomm(peer).map_err(|_| "RFCOMM L2CAP connect failed")?;
    set_nonblocking(l2.as_raw_fd());
    set_nonblocking(sock.as_raw_fd());
    let mut sess = ClientSession::new(channel);
    let mut pending: Vec<Vec<u8>> = sess.startup();
    let mut established = false;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut buf = vec![0u8; 8192];
    loop {
        for f in pending.drain(..) {
            send_pkt(&l2, &f).map_err(|_| "RFCOMM transport write failed")?;
        }
        let timeout = if established {
            PUMP_POLL_MS
        } else {
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as i32
        };
        let mut pfds = [
            libc::pollfd { fd: l2.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        poll_fds(&mut pfds, timeout);
        if !established && Instant::now() >= deadline {
            return Err("RFCOMM handshake timed out".into());
        }
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            loop {
                match recv_pkt(&l2, &mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        let (out, events) = sess.feed(&buf[..n]);
                        pending.extend(out);
                        for ev in events {
                            match ev {
                                Event::Established { dlci: _ } => {
                                    if !established {
                                        established = true;
                                        let _ = ready.send(Ok(()));
                                    }
                                }
                                Event::Data { dlci: _, data } => {
                                    if established {
                                        write_all_fd(sock.as_raw_fd(), &data)
                                            .map_err(|_| "RFCOMM bridge write failed")?;
                                    }
                                }
                                Event::Closed { .. } => return Ok(()),
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Ok(()),
                }
            }
        }
        if established && pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut s = &sock;
            match s.read(&mut buf) {
                Ok(0) => return Ok(()), // backend closed its end
                Ok(n) => pending.extend(sess.send(&buf[..n])),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Ok(()),
            }
        }
    }
}

// ---------- Inbound listener (server role: phone connects to us) ----------

pub struct Incoming {
    pub fd: OwnedFd,
    pub address: String,
    pub stream: &'static str,
}

pub struct Listeners {
    pub rx: Receiver<Incoming>,
    stop: Arc<AtomicBool>,
}

impl Listeners {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn format_mac(bdaddr: &[u8; 6]) -> String {
    // Kernel bdaddr is reversed MAC order: byte 5 is the first octet.
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bdaddr[5], bdaddr[4], bdaddr[3], bdaddr[2], bdaddr[1], bdaddr[0]
    )
}

/// Start the SDP server (PSM 1) and RFCOMM listener (PSM 3) threads.
pub fn start_listeners(channel: u16) -> Result<Listeners> {
    // Bind synchronously so the caller learns immediately whether the RFCOMM
    // (L2CAP PSM 3) listener is actually accepting connections (P0-3).
    let listener = l2cap::listen_rfcomm().map_err(|e| format!("RFCOMM PSM 3 listen failed: {e}"))?;
    set_nonblocking(listener.as_raw_fd());
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Incoming>();
    // SDP records are served by the BlueZ SDP server (ProfileManager1 ServiceRecord, no Channel);
    // the user-space sdp_loop is kept for reference only.
    let stop_rf = stop.clone();
    thread::Builder::new()
        .name("rfcomm-listen".into())
        .spawn(move || rfcomm_loop(listener, channel as u8, stop_rf, tx))
        .map_err(|_| "cannot spawn RFCOMM listener")?;
    Ok(Listeners { rx, stop })
}

#[allow(dead_code)]
fn sdp_loop(channel: u16, stop: Arc<AtomicBool>) {
    let listener = match l2cap::listen_sdp() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hellocar: SDP PSM 1 listen failed: {e}");
            return;
        }
    };
    set_nonblocking(listener.as_raw_fd());
    let server = SdpServer::hellocar(channel as u8);
    let mut buf = vec![0u8; 2048];
    while !stop.load(Ordering::SeqCst) {
        let mut p = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if poll_fds(std::slice::from_mut(&mut p), PUMP_POLL_MS) <= 0 {
            continue;
        }
        let Ok((conn, _peer)) = l2cap::accept(&listener) else { continue };
        set_nonblocking(conn.as_raw_fd());
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut rx = Vec::new();
        while Instant::now() < deadline {
            let mut p = libc::pollfd { fd: conn.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            if poll_fds(std::slice::from_mut(&mut p), 100) <= 0 {
                continue;
            }
            match recv_pkt(&conn, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    rx.extend_from_slice(&buf[..n]);
                    if let Some(resp) = server.handle(&rx) {
                        let _ = send_pkt(&conn, &resp);
                        rx.clear();
                    }
                    if rx.len() > 8192 {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => break,
            }
        }
    }
}

fn rfcomm_loop(listener: OwnedFd, channel: u8, stop: Arc<AtomicBool>, tx: mpsc::Sender<Incoming>) {
    while !stop.load(Ordering::SeqCst) {
        let mut p = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if poll_fds(std::slice::from_mut(&mut p), PUMP_POLL_MS) <= 0 {
            continue;
        }
        match l2cap::accept(&listener) {
            Ok((conn, peer)) => {
                let address = format_mac(&peer);
                let tx = tx.clone();
                let _ = thread::Builder::new()
                    .name("rfcomm-conn".into())
                    .spawn(move || {
                        if let Err(e) = conn_worker(conn, address, channel, tx) {
                            eprintln!("[rfcomm] connection ended: {e}");
                        }
                    });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }
    }
}

fn conn_worker(
    l2: OwnedFd,
    address: String,
    channel: u8,
    tx: mpsc::Sender<Incoming>,
) -> Result<()> {
    set_nonblocking(l2.as_raw_fd());
    let mut sess = ServerSession::new();
    // One L2CAP connection is an RFCOMM multiplexer; every established DLCI gets
    // its own bridge stream (e.g. control = channel, business = channel + 1).
    let mut bridges: BTreeMap<u8, (UnixStream, &'static str)> = BTreeMap::new();
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut buf = vec![0u8; 16384];
    loop {
        for f in pending.drain(..) {
            send_pkt(&l2, &f).map_err(|_| "RFCOMM transport write failed")?;
        }
        let mut pfds = vec![libc::pollfd { fd: l2.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        for (s, _) in bridges.values() {
            pfds.push(libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        poll_fds(&mut pfds, PUMP_POLL_MS);
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            loop {
                match recv_pkt(&l2, &mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        let bad_before = sess.bad_frames();
                        let (out, events) = sess.feed(&buf[..n]);
                        for line in sess.take_trace() {
                            eprintln!("[rfcomm] {line}");
                        }
                        if sess.bad_frames() != bad_before {
                            eprintln!(
                                "[rfcomm] dropped {} frame(s) with bad FCS/structure (total {})",
                                sess.bad_frames() - bad_before,
                                sess.bad_frames()
                            );
                        }
                        pending.extend(out);
                        for ev in events {
                            match ev {
                                Event::Established { dlci } => {
                                    if bridges.contains_key(&dlci) {
                                        continue;
                                    }
                                    let ch = dlci / 2;
                                    let stream = if ch == channel {
                                        "control"
                                    } else if ch == channel.saturating_add(1) {
                                        "business"
                                    } else {
                                        eprintln!("[rfcomm] ignoring DLCI {dlci} (channel {ch} not offered)");
                                        pending.extend(sess.close_dlc(dlci));
                                        continue;
                                    };
                                    let (a, b) =
                                        UnixStream::pair().map_err(|_| "socketpair failed")?;
                                    let fd: OwnedFd = a.into();
                                    if tx
                                        .send(Incoming { fd, address: address.clone(), stream })
                                        .is_err()
                                    {
                                        return Ok(());
                                    }
                                    set_nonblocking(b.as_raw_fd());
                                    eprintln!("[rfcomm] DLC established dlci={dlci} channel={ch} stream={stream}");
                                    bridges.insert(dlci, (b, stream));
                                }
                                Event::Data { dlci, data } => {
                                    if let Some((b, _)) = bridges.get(&dlci) {
                                        write_all_fd(b.as_raw_fd(), &data)
                                            .map_err(|_| "RFCOMM bridge write failed")?;
                                    }
                                }
                                Event::Closed { dlci } => {
                                    if dlci == 0 {
                                        eprintln!("[rfcomm] multiplexer closed by peer; {} DLC(s) released", bridges.len());
                                        return Ok(());
                                    }
                                    if let Some((_, stream)) = bridges.remove(&dlci) {
                                        eprintln!("[rfcomm] DLC closed by peer dlci={dlci} stream={stream}");
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Ok(()),
                }
            }
        }
        // backend -> RFCOMM for each bridge
        let mut closed: Vec<u8> = Vec::new();
        for (i, (dlci, (b, _))) in bridges.iter_mut().enumerate() {
            let revents = pfds.get(i + 1).map(|p| p.revents).unwrap_or(0);
            if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut s: &UnixStream = b;
                match s.read(&mut buf) {
                    Ok(0) => closed.push(*dlci), // backend closed its end
                    Ok(n) => {
                        let out = sess.send(*dlci, &buf[..n]);
                        for line in sess.take_trace() {
                            eprintln!("[rfcomm] {line}");
                        }
                        pending.extend(out);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => closed.push(*dlci),
                }
            }
        }
        for dlci in closed {
            bridges.remove(&dlci);
            pending.extend(sess.close_dlc(dlci));
        }
    }
}

// ---------- SDP query (replaces /usr/bin/sdptool search --bdaddr A 0xfe35) ----------

pub struct SdpQuery {
    /// BlueZ device object path (/org/bluez/hci0/dev_XX_...) used for device
    /// selection checks.
    pub device: String,
    /// Bluetooth address (AA:BB:CC:DD:EE:FF) used for the L2CAP/SDP connection.
    pub address: String,
    rx: Receiver<Result<u16>>,
    deadline: Instant,
}

impl SdpQuery {
    pub fn start(device: &str, address: &str, timeout: Duration) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let address_owned = address.to_string();
        thread::Builder::new()
            .name("sdp-query".into())
            .spawn(move || {
                let _ = tx.send(sdp_query_worker(&address_owned, timeout));
            })
            .map_err(|_| "cannot spawn SDP query worker")?;
        Ok(SdpQuery { device: device.to_string(), address: address.to_string(), rx, deadline: Instant::now() + timeout })
    }
    pub fn poll(&mut self) -> Result<Option<u16>> {
        match self.rx.try_recv() {
            Ok(Ok(ch)) => Ok(Some(ch)),
            Ok(Err(e)) => Err(e),
            Err(TryRecvError::Empty) => {
                if Instant::now() >= self.deadline {
                    Err("SDP discovery timed out".into())
                } else {
                    Ok(None)
                }
            }
            Err(TryRecvError::Disconnected) => Err("SDP discovery failed".into()),
        }
    }
}

fn sdp_query_worker(peer: &str, timeout: Duration) -> Result<u16> {
    let conn = l2cap::connect_sdp(peer).map_err(|_| "SDP discovery failed")?;
    set_nonblocking(conn.as_raw_fd());
    let req = build_search_attr_request(1, 0xfe35, &[(0x0004, 0x0004)]);
    send_pkt(&conn, &req).map_err(|_| "SDP discovery failed")?;
    let deadline = Instant::now() + timeout;
    let mut rx = Vec::new();
    let mut buf = vec![0u8; 4096];
    while Instant::now() < deadline {
        let mut p = libc::pollfd { fd: conn.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let left = deadline.saturating_duration_since(Instant::now());
        poll_fds(std::slice::from_mut(&mut p), left.as_millis().min(i32::MAX as u128) as i32);
        match recv_pkt(&conn, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                rx.extend_from_slice(&buf[..n]);
                if rx.len() >= 5 {
                    let plen = u16::from_be_bytes([rx[3], rx[4]]) as usize;
                    if rx.len() >= 5 + plen {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    match parse_channel_from_response(&rx) {
        Ok(Some(ch)) if (1..=30).contains(&ch) => Ok(ch),
        Ok(_) => Err("SDP must contain one FE35 RFCOMM service".into()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdp_query_keeps_device_path_and_address_separate() {
        // P1-2 regression: the selection check needs the BlueZ device object
        // path, while the SDP connection needs the MAC address. They must not
        // be collapsed into one string.
        let device = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF";
        let address = "AA:BB:CC:DD:EE:FF";
        let mut q = SdpQuery::start(device, address, Duration::from_millis(80)).unwrap();
        assert_eq!(q.device, device);
        assert_eq!(q.address, address);
        // On a host without Bluetooth the worker fails fast; poll only returns
        // Ok(None) while pending and Err once it finished or failed.
        for _ in 0..50 {
            match q.poll() {
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                _ => break,
            }
        }
    }

    #[test]
    fn inbound_listener_reports_bind_failure_synchronously() {
        // On a host without a Bluetooth adapter, binding L2CAP PSM 3 fails and
        // start_listeners must return Err instead of a silently dead listener.
        match start_listeners(23) {
            Ok(_) => { /* a real adapter exists: binding succeeded */ }
            Err(e) => assert!(e.contains("RFCOMM PSM 3 listen failed"), "unexpected error: {e}"),
        }
    }
}

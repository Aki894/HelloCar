//! User-space RFCOMM/SDP bridge for kernels without `rfcomm.ko` (ER6).
//!
//! Replaces HelloCar's kernel-RFCOMM / BlueZ-ProfileManager1 / sdptool paths
//! with the `hicar-rfcomm` crate:
//! - outbound DLCs: kernel L2CAP PSM 3 connect + user-space TS07.10 client
//!   handshake, then a socketpair stream handed to the backend;
//! - inbound DLCs: kernel L2CAP PSM 3 listener + user-space TS07.10 server,
//!   one socketpair stream per accepted connection (stream chosen by DLCI);
//! - SDP: user-space server on L2CAP PSM 1 (FE35/FE36 + RFCOMM channel) and a
//!   user-space SDP client query (replaces `/usr/bin/sdptool`).
#![cfg(unix)]

use super::Result;
use hicar_rfcomm::l2cap;
use hicar_rfcomm::rfcomm::{ClientSession, Event, ServerSession};
use hicar_rfcomm::sdp::{build_search_attr_request, parse_channel_from_response, SdpServer};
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
                                Event::Established => {
                                    if !established {
                                        established = true;
                                        let _ = ready.send(Ok(()));
                                    }
                                }
                                Event::Data(d) => {
                                    if established {
                                        write_all_fd(sock.as_raw_fd(), &d)
                                            .map_err(|_| "RFCOMM bridge write failed")?;
                                    }
                                }
                                Event::Closed => return Ok(()),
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
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Incoming>();
    let stop_sdp = stop.clone();
    thread::Builder::new()
        .name("sdp-server".into())
        .spawn(move || sdp_loop(channel, stop_sdp))
        .map_err(|_| "cannot spawn SDP server")?;
    let stop_rf = stop.clone();
    thread::Builder::new()
        .name("rfcomm-listen".into())
        .spawn(move || rfcomm_loop(channel as u8, stop_rf, tx))
        .map_err(|_| "cannot spawn RFCOMM listener")?;
    Ok(Listeners { rx, stop })
}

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

fn rfcomm_loop(channel: u8, stop: Arc<AtomicBool>, tx: mpsc::Sender<Incoming>) {
    let listener = match l2cap::listen_rfcomm() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hellocar: RFCOMM PSM 3 listen failed: {e}");
            return;
        }
    };
    set_nonblocking(listener.as_raw_fd());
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
                        let _ = conn_worker(conn, address, channel, tx);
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
    let mut bridge: Option<UnixStream> = None;
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        for f in pending.drain(..) {
            send_pkt(&l2, &f).map_err(|_| "RFCOMM transport write failed")?;
        }
        let mut pfds = [
            libc::pollfd { fd: l2.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd {
                fd: bridge.as_ref().map(|b| b.as_raw_fd()).unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        poll_fds(&mut pfds, PUMP_POLL_MS);
        if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            loop {
                match recv_pkt(&l2, &mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        let (out, events) = sess.feed(&buf[..n]);
                        pending.extend(out);
                        for ev in events {
                            match ev {
                                Event::Established => {
                                    if bridge.is_none() {
                                        let dlci = sess.active_dlci().unwrap_or(0);
                                        let ch = dlci / 2;
                                        let stream = if ch == channel {
                                            "control"
                                        } else if ch == channel.saturating_add(1) {
                                            "business"
                                        } else {
                                            return Ok(());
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
                                        bridge = Some(b);
                                    }
                                }
                                Event::Data(d) => {
                                    if let Some(b) = &bridge {
                                        write_all_fd(b.as_raw_fd(), &d)
                                            .map_err(|_| "RFCOMM bridge write failed")?;
                                    }
                                }
                                Event::Closed => return Ok(()),
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Ok(()),
                }
            }
        }
        if let Some(b) = &bridge {
            if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut s = b;
                match s.read(&mut buf) {
                    Ok(0) => return Ok(()), // backend closed
                    Ok(n) => pending.extend(sess.send(&buf[..n])),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Ok(()),
                }
            }
        }
    }
}

// ---------- SDP query (replaces /usr/bin/sdptool search --bdaddr A 0xfe35) ----------

pub struct SdpQuery {
    pub peer: String,
    rx: Receiver<Result<u16>>,
    deadline: Instant,
}

impl SdpQuery {
    pub fn start(peer: &str, timeout: Duration) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let peer_owned = peer.to_string();
        thread::Builder::new()
            .name("sdp-query".into())
            .spawn(move || {
                let _ = tx.send(sdp_query_worker(&peer_owned, timeout));
            })
            .map_err(|_| "cannot spawn SDP query worker")?;
        Ok(SdpQuery { peer: peer.to_string(), rx, deadline: Instant::now() + timeout })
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

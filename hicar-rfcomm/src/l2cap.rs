//! Raw kernel L2CAP sockets (Linux only).
//!
//! The ER6 kernel has Bluetooth core with L2CAP networking (`bluetooth.ko`)
//! but no RFCOMM module. These wrappers open `AF_BLUETOOTH`/`SOCK_SEQPACKET`/
//! `BTPROTO_L2CAP` sockets so the user-space RFCOMM/SDP state machines in this
//! crate can listen on PSM 1 (SDP), PSM 3 (RFCOMM) and dial a peer's PSM.
//!
//! `sockaddr_l2` layout (Linux `include/uapi/linux/bluetooth/l2cap.h`):
//!   u16 family; u16 psm (LE); bdaddr_t bdaddr (6 octets, reversed MAC order);
//!   u16 cid; u8 bdaddr_type; (2 bytes padding).
//!
//! Reference: the author's Perl bridge builds the same address with
//! `pack("S S a6 S C x", 31, $psm, $reversed_mac, 0, 0)`.

#![cfg(target_os = "linux")]

use std::io;
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};

pub const AF_BLUETOOTH: i32 = 31;
pub const BTPROTO_L2CAP: i32 = 0;
const SOCK_SEQPACKET: i32 = 5;
const SOCK_CLOEXEC: i32 = 0o2000000;
const PSM_SDP: u16 = 1;
const PSM_RFCOMM: u16 = 3;

/// Linux `struct sockaddr_l2` (14 bytes with padding).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrL2 {
    l2_family: u16,
    l2_psm: u16, // little-endian on the wire (kernel __le16)
    l2_bdaddr: [u8; 6],
    l2_cid: u16,
    l2_bdaddr_type: u8,
    _pad: u8,
}

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const SockaddrL2, len: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn connect(fd: i32, addr: *const SockaddrL2, len: u32) -> i32;
    fn accept4(fd: i32, addr: *mut SockaddrL2, len: *mut u32, flags: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn __errno_location() -> *mut i32;
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { *__errno_location() })
}

/// Parse "AA:BB:CC:DD:EE:FF" into the kernel's reversed 6-octet order.
pub fn mac_to_bdaddr(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        out[5 - i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn sockaddr(psm: u16, bdaddr: [u8; 6]) -> SockaddrL2 {
    SockaddrL2 {
        l2_family: AF_BLUETOOTH as u16,
        l2_psm: psm.to_le(),
        l2_bdaddr: bdaddr,
        l2_cid: 0,
        l2_bdaddr_type: 0,
        _pad: 0,
    }
}

fn new_socket() -> io::Result<OwnedFd> {
    let fd = unsafe { socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC, BTPROTO_L2CAP) };
    if fd < 0 {
        return Err(last_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Listen on a PSM (any local adapter address). `psm` 1 = SDP, 3 = RFCOMM.
pub fn listen_psm(psm: u16, backlog: i32) -> io::Result<OwnedFd> {
    let fd = new_socket()?;
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&fd);
    let sa = sockaddr(psm, [0; 6]);
    if unsafe { bind(raw, &sa as *const SockaddrL2, std::mem::size_of::<SockaddrL2>() as u32) } != 0
    {
        return Err(last_error());
    }
    if unsafe { listen(raw, backlog) } != 0 {
        return Err(last_error());
    }
    Ok(fd)
}

/// Convenience: SDP server listener (PSM 1).
pub fn listen_sdp() -> io::Result<OwnedFd> {
    listen_psm(PSM_SDP, 2)
}

/// Convenience: RFCOMM listener (PSM 3).
pub fn listen_rfcomm() -> io::Result<OwnedFd> {
    listen_psm(PSM_RFCOMM, 2)
}

/// Accept one inbound connection; returns (fd, peer bdaddr reversed).
pub fn accept(listener: &OwnedFd) -> io::Result<(OwnedFd, [u8; 6])> {
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(listener);
    let mut sa = sockaddr(0, [0; 6]);
    let mut len = std::mem::size_of::<SockaddrL2>() as u32;
    let fd = unsafe { accept4(raw, &mut sa as *mut SockaddrL2, &mut len, SOCK_CLOEXEC) };
    if fd < 0 {
        return Err(last_error());
    }
    Ok((unsafe { OwnedFd::from_raw_fd(fd) }, sa.l2_bdaddr))
}

/// Connect to a peer's PSM. `mac` is "AA:BB:CC:DD:EE:FF".
pub fn connect_psm(psm: u16, mac: &str) -> io::Result<OwnedFd> {
    let bdaddr = mac_to_bdaddr(mac)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid MAC"))?;
    let fd = new_socket()?;
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(&fd);
    let sa = sockaddr(psm, bdaddr);
    if unsafe { connect(raw, &sa as *const SockaddrL2, std::mem::size_of::<SockaddrL2>() as u32) }
        != 0
    {
        return Err(last_error());
    }
    Ok(fd)
}

/// Convenience: dial a peer's RFCOMM PSM 3 / SDP PSM 1.
pub fn connect_rfcomm(mac: &str) -> io::Result<OwnedFd> {
    connect_psm(PSM_RFCOMM, mac)
}
pub fn connect_sdp(mac: &str) -> io::Result<OwnedFd> {
    connect_psm(PSM_SDP, mac)
}

/// One seqpacket send (whole frame).
pub fn send_packet(fd: &OwnedFd, data: &[u8]) -> io::Result<usize> {
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(fd);
    let n = unsafe { send(raw, data.as_ptr(), data.len(), 0) };
    if n < 0 {
        Err(last_error())
    } else {
        Ok(n as usize)
    }
}

/// One seqpacket receive into `buf`; returns bytes read (0 = peer closed).
pub fn recv_packet(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    let raw = std::os::unix::io::AsRawFd::as_raw_fd(fd);
    let n = unsafe { recv(raw, buf.as_mut_ptr(), buf.len(), 0) };
    if n < 0 {
        Err(last_error())
    } else {
        Ok(n as usize)
    }
}

/// Close a raw fd (used in tests where a socket cannot be opened on a CI box).
#[allow(dead_code)]
pub(crate) fn close_raw(fd: RawFd) {
    unsafe {
        close(fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parse_reverses_octets() {
        // 11:22:33:44:55:66 -> bdaddr bytes [66,55,44,33,22,11]
        assert_eq!(
            mac_to_bdaddr("11:22:33:44:55:66"),
            Some([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        );
        assert_eq!(mac_to_bdaddr("bad"), None);
    }

    #[test]
    fn sockaddr_l2_layout() {
        assert_eq!(std::mem::size_of::<SockaddrL2>(), 14);
        let sa = sockaddr(3, [1, 2, 3, 4, 5, 6]);
        assert_eq!(sa.l2_family, 31);
        assert_eq!(sa.l2_psm, 3u16.to_le());
        assert_eq!(sa.l2_bdaddr[0], 1);
        assert_eq!(sa.l2_bdaddr_type, 0);
    }

    /// Opening an L2CAP socket only succeeds with a Bluetooth-enabled kernel;
    /// on machines without Bluetooth the call fails with EAFNOSUPPORT /
    /// EPROTONOSUPPORT / EPERM. Either way the FFI must not crash.
    #[test]
    fn listen_fails_cleanly_without_bluetooth() {
        match listen_sdp() {
            Ok(_fd) => { /* Bluetooth core present (e.g. a Linux box with bluetooth.ko) */ }
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                assert!(
                    code == 97 /* EAFNOSUPPORT */
                        || code == 93 /* EPROTONOSUPPORT */
                        || code == 1 /* EPERM */
                        || code == 13 /* EACCES */
                        || code == 19 /* ENODEV */
                        || code == 2,  /* ENOENT */
                    "unexpected errno {code}: {e}"
                );
            }
        }
    }
}

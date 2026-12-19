//! Raw-HCI legacy LE advertising fallback.
//!
//! BlueZ 5.66 implements `LEAdvertisingManager1` through the kernel mgmt
//! "Add Advertising"/"Read Advertising Features" commands (Linux >= 4.12).
//! The ER6 kernel is 4.4, so `bluetoothd` never registers the
//! `LEAdvertisingManager1` D-Bus interface and HelloCar's `RegisterAdvertisement`
//! fails. This module drives the controller directly with the legacy
//! `HCI_LE_Set_Advertising_*` commands through a raw HCI socket.
//!
//! The advertising payload mirrors BlueZ `bt_ad_generate()` output for
//! HelloCar's advertisement (Type "peripheral", Discoverable true):
//!   Service Data 16-bit UUID 0xFDEE + beacon payload
//!   Complete Local Name "HelloCar"
//!   Flags 0x06 (LE General Discoverable + BR/EDR Not Supported)
#![cfg(unix)]

use super::Result;
use std::io;
use std::mem;
use std::time::{Duration, Instant};

const AF_BLUETOOTH: i32 = 31;
const BTPROTO_HCI: i32 = 1;
const HCI_CHANNEL_RAW: u16 = 0;
const HCI_EVENT_PKT: u8 = 0x04;
const EVT_CMD_COMPLETE: u8 = 0x0e;
const EVT_CMD_STATUS: u8 = 0x0f;
const OGF_LE: u16 = 0x08;
const ADV_INTERVAL: u16 = 0x00a0; // 100 ms
const MAX_ADV_DATA: usize = 31;

#[repr(C)]
struct SockaddrHci {
    hci_family: u16,
    hci_dev: u16,
    hci_channel: u16,
}

fn open_hci(dev: u16) -> Result<i32> {
    let fd = unsafe { libc::socket(AF_BLUETOOTH, libc::SOCK_RAW | libc::SOCK_CLOEXEC, BTPROTO_HCI) };
    if fd < 0 {
        return Err(format!("cannot open HCI socket: {}", io::Error::last_os_error()));
    }
    let sa = SockaddrHci { hci_family: AF_BLUETOOTH as u16, hci_dev: dev, hci_channel: HCI_CHANNEL_RAW };
    if unsafe {
        libc::bind(
            fd,
            &sa as *const SockaddrHci as *const libc::sockaddr,
            mem::size_of::<SockaddrHci>() as libc::socklen_t,
        )
    } != 0
    {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("cannot bind HCI device {dev}: {e}"));
    }
    Ok(fd)
}

fn send_cmd(fd: i32, ocf: u16, params: &[u8]) -> Result<()> {
    let opcode = (OGF_LE << 10) | (ocf & 0x03ff);
    let mut pkt = Vec::with_capacity(3 + params.len());
    pkt.extend_from_slice(&opcode.to_le_bytes());
    pkt.push(params.len() as u8);
    pkt.extend_from_slice(params);
    let n = unsafe { libc::send(fd, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0) };
    if n != pkt.len() as isize {
        return Err(format!("HCI command 0x{opcode:04x} send failed: {}", io::Error::last_os_error()));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buf = [0u8; 260];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("HCI command 0x{opcode:04x} timeout"));
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if r <= 0 {
            continue;
        }
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            continue;
        }
        let n = n as usize;
        if n < 3 || buf[0] != HCI_EVENT_PKT {
            continue;
        }
        let ev = buf[1];
        if ev == EVT_CMD_COMPLETE && n >= 7 && u16::from_le_bytes([buf[4], buf[5]]) == opcode {
            let status = buf[6];
            if status != 0 {
                return Err(format!("HCI command 0x{opcode:04x} failed: status 0x{status:02x}"));
            }
            return Ok(());
        }
        if ev == EVT_CMD_STATUS && n >= 7 && u16::from_le_bytes([buf[4], buf[5]]) == opcode {
            let status = buf[3];
            if status != 0 {
                return Err(format!("HCI command 0x{opcode:04x} failed: status 0x{status:02x}"));
            }
            return Ok(());
        }
    }
}

/// Legacy advertising data matching BlueZ's `bt_ad_generate()` for HelloCar:
/// service data (0xFDEE + payload), complete local name, flags 0x06.
pub fn build_adv_data(local_name: &str, service_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // Service Data - 16-bit UUID (0xFDEE little-endian)
    let sd_len = 2 + service_data.len();
    if sd_len + 1 <= MAX_ADV_DATA && sd_len < 0xff {
        out.push((sd_len + 1) as u8);
        out.push(0x16);
        out.push(0xee);
        out.push(0xfd);
        out.extend_from_slice(service_data);
    }
    // Complete Local Name
    let name = local_name.as_bytes();
    if !name.is_empty() && out.len() + 2 + name.len() <= MAX_ADV_DATA && name.len() < 0xff {
        out.push((name.len() + 1) as u8);
        out.push(0x09);
        out.extend_from_slice(name);
    }
    // Flags: LE General Discoverable (0x02) + BR/EDR Not Supported (0x04)
    if out.len() + 3 <= MAX_ADV_DATA {
        out.push(0x02);
        out.push(0x01);
        out.push(0x06);
    }
    out.truncate(MAX_ADV_DATA);
    out
}

/// Enable legacy connectable advertising (ADV_IND, public address) on `dev`
/// with the given ADV data (<= 31 bytes).
pub fn start_advertising(dev: u16, adv_data: &[u8]) -> Result<()> {
    if adv_data.len() > MAX_ADV_DATA {
        return Err("advertising data exceeds 31 bytes".into());
    }
    let fd = open_hci(dev)?;
    let res = (|| -> Result<()> {
        // LE Set Advertising Parameters (OCF 0x0006)
        let mut p = Vec::with_capacity(15);
        p.extend_from_slice(&ADV_INTERVAL.to_le_bytes());
        p.extend_from_slice(&ADV_INTERVAL.to_le_bytes());
        p.push(0x00); // ADV_IND: connectable undirected
        p.push(0x00); // own address: public
        p.push(0x00); // direct address type: public
        p.extend_from_slice(&[0u8; 6]); // direct address
        p.push(0x07); // all three advertising channels
        p.push(0x00); // filter policy: process all
        send_cmd(fd, 0x0006, &p)?;
        // LE Set Advertising Data (OCF 0x0008)
        let mut d = vec![0u8; MAX_ADV_DATA + 1];
        d[0] = adv_data.len() as u8;
        d[1..1 + adv_data.len()].copy_from_slice(adv_data);
        send_cmd(fd, 0x0008, &d)?;
        // LE Set Advertising Enable (OCF 0x000A)
        send_cmd(fd, 0x000a, &[0x01])?;
        Ok(())
    })();
    unsafe { libc::close(fd) };
    res
}

/// Disable advertising on `dev`.
pub fn stop_advertising(dev: u16) -> Result<()> {
    let fd = open_hci(dev)?;
    let res = send_cmd(fd, 0x000a, &[0x00]);
    unsafe { libc::close(fd) };
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adv_data_matches_bluez_layout() {
        let payload = [1u8, 1, 1, 3, 0xaa, 0xbb, 0xcc, 4, 0xdd, 16, 7];
        let d = build_adv_data("HelloCar", &payload);
        // Service Data 16-bit UUID FDEE
        assert_eq!(d[0], 0x0e); // 1 type + 2 uuid + 11 payload
        assert_eq!(d[1], 0x16);
        assert_eq!(&d[2..4], &[0xee, 0xfd]);
        assert_eq!(&d[4..15], &payload);
        // Complete local name
        assert_eq!(d[15], 0x09);
        assert_eq!(d[16], 0x09);
        assert_eq!(&d[17..25], b"HelloCar");
        // Flags
        assert_eq!(&d[25..28], &[0x02, 0x01, 0x06]);
        assert_eq!(d.len(), 28);
    }

    #[test]
    fn adv_data_never_exceeds_31() {
        let big = vec![0x55u8; 40];
        let d = build_adv_data(&"N".repeat(40), &big);
        assert!(d.len() <= MAX_ADV_DATA);
        // Oversized service data is dropped; name truncated to fit / dropped; flags still fit.
        let d2 = build_adv_data("HelloCar", &[]);
        assert_eq!(d2[0], 0x03); // uuid only: 1+2
        assert!(d2.len() <= MAX_ADV_DATA);
    }
}

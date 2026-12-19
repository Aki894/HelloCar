//! User-space RFCOMM (TS 07.10) + SDP over kernel L2CAP sockets.
//!
//! Motivation: the ER6 head unit (Linux 4.4.84, armv7) has `bluetooth.ko` and
//! `hci_uart.ko` but no `rfcomm.ko` (nor built-in RFCOMM). HelloCar's stock
//! `radio.rs` uses `socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)` and
//! BlueZ `ProfileManager1`, which need kernel RFCOMM. The author's ER6 bridge
//! (`banma-er6-linuxplay/er6/linuxplay/linux-platform-er6.pl`) instead uses
//! kernel L2CAP sockets (`AF_BLUETOOTH`, `SOCK_SEQPACKET`, `BTPROTO_L2CAP`) and
//! implements TS 07.10 multiplexing and SDP in user space.
//!
//! This crate is the prototype of that idea in Rust:
//! - `ts0710`: RFCOMM frame codec (address/control/length/FCS/credit).
//! - `sdp`:    SDP record + PDU server/client helpers.
//! - `rfcomm`: server (inbound) and client (outbound) session state machines.
//! - `l2cap`:  (feature `l2cap`, Linux only) kernel L2CAP socket wrappers.
//!
//! Pure logic: no dependencies beyond `std`.

#[cfg(target_os = "linux")]
pub mod l2cap;
pub mod rfcomm;
pub mod sdp;
pub mod ts0710;

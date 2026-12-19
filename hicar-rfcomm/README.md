# hicar-rfcomm — user-space RFCOMM/TS 07.10 + SDP for HelloCar on ER6

The 2020 Roewe ER6 head unit (`Linux 4.4.84` armv7) has `bluetooth.ko` and `hci_uart.ko` but **no `rfcomm.ko`** (not built-in either). HelloCar's stock `radio.rs` opens `socket(31, SOCK_STREAM, BTPROTO_RFCOMM=3)` and uses BlueZ `ProfileManager1` (which listens on kernel RFCOMM sockets), so it cannot run unmodified.

The author's ER6 LinuxPlay bridge (`banma-er6-linuxplay/er6/linuxplay/linux-platform-er6.pl`) proves the way out on the same kernel: use **kernel L2CAP sockets** (`AF_BLUETOOTH=31`, `SOCK_SEQPACKET`, `BTPROTO_L2CAP=0`) and implement TS 07.10 multiplexing (RFCOMM) and SDP in user space.

This crate is the M1 prototype of that approach in Rust (stdlib only):

| Module | What it does |
|---|---|
| `ts0710` | RFCOMM frame codec: address (EA/C-R/DLCI), control (SABM/UA/DM/DISC/UIH), 1–2 octet length, credit byte (UIH with P/F=1), FCS (reversed CRC-8 poly 0x07 over address+control+length), MCC frames. |
| `sdp` | SDP data elements, HelloCar's FE35/FE36 service records (L2CAP→RFCOMM channel, BrowseGroup, ServiceName), SDP server (ServiceSearch 0x02 / ServiceAttribute 0x04 / ServiceSearchAttribute 0x06 → 0x03/0x05/0x07 + error response), and client helpers (query builder + RFCOMM channel extraction, replaces `/usr/bin/sdptool`). |
| `rfcomm` | `ServerSession` (phone initiates: SABM→UA+MSC cmd; PN cmd→PN response k=15; MSC/MCC echoes; DISC/DM; 120-byte chunks, no TX credit gate as in the Perl bridge) and `ClientSession` (car dials: SABM(mux)→UA→PN cmd(k=15)+SABM(dlci)→UA→MSC cmd; TX credit-gated; replenishes 1 credit per received data frame). |
| `l2cap` (Linux only) | Raw FFI wrappers: `socket/bind/listen/accept4/connect/recv/send` with the 14-byte `sockaddr_l2` layout (PSM little-endian, bdaddr reversed MAC), `listen_sdp()` (PSM 1), `listen_rfcomm()` (PSM 3), `connect_rfcomm(mac)` / `connect_sdp(mac)`. |

## Test

```sh
rustc --version   # tested with 1.100.1 (WSL Ubuntu 24.04)
cargo test
```

26 unit tests, no external deps. They include the three parse vectors from the author's `tests/test_rfcomm_parse.pl` (credit-UIH `1b ff 01 0f 93`, credit-UIH+data+SABM no misalignment, plain UIH), a client↔server loopback handshake/data/credit exchange, SDP request→response→channel round-trips and the L2CAP sockaddr layout.

## Status / next

- Done: protocol logic + unit tests (M1 step 1).
- Next: wire into a HelloCar fork (replace `radio.rs` RFCOMM/ProfileManager1/sdptool paths with these modules, `hotspot()` → vendor P2P-GO, relax `Offer` validation), cross-compile to `armv7-unknown-linux-gnueabihf`, then M3 on-car pairing/media trial.
- References: `LF2023/er6play` (fork of banma-er6-linuxplay, author's Perl bridge), `Aki894/HelloCar` (commit fc4eae2), `LF2023/er6-private` (car evidence, private).

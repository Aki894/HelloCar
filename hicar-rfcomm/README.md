# hicar-rfcomm — user-space RFCOMM/TS 07.10 + SDP for HelloCar on ER6

The 2020 Roewe ER6 head unit (`Linux 4.4.84` armv7) has `bluetooth.ko` and `hci_uart.ko` but **no `rfcomm.ko`** (not built-in either). HelloCar's stock `radio.rs` opens `socket(31, SOCK_STREAM, BTPROTO_RFCOMM=3)` and uses BlueZ `ProfileManager1` (which listens on kernel RFCOMM sockets), so it cannot run unmodified.

The author's ER6 LinuxPlay bridge (`banma-er6-linuxplay/er6/linuxplay/linux-platform-er6.pl`) proves the way out on the same kernel: use **kernel L2CAP sockets** (`AF_BLUETOOTH=31`, `SOCK_SEQPACKET`, `BTPROTO_L2CAP=0`) and implement TS 07.10 multiplexing (RFCOMM) and SDP in user space.

This crate is the M1 prototype of that approach in Rust (stdlib only):

| Module | What it does |
|---|---|
| `ts0710` | RFCOMM frame codec: address (EA/C-R/DLCI), control (SABM/UA/DM/DISC/UIH), 1–2 octet length (`(len<<1)|1` for ≤127; 2-octet `(len&0x7f)<<1, len>>7` for UIH only — Linux/btstack/Wireshark layout), credit byte (UIH with P/F=1), FCS (reversed CRC-8 poly 0x07; **UIH: address+control only; other frames: address+control+length** — Linux `__fcs`/`__fcs2`, btstack §5.1.1), structural validity + MCC frames. |
| `sdp` | SDP data elements, HelloCar's FE35/FE36 service records (L2CAP→RFCOMM channel, BrowseGroup, ServiceName), SDP server (ServiceSearch 0x02 / ServiceAttribute 0x04 / ServiceSearchAttribute 0x06 → 0x03/0x05/0x07 + error response), and client helpers (query builder + RFCOMM channel extraction, replaces `/usr/bin/sdptool`). |
| `rfcomm` | `ServerSession` (phone initiates: one L2CAP connection = multiplexer with any number of DLCIs; per-DLC SABM→UA+MSC cmd, PN cmd→PN response (request `cl=0xF0` is answered with `cl=0xE0` CBFC_R and k=15, request `cl=0` with `cl=0`/k=0 per TS 07.10 §5.5.3; Android only enables credit flow control on `0xE0`), MSC/MCC echoes, DISC/DM per DLC or mux, per-DLC TX credit-gated in CBFC mode in chunks capped by the PN-negotiated MTU (a PN with 0 credits blocks TX until UIH P/F credits arrive) and ungated in basic TS 07.10 mode, RX credit replenish of 15 when <5 left under credit flow control, `close_dlc`, payload-free `take_trace()` diagnostics) and `ClientSession` (car dials: SABM(mux)→UA→PN cmd(k=15)+SABM(dlci)→UA→MSC cmd; TX credit-gated and capped by the peer's PN MTU; credits on payload+credit frames are applied; replenishes 1 credit per received data frame). Both drop frames with bad FCS/structure and count them. |
| `l2cap` (Linux only) | Raw FFI wrappers: `socket/bind/listen/accept4/connect/recv/send` with the 14-byte `sockaddr_l2` layout (PSM little-endian, bdaddr reversed MAC), `listen_sdp()` (PSM 1), `listen_rfcomm()` (PSM 3), `connect_rfcomm(mac)` / `connect_sdp(mac)`. |

## Test

```sh
rustc --version   # tested with 1.100.1 (WSL Ubuntu 24.04)
cargo test
```

45 unit tests, no external deps. RFCOMM vectors are independent of this crate's encoder: Linux kernel `__fcs`/`__fcs2`/`__len16` expectations (SABM `03 3f 01 1c`, UA `1b 73 01 18`, DM `1b 1f 01 f9`, DISC `13 53 01 77`, UIH `1b ef 07 41 42 43 8f`, credit-UIH `1b ff 01 0f 93`, MSC `03 ef 09 e3 05 0b 8d 70`, 2-octet lengths 128/200/300/666/0x7fff), the Perl test vectors (its plain-UIH vector's FCS octet was a placeholder and is now asserted invalid), bad-FCS drops on both sessions, payload+credit frames, multi-DLC isolation/replenishment/reopen, TX credit+MTU gating (PN MTU 64 + 1 credit -> one 64-byte frame, rest waits for credits), TS 07.10 `cl=0` fallback (no credit gating), PN response `cl=0xE0` assertion, payload-free trace, truncated frames, SDP round-trips and the L2CAP sockaddr layout.

## Protocol conformance notes (review P0-1, plus 2026-12-20 v8)

- FCS scope: UIH frames carry CRC over Address+Control only; SABM/UA/DM/DISC/MSC(MCC) frames over Address+Control+Length. Computed over the length octet or over the payload for UIH is wrong and rejected.
- 2-octet length: the 15-bit value is `len << 1` little-endian (`l0=(len&0x7f)<<1`, `l1=len>>7`), decode `(l0>>1)|(l1<<7)`. Only UIH may use it; a command with a 2-octet or non-zero length is invalid.
- `Frame::accepted()` = structurally valid and FCS correct; the sessions ignore anything else (and count it).
- PN convergence layer: a responder must answer `cl=0xF0` (CBFC_I) with `cl=0xE0` (CBFC_R) and `cl=0` with `cl=0` (TS 07.10 §5.5.3). AOSP `PORT_ParNegCnf` only enables credit flow control when it sees `0xE0`; echoing `0xF0` drops Android/HarmonyOS to basic TS 07.10, where it ignores our credits, never replenishes TX credits, and misparses our credit UIH frames. Fixed in `ServerSession::handle_mcc` / `ClientSession::handle_mcc`; non-CBFC PN now switches the DLC to ungated TX with no credit frames.

## Status / next

- Done: protocol logic + unit tests (M1 step 1); conformance fixes from the Codex review (P0-1) applied 2026-12-19; second-round fix: ServerSession/ClientSession TX now honour negotiated credits and MTU (2026-12-19); v8: PN CBFC_R response fix, TS 07.10 fallback, payload-free trace for auth/RFCOMM diagnostics (2026-12-20).
- Next: wire into a HelloCar fork (replace `radio.rs` RFCOMM/ProfileManager1/sdptool paths with these modules, `hotspot()` → vendor P2P-GO, relax `Offer` validation), cross-compile to `armv7-unknown-linux-gnueabihf`, then M3 on-car pairing/media trial.
- References: `LF2023/er6play` (fork of banma-er6-linuxplay, author's Perl bridge), `Aki894/HelloCar` (commit fc4eae2), `LF2023/er6-private` (car evidence, private).

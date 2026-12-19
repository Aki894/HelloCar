# ER6 fork notes — user-space RFCOMM/SDP (no kernel `rfcomm.ko`)

Fork of HelloCar (`Aki894/HelloCar` @ `fc4eae2`) for the 2020 Roewe/Feifan ER6 head unit
(Linux 4.4.84 armv7, `bluetooth.ko` + `hci_uart.ko` present, **no `rfcomm.ko`**).

The stock radio uses kernel RFCOMM sockets (`BTPROTO_RFCOMM`), BlueZ `ProfileManager1`
and `/usr/bin/sdptool` — all unavailable without kernel RFCOMM. This fork routes the
same protocol over kernel **L2CAP** sockets (`BTPROTO_L2CAP`) with user-space TS 07.10
and SDP from the bundled `hicar-rfcomm/` crate (same git tree as `LF2023/hicar-rfcomm`).

## What changed

| File | Change |
|---|---|
| `Cargo.toml` | new dependency `hicar-rfcomm = { path = "hicar-rfcomm" }` |
| `hicar-rfcomm/` | user-space TS 07.10 / SDP crate (frame codec, SDP server/client, RFCOMM server/client sessions, L2CAP socket FFI) |
| `src/hicar/user_rfcomm.rs` | new: bridge threads between L2CAP and the backend's stream fds — `dial()` (client role: PSM 3 connect + ClientSession handshake + byte pump over a socketpair), `start_listeners()` (SDP server PSM 1 + RFCOMM listener PSM 3; one socketpair per accepted DLC, stream selected by DLCI: `channel*2` = control, `(channel+1)*2` = business), `SdpQuery` (client SDP query replacing `sdptool`) |
| `src/hicar/radio.rs` | removed `rfcomm_socket`/`rfcomm_ready`/sdptool `SdpQuery`/`rfcomm_channel`; `activate()` starts user-space listeners instead of BlueZ `ProfileManager1.RegisterProfile`; reconnect/business dials use `user_rfcomm::dial`; `poll_inbound()` forwards accepted DLCs to the backend as `rfcomm` events; `hotspot()` reads the **vendor P2P-GO hotspot** (iw / sysfs / ip) instead of creating an AP via NetworkManager |
| `src/hicar/le_adv.rs` | new (unix): raw-HCI legacy LE advertising fallback — `HCI_LE_Set_Advertising_Parameters` (ADV_IND, 100 ms, public addr, all 3 channels) / `Set_Advertising_Data` / `Set_Advertising_Enable` sent over an `AF_BLUETOOTH` `SOCK_RAW` HCI socket with Cmd Complete/Status checking; payload built to match BlueZ `bt_ad_generate()` (Service Data 0xFDEE=beacon payload, Complete Local Name `HelloCar`, Flags 0x06; 28 bytes) |
| `src/hicar/session.rs` | `Offer::parse` relaxed: owner/client must be in the same private /24 (was hard-coded `192.168.49.x`), frequency any 5 GHz value (was `5745` only) |

Still uses BlueZ (D-Bus) for: `AgentManager1` pairing agent, `Adapter1` properties/address,
`Device1` properties, and the raw HCI `mgmt` socket for bondable/connectable settings.

LE advertising: `activate()` still tries BlueZ `LEAdvertisingManager1.RegisterAdvertisement`
first and, if that fails, falls back to `le_adv::start_advertising()` (see above); the fallback
is stopped in `cleanup()`. Log lines: `[radio] LE advertising via BlueZ unavailable: ...; trying raw HCI LE advertising`
then `[radio] raw HCI LE advertising enabled (28 bytes)` or `[radio] raw HCI LE advertising failed: ...`.

## New environment/config inputs

| Variable | Meaning |
|---|---|
| `HELLOCAR_AP_PASSWORD` | **required** in vendor-hotspot mode: the existing P2P-GO hotspot passphrase (the phone receives it in the offer) |
| `HELLOCAR_CLIENT_IP` | optional: IP offered to the phone as its own address (default: owner IP with last octet +1) |

`--network-interface IFACE` must name the existing P2P-GO interface (e.g. `p2p-wlan0-0`);
it is read, not created or modified.

## Known limitations / to verify on the car

- **SDP**: resolved by registering the FE35/FE36 ServiceRecords (with `ServiceRecord` XML, no
  `Channel` option) through BlueZ `ProfileManager1.RegisterProfile`; BlueZ's own SDP server on
  PSM 1 answers the queries and does not open a kernel RFCOMM socket. Our user-space SDP server
  is no longer started (`sdp_loop` kept for reference).
- **LE advertising**: on Linux 4.4 BlueZ 5.66 registers no `LEAdvertisingManager1` (it needs mgmt
  `Add Advertising`, >= 4.12), so the BlueZ path fails and the raw-HCI `le_adv` fallback takes
  over. Verified only by unit tests + compile so far; the connectable `ADV_IND` on hci0 and the
  phone seeing `HelloCar` still need on-car confirmation.
- Client-side TS 07.10 TX is credit-gated with plain 120-byte chunking (the iAP2-specific
  message-boundary handling of the author's bridge is not ported; HiCar may need its own).
- No cross-compile target added yet (`armv7-unknown-linux-gnueabihf`); code is `#![cfg(unix)]`
  and builds on x86_64 Linux with the existing test suite: 57/57 lib tests pass.
- Verified only as `cargo check` / `cargo test --lib` on x86_64; no on-car run yet.

## Cross-compile (x86_64 Linux host -> armv7-unknown-linux-gnueabihf)

Build host: home-ai (Ubuntu 24.04, x86_64). The car runs Debian 12 glibc 2.36 sysroot (`hicar-sysroot`),
so the binary must not require symbols newer than 2.36.

```sh
# 1) Rust target (rsproxy mirror was used on home-ai)
RUSTUP_DIST_SERVER=https://rsproxy.cn rustup target add armv7-unknown-linux-gnueabihf --toolchain stable
# 2) Cross gcc + armhf libc headers
sudo apt-get install -y --no-install-recommends gcc-arm-linux-gnueabihf libc6-dev-armhf-cross
# 3) Debian 12 armhf glibc 2.36 sysroot for linking
#    (Ubuntu's cross libc is 2.39 -> "GLIBC_2.39 not found" on the car sysroot)
curl -O https://security.debian.org/debian-security/pool/updates/main/g/glibc/libc6_2.36-9+deb12u15_armhf.deb
curl -O https://security.debian.org/debian-security/pool/updates/main/g/glibc/libc6-dev_2.36-9+deb12u15_armhf.deb
mkdir -p ~/armhf-sysroot && cd ~/armhf-sysroot
dpkg-deb -x ../libc6_2.36-9+deb12u15_armhf.deb . && dpkg-deb -x ../libc6-dev_2.36-9+deb12u15_armhf.deb .
# 4) Build
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
S=$HOME/armhf-sysroot
export RUSTFLAGS="-C link-arg=-B$S/usr/lib/arm-linux-gnueabihf/ -C link-arg=-Wl,--sysroot=$S"
cargo build --release --target armv7-unknown-linux-gnueabihf
```

Notes:
- `-B <dir>` + `-Wl,--sysroot` are both needed: Ubuntu's cross gcc ignores `--sysroot` alone for its
  multiarch libc search and still links `/usr/arm-linux-gnueabihf/lib/libc.so.6` (2.39). `-B` redirects
  crt/libc startfile search to the Debian sysroot and `ld --sysroot` resolves the libc.so linker script's
  absolute `/lib/...` paths inside it.
- Result: `target/armv7-unknown-linux-gnueabihf/release/hellocar` (ELF 32-bit ARM, needs GLIBC <= 2.34),
  sha256 `6a0613bea19635a24b5a7de0d336620a6e73333d3686c34bb0d8c7f117ec924a` (1,219,844 bytes; includes er6-consumer + le_adv).
  Smoke-tested with qemu-arm + the Debian 12 glibc 2.36 sysroot: `--help` / `--version` OK.
- If crates.io is slow: `cargo --config 'source.crates-io.replace-with="rsproxy-sparse"' --config 'source.rsproxy-sparse.registry="sparse+https://rsproxy.cn/index/"' ...`.

## er6-consumer (`er6-consumer/`)

Rust (std only, no deps) consumer for HelloCar's `media.sock` (records: u32 LE N | kind | flags | reserved | pts_us | payload).

- Listens on `--live-socket /run/hellocar/media.sock` (Unix stream server), accepts the receiver.
- Video (kind 2, H.264 Annex B) -> stdin of `gst-launch-1.0 -q fdsrc ! video/x-h264,stream-format=byte-stream ! h264parse !
  ducatih264decvpe ! videoconvert ! waylandsink sync=false` (env `XDG_RUNTIME_DIR=/data/wayland`, `WAYLAND_DISPLAY=wayland-0`
  if unset) — the same pipeline host_er6.js verified on this unit (no videoscale: ducatih264decvpe hangs).
- Audio (kind 3, PCM s16le 44100 stereo) -> stdin of `aplay -q -D default -f S16_LE -r 44100 -c 2 -t raw -`
  (ALSA default = card0 IIS0, the audible sink per host_er6.js); kind 5 audio on/off honoured.
- kind 6 video fence -> restart the gst pipeline; kind 4/7/8 logged; kind 1 config logged.
- Touch `/dev/input/event5` (16-byte armv7) state machine (slot 0, ABS_MT_POSITION_X/Y, TRACKING_ID, BTN_TOUCH, SYN_DROPPED) ->
  kind 129 `{"type":"touch","contacts":[{"x":..,"y":..,"down":true}]}` / release `contacts:[]`, normalized over
  `--touch-area MINX,MINY,MAXX,MAXY` (default `0,0,959,1279`, full screen — set to the video rectangle once layout is known).
- Keys `/dev/input/event0`: 402 -> 9 previous, 403 -> 8 next, 164 -> 7 play/pause, 139 -> 0 home, 169 -> 2 confirm
  (provisional mapping, verify on car) -> kind 129 `{"type":"key-press","code":N}`.
- Options: `--video-cmd`, `--audio-cmd`, `--no-video`, `--no-audio`, `--no-input`, `--touch-dev`, `--key-dev`,
  `--record DIR` (dumps `video.h264` / `audio.s16le` for protocol validation).
- armv7 build: same toolchain/sysroot recipe as above (`cargo build --release --target armv7-unknown-linux-gnueabihf`
  inside `er6-consumer/`): 633,904 bytes, sha256 `7598ea859293ea3218f9cc57e737946f8e250d0f288a253840676c132ee6e239`,
  symbols <= GLIBC_2.34. Unit tests 9/9; fake-receiver smoke test dumped video/audio and logged fence/return_to_car.
- Not implemented: mic uplink (kind 7 / 130), return_to_car action (logged only), touch mapping for the 800x480-in-960x1280
  layout, mute/volume key sync (ER6 runs its own AudioManager; host_er6.js used am-keysync.sh — not wired here).

## 2026-12-19 Codex 审查修复（P0/P1）

Test counts: hicar-rfcomm 39/39, hellocar lib 64/64, hicar-consumer 10/10 (host x86_64);
upstream python harnesses pass for codec/session/backend/live/dmsdp/hisight/identity-init.
armv7 release: hellocar 1,264,900 B sha256 `547b5e52b3180ed8125ead9dc86fc6e91a72b11f88f9d89a6e6a295e0bbe3978`,
hicar-consumer 664,024 B sha256 `cf2ceea363ae3149ef6cc3fec489db4b1cf93e6f1e16cb3c525a0c46d2629cda`.

| Area | Change |
|---|---|
| `hicar-rfcomm/ts0710.rs` | P0-1: UIH FCS over Address+Control only, command FCS over Address+Control+Length (Linux `__fcs`/`__fcs2`, btstack, banma bridge); 2-octet length is `len<<1` LE (`l0=(len&0x7f)<<1, l1=len>>7`, decode `(l0>>1)|(l1<<7)`; Linux `__len16`, btstack, Wireshark), UIH only; `Frame::valid`/`Frame::accepted()`; independent Linux-derived test vectors |
| `hicar-rfcomm/rfcomm.rs` | P0-1: sessions drop `!accepted()` frames (counted, `bad_frames()`); `ClientSession` applies credits on payload+credit frames; `ServerSession` is a real multiplexer (BTreeMap per DLCI: PN/SABM/etc. per DLC, DISC/DM per DLC or DLCI 0, per-DLC pending TX/chunking, RX credit replenish 15 when <5 under credit flow control, `close_dlc`); `Event` now carries `dlci` |
| `src/hicar/user_rfcomm.rs` | inbound `conn_worker` handles several DLCIs per L2CAP connection (one bridge stream each; `stream` by `dlci/2`); `start_listeners` binds L2CAP PSM 3 synchronously (bind failure is returned, not just logged); `SdpQuery` keeps `device` (BlueZ path) and `address` (MAC) separately (P1-2) |
| `src/hicar/radio.rs` | P0-3: `activate()` emits stage events `bluetooth_ready` → `services_ready` → `advertising_ready`; RFCOMM listen / profile registration / advertising failures are fatal (`stage:<stage>:<reason>`); LE advertising falls back to raw HCI and if both fail activation fails; P1-2: reconnect SDP query keyed by device path, dials the stored address; P1-1: `client_ip_for()` validates/derives the offered client address (same /24, not network/broadcast/owner) |
| `src/hicar/session.rs` | P1-1: `Offer` keeps the hotspot `frequency`; credentials and negotiation (capability role reply + client selection check) use it instead of the hard-coded 5745; tests for 5180/5200/5745/5825 |
| `src/hicar/backend.rs` | P0-2: worker stdout/stderr dup the owner stdout (hellocar.log) instead of `Stdio::null()`; `stage` events printed; `session_established` (DMSDP negotiated), `media_received` (first video frame), `display_ready` (consumer pipeline stage) emitted once per epoch; P1-3: `worker_command()` re-executes workers through the original loader invocation from /proc/self/cmdline when `current_exe()` is ld.so; hidden `hellocar spawn-selftest`; P1-1: TCP accept also allows any host in the hotspot /24 and learns the actual phone IP; test mode may omit session/media fds to spawn the real workers |
| `src/hicar/live.rs` | accepts consumer feedback `{"type":"display-status","stage":...}` → `consumer_display` in status; media-worker probe for spawn-selftest |
| `src/hicar/{cli,session,radio}.rs` | worker probe reply for spawn-selftest |
| `er6-consumer/src/main.rs` | P0-3: `[consumer] stage ...` lines (listening/receiver_connected/config/video=prerolled|playing|error|keyframe/fence/pipeline_*_restart/display=stopped/recording=stopped/session=end); gst stdout is parsed and reported to HelloCar as display-status feedback; P1-4: recording opt-in with caps `--record-max-mb` 64, `--record-max-secs` 300, `--record-min-free-mb` 256, dir 0700/files 0600, stops on cap/low disk; P1-5: pipeline restart on exit/write failure/fence with rate limit, waits for IDR after restart/fence, sends `keyframe` feedback, `return_to_car` releases the video sink, keeps listening and re-accepts a reconnecting receiver, releases touch on exit, SIGTERM/SIGINT cleanup |
| `er6-consumer/src/lib.rs` | `display_feedback(stage)` + test |

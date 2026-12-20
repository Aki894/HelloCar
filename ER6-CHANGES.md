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

## 2026-12-19 第二轮复审修复（Codex 独立复审）

Artifacts: armv7 hellocar 1,273,092 B sha256 `59c08643ed24c6982c6d1d95c742dae1446133fcf3e2efcb3860a01d3ef88143`;
hicar-consumer 669,268 B sha256 `824a7cfdbacbd3ea0cd1c383d8ac3c00d5b8843e270d1fef47a76db61ae6711b`.
Unit tests: hicar-rfcomm 43/43, hellocar lib 74/74, hicar-consumer 11/11.

| Item | Change |
|---|---|
| P0-1 TX credits/MTU | `ServerSession` TX is credit-gated per DLC and capped by the PN-negotiated MTU (one frame per credit; PN with 0 credits holds TX until UIH P/F credits); PN response credits are added. `ClientSession` stores the peer MTU from the PN response and caps chunks. Tests: MTU 64 + 1 credit -> one 64-byte frame then wait; two DLCs independent; DISC + reopen same DLCI; zero-credit hold; client MTU cap |
| P0-2 log redaction | `backend::redact_log` masks MAC addresses and BlueZ `dev_XX_...` paths; every emitted event line (incl. `target_selected`, `hicar_error` in main.rs) goes through `emit()`/redaction; tests assert synthetic identifiers are masked and the upstream backend harness asserts no raw peer MAC in any event |
| P0-3 le_adv HCI | `HCI_CHANNEL_RAW` command packets now start with `HCI_COMMAND_PKT (0x01)`; socket filter `SOL_HCI/HCI_FILTER` limits events to Command Complete/Status; Command Status opcode parsed at buf[5..7] (after status+ncmd), Command Complete at buf[4..6] with status buf[6]; Command Status(status 0) keeps waiting for Command Complete; pure `command_packet`/`parse_event`/`wait_command` (generic fd) with no-hardware tests for layout, event parsing, status failure, timeout |
| P0-3 network_ready | emitted only after Offer validation (test-mode loopback check / `Offer::parse`) |
| P0-3 display_ready | consumer default video command is `gst-launch-1.0 -m ...` (no `-q`, which suppresses bus messages); stdout bus lines classified by `classify_gst_line` (`(state-changed)` pipeline0 new-state playing/paused — lower-case nicks as printed by GStreamer; error/eos; `Pipeline is PREROLLED` fallback); backend emits `display_ready` only when this epoch received video frames and the consumer reports playing; `consumer_display` reset per video session; visible picture still owner-verified |
| P0-4 session script | sweep force-kill re-verifies starttime+argv after the TERM grace period; hci0残留 after GPIO reset is a hard verification failure; factory TTY holder check restricted to bt.service (MainPID, descendants, cgroup) with zero foreign holders required; robust pid_matches skipping self; detached `watch` process started after `ready` restores factory BT if any session process dies later; script paths overridable via `HELLOCAR_*` for fake-process tests (`er6-prep/m3/tests/test-hellocar-session.py`, 8/8 scenarios) |
| P1-1 peer binding | `admit_peer()`: first accepted TCP channel binds the session peer (offered client IP or a DHCP address inside the hotspot /24); all later channels must come from that same address; second host rejected; binding resets in `stop_projection`; tests |
| P1-2 reconnect | `business_dial_outcome()` + `control_reconnect_allowed()` helpers; pending business dial cancelled when control slot disappears / projection active / duplicate business slot / selection lost; late control dial results rejected unless session empty; tests |
| P1-3 spawn-selftest | `probe_worker` validates ok/probe/worker name; `spawn_selftest` returns Err (exit 1) if any worker fails (verified under qemu without binfmt); test-mode `--test-preauth` lets the real main process spawn a real media-worker on a Control TCP accept (ARM qemu evidence: `media_worker_ready detail=worker`) |
| P1-4 recording | one Recorder per process (budgets persist across receiver reconnects); existing file sizes count toward the byte cap; pre-write remaining-budget check (a record that would exceed the cap is not written); unknown disk state stops recording (`disk_unknown`); install.sh migrates the exact legacy sample line `CONSUMER_ARGS="--record /data/hellocar/records"` to empty (custom explicit args kept); verified |
| P1-5 video recovery | consumer never answers a kind 6 fence with another keyframe request (fence sets keyframe_requested=true); keyframe requests sent at most once per recovery cycle (cleared on accepted IDR); `return_to_car` locks video + input forwarding (touch release sent, IDRs ignored, pipeline not restarted) until an explicit resume (kind 6 fence or Source active=true); Source inactive locks, active requests one keyframe; pipeline stdin is non-blocking with bounded pending buffer (Blocked -> restart + one keyframe request); `stop_video` resets consumer_display |
| P2 docs | README/package/task/progress/report synced for this round |

## 2026-12-20 第四版实车结果后的电脑端修复（3/4/5）

第四版 M3 实车在 `network_ready` 失败（`iw dev p2p-wlan0-0 info` 无 channel/frequency 行 → `hotspot frequency unavailable or not 5 GHz`）；恢复时首次自动校验因 tty 持有者时序 rc=2。本轮修复：

| 项 | 改动 |
|---|---|
| 恢复时序（脚本） | `restore_all`：`bt.service` active 后轮询等待工厂进程打开 `/dev/ttyS2`（默认 30 步 × 0.5 s = 15 s，`HELLOCAR_TTY_WAIT_STEPS` 可调），超时才判失败；成功日志加 `tty_wait_steps=N`；失败日志加 `tty_wait_steps=N`。假进程测试新增延迟开 tty 容忍与超时仍失败两场景（10/10 通过） |
| 错误回传（radio/backend/脚本） | `radio.rs` 新增 `prepare_failure()` 映射：`prepare()` 失败时发 `stage:<stage>:<reason>`（hotspot 频率缺失→`network_ready:hotspot_frequency_unavailable`，ssid/ipv4/client_ip/ap_password/interface/ssh 等各有 token，其余→`bluetooth_ready:adapter_or_bus_unavailable`），通过 IPC 回 `{"ok":false,"error":"stage:…"}` 并发送 stage ok:false 事件；`backend::Owner::start` 在 prepare 失败后也 `emit_stages()`；脚本 `START_FAILED` 优先取含 `"detail":"stage:` 的 hicar_error 行（根因而非 `private radio closed`）。单测 `prepare_failure_maps_hotspot_errors_to_network_stage` |
| 文档（5） | BT_MAC 取法更正（本车 `.ddb` 偏移 608 / BtDeviceDatabase 偏移 216 均不匹配 saic_addr.txt；以 `saic_addr.txt` 与 `Adapter.*.ddb` 文件名交叉核对为准）；`tar xzf` 实测需 fallback `gunzip -c | tar xf -`；runbook/TASK 同步 |

Artifacts: armv7 hellocar 1,273,092 B sha256 `ae203b3599129da8923a3b0774bb07ed9b3787474b17b7c20363f65460ffa864`；hicar-consumer 不变（669,268 B sha256 `824a7cfdbacbd3ea0cd1c383d8ac3c00d5b8843e270d1fef47a76db61ae6711b`）。测试：hellocar lib 75/75、session 脚本假进程 10/10、ARM spawn-selftest ok、上游 backend harness PASS。

## 2026-12-20 频率回退（shim 验证后的下一版包）

实车（车主同意下临时 iw shim）确认：P2P-GO 实际 `freq=5745`（wpa_supplicant 控制口），`iw dev p2p-wlan0-0 info` 无 channel 行。本轮在 `radio.rs hotspot()` 加入只读频率回退链（按序，仅当前值为空/不在 4900–5900 时尝试下一级）：
1. `iw dev <if> info` 的 `channel N (F MHz)`（原逻辑）；
2. `iwconfig <if>` 的 `Frequency:5.745 GHz`/`5745 MHz`；
3. `iw dev <if> link` 的 `freq: 5745`；
4. `wpa_supplicant` 控制口 `STATUS` 的 `freq=5745`（AF_UNIX SOCK_DGRAM，默认 `/keyinfo/misc/wifi/wpa_ctrl`，可用 `HELLOCAR_WPA_CTRL` 覆盖；跳过 `<…` 主动事件；并在 iw 无 ssid 时用 `ssid=` 兜底）；
5. 环境变量 `HELLOCAR_AP_FREQ`（MHz）或 `HELLOCAR_AP_CHANNEL`（5 GHz 信道表）；
6. 最后回退信道 149 = 5745 MHz（与作者公开脚本 ER6_AP_CHANNEL 默认 149 一致）。
取得频率后打印 `[radio] hotspot frequency <MHz> (source=<iw-info|iwconfig|iw-link|wpa-status|env-freq|env-channel|default-149>)`；失败仍报原错误（`prepare_failure` → `network_ready:hotspot_frequency_unavailable`）。单测新增 `hotspot_frequency_fallback_parsers`（各解析器 + 信道表）与 `wpa_ctrl_status_talks_dgram_protocol`（本地 UnixDatagram 模拟 STATUS 请求/主动事件/回复）。

Artifacts: armv7 hellocar 1,305,860 B sha256 `b8ea5272fe5c8a2e311ad7924dd1c1cad672fe6204590a67948587b8fac88ec0`；hicar-consumer 不变；tests hellocar lib 77/77、backend harness PASS、ARM spawn-selftest ok。

## 2026-12-20 v7：wpa_ctrl 命令修正为 IFNAME=<interface> STATUS

DSH v6 预检（issue #1 第 9 条评论）实测：本车 `/keyinfo/misc/wifi/wpa_ctrl` 对裸 `STATUS` 只返回接口列表（无 freq/ssid）；`IFNAME=p2p-wlan0-0 STATUS` 才返回 `freq=5745`。v6 的 `wpa_ctrl_status()` 发的是裸 `STATUS`，wpa-status 回退分支实际不生效。修复：

- `wpa_ctrl_status(ctrl_path, interface)` 发送 `IFNAME=<interface> STATUS`（interface 校验同 Config：非空、≤15、仅字母数字与 `_.-`，否则不碰 socket 直接返回 None）；`hotspot()` 传入 `&interface`。
- 单测 `wpa_ctrl_status_talks_dgram_protocol` 的 fake server 改为断言请求为 `IFNAME=p2p-wlan0-0 STATUS`，并断言非法接口名被拒绝。
- 测试：hellocar `--lib` 77/77；ARM spawn-selftest ok。新 hellocar 1,305,860 B sha256 `be34d5a43129af132d257e7f68e46e8330556342ed403fda01fbf9c02a42a8b0`。
- 为避免覆盖 DSH 正在使用的第六版包，公开仓改用新文件名 `hicar/er6-hellocar-m3-20261220.tar.gz`（v6 的 `...20261219.tar.gz` 保留不动）。

## 2026-12-20 v8：RFCOMM PN 收敛层修复 + 认证/RFCOMM 全链路诊断日志

v7 实车：BT JustWorks 临时配对成功；失败在 HiChain BIND（手机发 403 字节 passthrough 后 ~10 s 超时 `0x80000002`，车机只记录 `authentication_progress operation=1`，无后续）。电脑端对照 AOSP RFCOMM 源码发现并修复协议缺陷，同时补齐脱敏诊断：

- **PN 响应收敛层字节**（`hicar-rfcomm/src/rfcomm.rs` `ServerSession::handle_mcc`、`ClientSession::handle_mcc`）：请求 `cl=0xF0`（CBFC_I）必须回 `0xE0`（CBFC_R），请求 `cl=0` 回 `0`（TS 07.10 §5.5.3；AOSP `PORT_ParNegCnf` 仅见 `0xE0` 才启用 credit 流控）。v7 原样回显 `0xF0`，Android/HarmonyOS 因此退回 TS 07.10 基本模式：不认我们的 credit 帧、也不补充 TX credit；我们按 PN 给的 k（≤7）每帧 120 B 门控发送，累计约 840 B 后出站静默卡死（op1 / HiChain 回包可能因此被截断或发不出），且 rx 额度 <5 时补发的 credit UIH 会被对端当作无 credit 字节的帧解析而失步。
- 新增 `credit_mode`：PN 为 CBFC 时按 credit 门控收发并补 credit；TS 07.10 基本模式（cl=0）不门控、不发 credit 帧。
- **可观测性（不记录 payload/密钥/PIN/MAC）**：
  - `[rfcomm]`（`user_rfcomm.rs` + `ServerSession::take_trace()`）：每帧 `rx <kind> dlci= cr= pf= len= credit= accepted=`、PN 请求/响应字段（cl/mtu/k/credit_mode/tx_credits）、`queue`、`tx UIH ... tx_credits_left pending_left`、`tx credit`；conn_worker 错误也会打印（以前被 `let _ =` 吞掉）。
  - backend：`auth_rx_chunk`（每次 business 读取字节数）、`auth_envelope_rx`（仅数值摘要：oper_type/version_len/data_len/message/payload_keys 等）、`auth_step`（operation/message/native_code/native_ms/envelope_bytes/inner_bytes/replies/results/key_ready/reply_bytes）、`auth_worker_error`、`auth_stream_closed`（failed/authenticated/buffered/stream_failed）。
  - `auth_parse_stopped.reason` 细分：`auth_not_json_object`/`auth_invalid_json`/`auth_json_limit`/`auth_json_nesting`/`auth_invalid_utf8`/`auth_json_reset`/`auth_json_incomplete`；worker RPC 错误分为 `worker_timeout`/`worker_closed`/`worker_truncated`/`worker_oversize`/`worker_send`（`Rpc::call` 读取超时与 EOF 分开；`auth` 读超时 2s→5s）。
  - session-worker：失败时 stderr 打印 `session_worker_error`（仅静态错误文本，无包内容）；auth metadata 增加 `native_ms`/`envelope_bytes`/`inner_bytes`/`reply_bytes`。
- 判定：手机侧 `bt_rfcomm: Bad UIH - response` 是 AOSP `rfc_ts_frames.cc` 对 UIH C/R 位的容忍日志（仍返回 `RFC_EVENT_UIH` 处理；AOSP 自己作为 responder 也发 cr=0），不是丢帧原因；对应日志来自我们带 `variant.a=true` 的 MCC 响应帧。
- 测试：hicar-rfcomm 45/45（新增 TS710 回退、credit 补发/追踪不泄露 payload、PN 响应 cl=0xE0 断言）；hellocar lib 78/78；backend harness PASS；ARMv7 qemu `spawn-selftest` ok（3 worker）。

Artifacts: armv7 hellocar 1,334,532 B sha256 `195336d6385679125f3ece0beda63ad5b017ad54527211e6c91fd6a4612cd82f`；hicar-consumer 不变（669,268 B sha256 `824a7cfd…`）。包文件名 `hicar/er6-hellocar-m3-20261220b.tar.gz`。

## 2026-12-20 v9：接受 HiChain 认证后的 oper_type=4 通知信封（不再断开认证会话）

v8 实车（14:24 `hellocar.log`）：PN 修复生效（`rsp cl=0xe0 k=15`），HiChain 3 轮全部成功（message 1→2→3，`native_code=0`，`results=[2,3,0]`，`authenticated=true`；message 1 的 403 B 请求、车机 1061 B 回包靠 credit 补充分 10 帧发完，v7 逻辑会在约 840 B 卡死）。随后手机发来 63 B 的 `{"oper_type":4,"version_len":10}`（无 `data` 字段）通知信封；旧 `json::envelope` 只允许 1/3，报 `invalid auth sequence` → `auth_parse_stopped auth_envelope` → `auth_stream_closed failed=true`，后端按失败撤销认证并停止投影，Nearby 通道随后 `authentication_timeout`。

- `json::envelope`（`src/hicar/json.rs`）：在 identity 已见的前提下接受 `oper_type==4`；允许无 `data`/null/空串（可选 string data 仍须是 JSON 对象）；其余未知 oper_type 仍拒绝；identity 前仍拒绝。
- `session.rs` worker `auth`：op4 返回 ok（metadata `operation:4, notification:true, backend:hichain, results, key_ready`），不调用 native、不回 envelope、不重置 `business.native`/`resource`/认证状态。
- `backend.rs`：`authentication_progress` 允许 operation 4；`key_ready` 但 op4 不重新导入 key（无 key 字段）；`auth_step` 照常打印 operation 4/results/key_ready。
- `json::envelope_summary`：增加 `key_count/other_keys/data_present/synctime_present/trace_id_len`（仍无数值文本），便于确认 op4 字段结构。
- 测试：hellocar `--lib` 78/78（含 op4 接受/拒绝/摘要断言）；backend harness PASS；ARMv7 qemu `spawn-selftest` ok。

Artifacts: armv7 hellocar 1,338,628 B sha256 `b183a2bdf2d926311a1a47a7856da17c103512608e2da5628f431f9e2b091d1b`；hicar-consumer 不变（669,268 B sha256 `824a7cfd…`）。包文件名 `hicar/er6-hellocar-m3-20261220c.tar.gz`。

## 2026-12-20 v10：启动流程固化 Adapter1.Alias=HelloCar

v8/v9 实车验证中，bluetoothd 启动时适配器 Alias 为默认 `BlueZ 5.66`，DSH 在运行期手工 `busctl set-property … Adapter1 Alias s HelloCar` 后手机才看到 remote name HelloCar；重启后不会保留。本轮把该设置固化到启动流程：

- `src/hicar/radio.rs prepare()`：读取 `org.bluez.Adapter1 Alias`，若不为 `HelloCar` 则调用 `org.freedesktop.DBus.Properties.Set(org.bluez.Adapter1, Alias, variant "HelloCar")`，成功打印 `[radio] adapter Alias set to HelloCar`，失败打印 `[radio] adapter Alias set failed: …` 并继续（不阻塞启动）。
- `files/scripts/hellocar-session.sh`：在 `Powered` 检查之后、启动 hellocar 之前，如果 `Adapter1 Alias` 不是 `HelloCar`，用 `busctl --system set-property … Alias s HelloCar` 设置（best-effort，日志 `adapter alias set HelloCar (was …)` / `adapter alias set failed (continuing; radio will retry)`）；radio 侧仍会复查。
- 测试：hellocar `--lib` 78/78；backend harness PASS；ARMv7 qemu `spawn-selftest` ok（3 worker）；{{SECRET_m3tbaivb}}（10/10，含 foreign tty/残留进程/恢复校验）。

Artifacts: armv7 hellocar 1,338,628 B sha256 `3a305569c5904db3c67650dfafe3aefffd60502b147b30222a74433b1cd46e2c`；hicar-consumer 不变（669,268 B sha256 `824a7cfd…`）。包文件名 `hicar/er6-hellocar-m3-20261220d.tar.gz`。

## 2026-12-20 审查修复（问题 1/2；仅电脑端，未构建新包）

对 v8–v10 未复审改动的静态审查发现两项中等问题，本轮修复：

- **问题 1：频率回退不再覆盖已知读数**（`src/hicar/radio.rs`）：新增纯函数 `resolve_hotspot_freq(reading, env_freq, env_channel)`。按 iw info → iwconfig → iw link → wpa_supplicant STATUS 顺序取**第一个明确读数**并视为权威：读数不在 4900–5900 MHz 时直接失败（`hotspot frequency <MHz> from <source> is not 5 GHz` → `stage:network_ready:hotspot_not_5ghz`），不再被 env 或默认 149/5745 覆盖；只有没有任何来源报告频率时才使用 `HELLOCAR_AP_FREQ`/`HELLOCAR_AP_CHANNEL`（显式值无效或非 5 GHz 时报错 → `ap_frequency_override_invalid`，不再静默回退），最后才是 default-149。失败时 `[radio]` 日志保留具体数值与来源。本车行为不变（wpa-status 读数 5745）。
- **问题 2：worker 侧 auth 失败原因细分**（`src/hicar/session.rs`、`src/hicar/backend.rs`）：`failure_code` 增加静态信封/JSON 分类 `auth_sequence`、`auth_operation`、`auth_envelope_metadata`、`auth_envelope_not_object`、`auth_data_type`、`auth_body_not_object`、`auth_invalid_json`、`auth_json_limit`、`auth_before_identity`、`auth_native_response`、`auth_native_text`（两个通用 JSON 错误仅在 `op=="auth"` 时归类）；owner `safe_failure` 接受这些 token，`auth_worker_error.reason` / `auth_parse_stopped.reason` 不再一律 `auth_envelope`。
- 更正审查结论：`safe_failure` 里 `auth_not_json_object` 等原始字符串条目不是死代码——owner 侧 `step_channels` 会把 `json::Stream`/`json::parse` 的静态错误送入 `safe_failure` 并以 `auth_parse_stopped.reason` 输出；缺口只在 worker 侧信封错误被 `failure_code` 压成 `auth_envelope`。
- 测试：新增 `hotspot_frequency_never_replaces_a_reported_reading`；`failure_code`/`safe_failure` 单测扩展（含 worker token ↔ owner 映射一致性断言）。hellocar `--lib` 79/79、backend harness PASS（home-ai，stable 1.100.1；固定工具链 1.90.0 在该机未安装）。未做 ARM 交叉编译与 qemu，未构建新包。

## 2026-12-20 v11：适配 ER6 竖屏 960×1280 全屏与触控坐标（电脑侧，待实车验证）

v10 实车已完整投屏（`tcp_connected` → `session_established` → `hisight_connected` → `media_received`），但手机按 800×480 横屏编码，ER6 中控实际是 960×1280 竖屏（HDMI-A-1，见 LinuxPlay 实车记录），导致画面不全屏、触摸坐标错位（consumer 按全屏 0..959×0..1279 归一化，live 再乘 800×480）。

- `src/hicar/mod.rs`：统一常量 `SCREEN_WIDTH=960`、`SCREEN_HEIGHT=1280`。
- `src/hicar/hisight.rs`：`his_video_formats` 改为 `scr-w 960;scr-h 1280;width 960;height 1280`，让手机按竖屏 960×1280 渲染/编码（HiCar 支持竖屏，见 AutoKit 竖屏说明）。
- `src/hicar/dmsdp.rs`：display1 服务属性 `1009/1010` 由 800/480 改为 `SCREEN_WIDTH/SCREEN_HEIGHT`（服务发现/display_status 两处）。
- `src/hicar/live.rs`：media.sock Config 记录由 800×480 改为 `SCREEN_WIDTH×SCREEN_HEIGHT`；touch 归一化映射改为 `x*SCREEN_WIDTH / y*SCREEN_HEIGHT`（clamp 959/1279）；增加输入诊断：`[media] set-video media_port=… input_port=… input_connected=…`、首个触摸 `[media] first touch feedback …`、state 增 `input_port/input_dropped`。
- `src/hicar/media.rs`：UIBC touch 边界改为 960×1280。
- 测试参照同步：`tests/reference/hisight.py`、`hisight_input.py`、`control_wire.py`、`tools/test-hicar-rust-live.py`。
- 脚本（包内 `hellocar-session.sh`）：无 P2P-GO 接口时提示先打开车机热点；`wlan0` 连通外部 Wi-Fi/热点时打印 WARNING（不在脚本内断开，避免经 4445 操作时自杀；需操作者在连接前手动断开外部 Wi-Fi，并先打开车机热点）。
- 测试：hellocar `--lib` 79/79；backend harness PASS；dmsdp 182、hisight 145、live 差分 harness PASS；ARMv7 qemu `spawn-selftest` ok。

Artifacts: armv7 hellocar 1,342,724 B sha256 `13f3720fdfca946e3291b4181a1216ba883cc9dd43e8c5e017c6686cee8d469d`；hicar-consumer 不变（669,268 B sha256 `824a7cfd…`）。包文件名 `hicar/er6-hellocar-m3-20261220e.tar.gz`。

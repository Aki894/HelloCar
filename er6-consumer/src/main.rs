//! hicar-consumer — ER6 consumer for HelloCar's media.sock.
//!
//! Listens on --live-socket (Unix stream, we are the server), accepts the
//! HelloCar receiver (and re-accepts after the receiver disconnects), then:
//!   video (H.264) -> gst-launch-1.0 ... ducatih264decvpe ! videoconvert ! waylandsink
//!   audio (PCM s16le 44.1k stereo) -> aplay -D default ...
//!   touch (/dev/input/event5) / keys (/dev/input/event0) -> kind 129 feedback records
//!
//! Stages are logged as `[consumer] stage ...` lines (stdout -> consumer.log):
//!   listening, receiver_connected, config, video=prerolled/playing/error,
//!   display=stopped, recording=stopped, session=end.
//! Video pipeline stages come from GStreamer's own bus messages
//! (`gst-launch-1.0 -m`, prints "Got message ... (state-changed) ..." lines);
//! they are also reported to HelloCar as kind 129
//! {"type":"display-status","stage":...} feedback records. Actual visible
//! output on the head-unit screen still requires the owner's eyes.
//!
//! `return_to_car` (kind 8) keeps the original car UI on top: the video sink is
//! stopped, input forwarding is disabled and video/input stay locked until an
//! explicit resume signal (a kind 6 fence from HelloCar or Source active=true).
//! A keyframe request is sent at most once per recovery cycle (a kind 6 fence
//! never triggers another keyframe request).
//!
//! Recording is opt-in (--record DIR) and bounded across reconnects: the
//! counters persist for the process lifetime, existing file sizes count, each
//! write checks the remaining budget first, and recording stops when a cap is
//! reached, free space falls below the reserve, or free space cannot be read.
//! Files are created 0600 in a 0700 directory.

use hicar_consumer::*;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// `-m` prints GStreamer bus messages; `-q` must NOT be used because it also
/// suppresses those messages (gst-launch.c PRINT macro).
const DEFAULT_VIDEO_CMD: &str =
    "gst-launch-1.0 -m fdsrc ! video/x-h264,stream-format=byte-stream ! h264parse ! \
     ducatih264decvpe ! videoconvert ! waylandsink sync=false";
const DEFAULT_AUDIO_CMD: &str =
    "aplay -q -D default -f S16_LE -r 44100 -c 2 -t raw -";
const VIDEO_PENDING_LIMIT: usize = 256 * 1024;
const RESTART_INTERVAL: Duration = Duration::from_secs(2);

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn set_nonblocking_fd(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

struct Args {
    live_socket: String,
    video_cmd: String,
    audio_cmd: String,
    touch_dev: String,
    key_dev: String,
    touch_area: TouchArea,
    record: Option<String>,
    record_max_mb: u64,
    record_max_secs: u64,
    record_min_free_mb: u64,
    no_input: bool,
}

fn usage() {
    println!("hicar-consumer {} — ER6 consumer for HelloCar media.sock", env!("CARGO_PKG_VERSION"));
    println!("Usage: hicar-consumer [--live-socket /run/hellocar/media.sock] [--record DIR]");
    println!("  --video-cmd CMD     video pipeline (default: gst-launch -m ...; keep -m and no -q)");
    println!("  --audio-cmd CMD     audio pipeline (default: aplay -D default ...; empty disables)");
    println!("  --no-video / --no-audio   disable that sink");
    println!("  --touch-dev PATH    evdev touch device (default /dev/input/event5)");
    println!("  --key-dev PATH      evdev key device (default /dev/input/event0)");
    println!("  --touch-area MINX,MINY,MAXX,MAXY   raw touch range (default 0,0,959,1279)");
    println!("  --no-input          do not open touch/key devices");
    println!("  --record DIR        debug recording (off by default); bounded by the limits below");
    println!("  --record-max-mb N   recording byte cap (default 64; counts across reconnects)");
    println!("  --record-max-secs N recording time cap (default 300)");
    println!("  --record-min-free-mb N  stop recording below N MB free (or when free space is unknown; default 256)");
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        live_socket: "/run/hellocar/media.sock".into(),
        video_cmd: DEFAULT_VIDEO_CMD.into(),
        audio_cmd: DEFAULT_AUDIO_CMD.into(),
        touch_dev: "/dev/input/event5".into(),
        key_dev: "/dev/input/event0".into(),
        touch_area: TouchArea::default(),
        record: None,
        record_max_mb: 64,
        record_max_secs: 300,
        record_min_free_mb: 256,
        no_input: false,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < v.len() {
        let opt = v[i].as_str();
        let mut val = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            v.get(*i).cloned().ok_or_else(|| format!("missing value for {opt}"))
        };
        match opt {
            "--live-socket" => a.live_socket = val(&mut i)?,
            "--video-cmd" => a.video_cmd = val(&mut i)?,
            "--audio-cmd" => a.audio_cmd = val(&mut i)?,
            "--touch-dev" => a.touch_dev = val(&mut i)?,
            "--key-dev" => a.key_dev = val(&mut i)?,
            "--touch-area" => a.touch_area = TouchArea::parse(&val(&mut i)?)?,
            "--record" => a.record = Some(val(&mut i)?),
            "--record-max-mb" => {
                a.record_max_mb = val(&mut i)?.parse().map_err(|_| "invalid --record-max-mb")?
            }
            "--record-max-secs" => {
                a.record_max_secs = val(&mut i)?.parse().map_err(|_| "invalid --record-max-secs")?
            }
            "--record-min-free-mb" => {
                a.record_min_free_mb = val(&mut i)?.parse().map_err(|_| "invalid --record-min-free-mb")?
            }
            "--no-input" => a.no_input = true,
            "--no-video" => a.video_cmd = String::new(),
            "--no-audio" => a.audio_cmd = String::new(),
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown option {other}")),
        }
        i += 1;
    }
    Ok(a)
}

fn send_fb(fb: &Arc<Mutex<UnixStream>>, rec: &[u8]) {
    if let Ok(mut s) = fb.lock() {
        let _ = s.write_all(rec);
    }
}

/// Bounded debug recorder (P1-4). One instance lives for the whole consumer
/// process so byte/time budgets persist across receiver reconnects; existing
/// target files count toward the byte budget. Created only with --record DIR.
struct Recorder {
    dir: PathBuf,
    max_bytes: u64,
    max_secs: u64,
    min_free_bytes: u64,
    first_write: Option<Instant>,
    written: u64,
    last_free_check: Option<Instant>,
    video: Option<File>,
    audio: Option<File>,
    stopped: Option<&'static str>,
}

impl Recorder {
    fn new(dir: &str, max_mb: u64, max_secs: u64, min_free_mb: u64) -> Self {
        let dirp = PathBuf::from(dir);
        if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dirp) {
            eprintln!("[consumer] cannot create record dir {dir}: {e}");
        }
        let _ = std::fs::set_permissions(&dirp, std::fs::Permissions::from_mode(0o700));
        let existing = |name: &str| std::fs::metadata(dirp.join(name)).map(|m| m.len()).unwrap_or(0);
        let written = existing("video.h264").saturating_add(existing("audio.s16le"));
        let mut r = Recorder {
            dir: dirp,
            max_bytes: max_mb.max(1).saturating_mul(1024 * 1024),
            max_secs: max_secs.max(1),
            min_free_bytes: min_free_mb.saturating_mul(1024 * 1024),
            first_write: None,
            written,
            last_free_check: None,
            video: None,
            audio: None,
            stopped: None,
        };
        if r.written >= r.max_bytes {
            let bytes = r.written;
            r.stopped = Some("limit_bytes");
            println!("[consumer] stage recording=stopped reason=limit_bytes bytes={bytes}");
        }
        r
    }
    fn open(file: &Path) -> Option<File> {
        let f = OpenOptions::new().create(true).append(true).mode(0o600).open(file).ok()?;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        Some(f)
    }
    fn free_bytes(path: &Path) -> Option<u64> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
    fn stop(&mut self, reason: &'static str) {
        if self.stopped.is_none() {
            self.stopped = Some(reason);
            println!("[consumer] stage recording=stopped reason={reason} bytes={}", self.written);
        }
        self.video = None;
        self.audio = None;
    }
    /// Pre-write checks: time cap, byte cap, disk reserve (unknown disk = stop),
    /// and lazy file open.
    fn check(&mut self, now: Instant) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if let Some(t) = self.first_write {
            if now.duration_since(t).as_secs() >= self.max_secs {
                self.stop("limit_time");
                return false;
            }
        }
        if self.written >= self.max_bytes {
            self.stop("limit_bytes");
            return false;
        }
        if self.last_free_check.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1)) {
            self.last_free_check = Some(now);
            match Self::free_bytes(&self.dir) {
                Some(free) if free < self.min_free_bytes => {
                    self.stop("low_disk");
                    return false;
                }
                Some(_) => {}
                None => {
                    self.stop("disk_unknown");
                    return false;
                }
            }
        }
        if self.video.is_none() && self.audio.is_none() {
            self.video = Self::open(&self.dir.join("video.h264"));
            self.audio = Self::open(&self.dir.join("audio.s16le"));
            if self.video.is_none() && self.audio.is_none() {
                self.stop("open_failed");
                return false;
            }
        }
        true
    }
    fn write(&mut self, video: bool, data: &[u8]) {
        if !self.check(Instant::now()) {
            return;
        }
        if self.written.saturating_add(data.len() as u64) > self.max_bytes {
            // A single record would exceed the remaining budget: stop before writing it.
            self.stop("limit_bytes");
            return;
        }
        if self.first_write.is_none() {
            self.first_write = Some(Instant::now());
        }
        let target = if video { self.video.as_mut() } else { self.audio.as_mut() };
        if let Some(f) = target {
            if f.write_all(data).is_err() {
                self.stop("write_error");
                return;
            }
            self.written += data.len() as u64;
        }
    }
}
impl Drop for Recorder {
    fn drop(&mut self) {
        self.video = None;
        self.audio = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkWrite {
    Ok,
    /// Video pipe is backed up beyond the pending limit; caller should restart.
    Blocked,
    /// Pipe closed / spawn failed.
    Failed,
}

/// One child pipeline with a stdin pipe (gst-launch / aplay reading from stdin).
/// stdin is non-blocking and buffered so a stalled child can never block the
/// media loop. For the video sink, stdout is parsed for GStreamer's own bus
/// messages (`-m`): state-changed / error / eos lines.
struct ProcSink {
    name: &'static str,
    cmd: String,
    envs: Vec<(String, String)>,
    fb: Arc<Mutex<UnixStream>>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pending: Vec<u8>,
}

impl ProcSink {
    fn new(name: &'static str, cmd: &str, envs: &[(String, String)], fb: Arc<Mutex<UnixStream>>) -> Option<Self> {
        if cmd.trim().is_empty() {
            println!("[consumer] {name} sink disabled");
            return None;
        }
        let mut s = ProcSink { name, cmd: cmd.to_string(), envs: envs.to_vec(), fb, child: None, stdin: None, pending: Vec::new() };
        s.restart();
        Some(s)
    }
    fn spawn_once(&mut self) {
        self.kill();
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg(&self.cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in &self.envs {
            if std::env::var_os(k).is_none() {
                c.env(k, v);
            }
        }
        match c.spawn() {
            Ok(mut ch) => {
                let pid = ch.id();
                self.stdin = ch.stdin.take();
                if let Some(s) = self.stdin.as_ref() {
                    set_nonblocking_fd(s.as_raw_fd());
                }
                if let Some(out) = ch.stdout.take() {
                    let name = self.name;
                    let fb = self.fb.clone();
                    thread::spawn(move || {
                        let reader = BufReader::new(out);
                        let mut last: Option<GstStage> = None;
                        for line in reader.lines() {
                            let Ok(line) = line else { break };
                            let l = line.trim();
                            if l.is_empty() {
                                continue;
                            }
                            println!("[consumer] [{name}] {l}");
                            if name == "video" {
                                if let Some(stage) = classify_gst_line(l) {
                                    if last != Some(stage) {
                                        last = Some(stage);
                                        match stage {
                                            GstStage::Prerolled => {
                                                println!("[consumer] stage video=prerolled");
                                                send_fb(&fb, &display_feedback("prerolled"));
                                            }
                                            GstStage::Playing => {
                                                println!("[consumer] stage video=playing");
                                                send_fb(&fb, &display_feedback("playing"));
                                            }
                                            GstStage::Error => {
                                                println!("[consumer] stage video=error");
                                                send_fb(&fb, &display_feedback("error"));
                                            }
                                            GstStage::Eos => {
                                                println!("[consumer] stage video=eos");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        println!("[consumer] [{name}] output closed");
                    });
                }
                self.child = Some(ch);
                println!("[consumer] started {} pid={pid} : {}", self.name, self.cmd);
            }
            Err(e) => eprintln!("[consumer] spawn {} failed: {e}", self.name),
        }
    }
    fn restart(&mut self) {
        self.spawn_once();
    }
    fn kill(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        self.stdin = None;
        self.pending.clear();
    }
    fn stop(&mut self) {
        self.kill();
    }
    fn alive(&mut self) -> bool {
        let Some(ch) = self.child.as_mut() else { return false };
        match ch.try_wait() {
            Ok(Some(status)) => {
                println!("[consumer] stage {}_pipeline=exit status={status}", self.name);
                self.child = None;
                self.stdin = None;
                self.pending.clear();
                false
            }
            Ok(None) => true,
            Err(_) => true,
        }
    }
    /// Non-blocking write of `data` into the child's stdin. Bytes that do not
    /// fit stay in `pending` (video only, bounded); a blocked audio pipe drops
    /// the pending audio so it can never stall the loop or grow unbounded.
    fn write(&mut self, data: &[u8]) -> SinkWrite {
        let Some(s) = self.stdin.as_ref() else { return SinkWrite::Failed };
        let fd = s.as_raw_fd();
        self.pending.extend_from_slice(data);
        loop {
            if self.pending.is_empty() {
                return SinkWrite::Ok;
            }
            let n = unsafe { libc::write(fd, self.pending.as_ptr() as *const libc::c_void, self.pending.len()) };
            if n > 0 {
                self.pending.drain(..n as usize);
                continue;
            }
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::WouldBlock => break,
                    std::io::ErrorKind::Interrupted => continue,
                    _ => return SinkWrite::Failed,
                }
            }
            return SinkWrite::Failed;
        }
        if self.name == "audio" {
            self.pending.clear();
            return SinkWrite::Ok;
        }
        if self.pending.len() > VIDEO_PENDING_LIMIT {
            SinkWrite::Blocked
        } else {
            SinkWrite::Ok
        }
    }
}

impl Drop for ProcSink {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_touch(dev: String, area: TouchArea, fb: Arc<Mutex<UnixStream>>, stop: Arc<AtomicBool>, enabled: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut f = match File::open(&dev) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[consumer] open touch {dev}: {e}");
                return;
            }
        };
        println!("[consumer] touch device {dev} area {}..{}, {}..{}", area.min_x, area.max_x, area.min_y, area.max_y);
        let mut st = TouchState::new();
        let mut last: Option<(f64, f64, bool)> = None;
        let mut b = [0u8; 16];
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let r = unsafe { libc::poll(&mut p, 1, 200) };
            if r <= 0 {
                continue;
            }
            if f.read_exact(&mut b).is_err() {
                break;
            }
            if !enabled.load(Ordering::Relaxed) {
                // Input forwarding disabled (return_to_car / inactive source):
                // drop contact state so nothing stale is sent on resume.
                st = TouchState::new();
                last = None;
                continue;
            }
            let (k, c, v) = decode_event(&b);
            if let Some((x, y, down)) = st.feed(k, c, v) {
                let (nx, ny) = if down { area.normalize(x, y) } else { (0.0, 0.0) };
                let cur = Some((nx, ny, down));
                if cur != last {
                    last = cur;
                    send_fb(&fb, &touch_feedback(nx, ny, down));
                }
            }
        }
        println!("[consumer] touch device closed");
    });
}

fn spawn_key(dev: String, fb: Arc<Mutex<UnixStream>>, stop: Arc<AtomicBool>, enabled: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut f = match File::open(&dev) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[consumer] open key {dev}: {e}");
                return;
            }
        };
        println!("[consumer] key device {dev}");
        let mut b = [0u8; 16];
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let r = unsafe { libc::poll(&mut p, 1, 200) };
            if r <= 0 {
                continue;
            }
            if f.read_exact(&mut b).is_err() {
                break;
            }
            if !enabled.load(Ordering::Relaxed) {
                continue;
            }
            let (k, c, v) = decode_event(&b);
            if k == 1 && v == 1 {
                if let Some(code) = map_key(c) {
                    println!("[consumer] key {c} -> key-press {code}");
                    send_fb(&fb, &key_feedback(code));
                }
            }
        }
        println!("[consumer] key device closed");
    });
}

/// Serve one HelloCar receiver connection until EOF/error or shutdown.
fn serve(args: &Args, stream: UnixStream, recorder: &mut Option<Recorder>) {
    println!("[consumer] receiver connected");
    println!("[consumer] stage receiver_connected");
    let fb = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            eprintln!("[consumer] cannot clone socket: {e}");
            return;
        }
    };
    let env_pairs = vec![
        ("XDG_RUNTIME_DIR".to_string(), "/data/wayland".to_string()),
        ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
    ];
    let mut video = ProcSink::new("video", &args.video_cmd, &env_pairs, fb.clone());
    let mut audio = ProcSink::new("audio", &args.audio_cmd, &env_pairs, fb.clone());
    let touch_stop = Arc::new(AtomicBool::new(false));
    let key_stop = Arc::new(AtomicBool::new(false));
    let input_enabled = Arc::new(AtomicBool::new(true));
    if !args.no_input {
        spawn_touch(args.touch_dev.clone(), args.touch_area, fb.clone(), touch_stop.clone(), input_enabled.clone());
        spawn_key(args.key_dev.clone(), fb.clone(), key_stop.clone(), input_enabled.clone());
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut audio_on = true;
    let mut n_video = 0u64;
    let mut n_audio = 0u64;
    // Display state: after return_to_car (or an inactive source) the video sink
    // and input forwarding stay locked until an explicit resume signal.
    let mut video_allowed = true;
    let mut video_key_ok = false;
    let mut keyframe_requested = false;
    let mut source_active: Option<bool> = None;
    let mut next_video_restart = Instant::now();
    let mut stream = stream;
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        // Pipeline health: restart an exited video pipeline (rate-limited) and
        // request a fresh keyframe once per recovery cycle.
        if video_allowed {
            if let Some(p) = video.as_mut() {
                if p.child.is_some() && p.alive() == false {
                    let now = Instant::now();
                    if now >= next_video_restart {
                        println!("[consumer] stage video=pipeline_exited_restart");
                        p.restart();
                        video_key_ok = false;
                        next_video_restart = now + RESTART_INTERVAL;
                        if !keyframe_requested {
                            send_fb(&fb, &keyframe_feedback());
                            keyframe_requested = true;
                        }
                    }
                }
            }
        }
        let mut pfd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r <= 0 {
            continue;
        }
        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                eprintln!("[consumer] read error: {e}");
                break;
            }
        };
        buf.extend_from_slice(&tmp[..n]);
        let records = match drain_records(&mut buf) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[consumer] protocol error: {e}");
                break;
            }
        };
        for rec in records {
            match rec {
                Record::Config { width, height, fps } => {
                    println!("[consumer] config {width}x{height}@{fps}");
                    println!("[consumer] stage config={width}x{height}@{fps}");
                }
                Record::Video { idr, data } => {
                    n_video += 1;
                    if let Some(r) = recorder.as_mut() {
                        r.write(true, &data);
                    }
                    if !video_allowed {
                        // Locked (return_to_car / inactive source): keep receiving
                        // but never restart the video pipeline here.
                        continue;
                    }
                    let Some(p) = video.as_mut() else { continue };
                    if !video_key_ok {
                        if !idr {
                            continue; // decoder must start at a keyframe
                        }
                        video_key_ok = true;
                        keyframe_requested = false;
                        if !p.alive() && Instant::now() >= next_video_restart {
                            p.restart();
                            next_video_restart = Instant::now() + RESTART_INTERVAL;
                        }
                        println!("[consumer] stage video=keyframe");
                    }
                    match p.write(&data) {
                        SinkWrite::Ok => {}
                        SinkWrite::Blocked => {
                            println!("[consumer] stage video=pipeline_blocked_restart");
                            p.restart();
                            video_key_ok = false;
                            next_video_restart = Instant::now() + RESTART_INTERVAL;
                            if !keyframe_requested {
                                send_fb(&fb, &keyframe_feedback());
                                keyframe_requested = true;
                            }
                        }
                        SinkWrite::Failed => {
                            println!("[consumer] stage video=pipeline_write_failed_restart");
                            p.restart();
                            video_key_ok = false;
                            next_video_restart = Instant::now() + RESTART_INTERVAL;
                            if !keyframe_requested {
                                send_fb(&fb, &keyframe_feedback());
                                keyframe_requested = true;
                            }
                        }
                    }
                }
                Record::Audio { data, .. } => {
                    n_audio += 1;
                    if let Some(r) = recorder.as_mut() {
                        r.write(false, &data);
                    }
                    if audio_on {
                        if let Some(p) = audio.as_mut() {
                            if !p.alive() {
                                println!("[consumer] stage audio=pipeline_exited_restart");
                                p.restart();
                            }
                            if p.write(&data) == SinkWrite::Failed {
                                println!("[consumer] stage audio=pipeline_write_failed_restart");
                                p.restart();
                            }
                        }
                    }
                }
                Record::Source { active } => {
                    println!("[consumer] source active={active}");
                    if active {
                        if source_active == Some(false) {
                            // Explicit resume signal after an inactive source.
                            video_allowed = true;
                            input_enabled.store(true, Ordering::Relaxed);
                            println!("[consumer] stage source=resumed");
                            if !keyframe_requested {
                                send_fb(&fb, &keyframe_feedback());
                                keyframe_requested = true;
                                println!("[consumer] stage video=keyframe_requested");
                            }
                        }
                        source_active = Some(true);
                    } else if source_active != Some(false) {
                        source_active = Some(false);
                        video_allowed = false;
                        video_key_ok = false;
                        keyframe_requested = false;
                        input_enabled.store(false, Ordering::Relaxed);
                        if let Some(p) = video.as_mut() {
                            p.stop();
                        }
                        send_fb(&fb, &touch_feedback(0.0, 0.0, false));
                        send_fb(&fb, &display_feedback("stopped"));
                        println!("[consumer] stage source=inactive display=stopped");
                    }
                }
                Record::AudioCtl { on, flags } => {
                    println!("[consumer] audio ctl on={on} flags={flags}");
                    audio_on = on;
                    if !on {
                        if let Some(p) = audio.as_mut() {
                            p.restart();
                        }
                    }
                }
                Record::VideoFence => {
                    // HelloCar is recovering and will wait for a keyframe itself;
                    // never answer a fence with another keyframe request.
                    println!("[consumer] stage video=fence");
                    if !video_allowed {
                        // A fence is also an explicit resume signal (the receiver
                        // has already resumed this projection).
                        video_allowed = true;
                        input_enabled.store(true, Ordering::Relaxed);
                        println!("[consumer] stage video=resume_fence");
                    }
                    video_key_ok = false;
                    keyframe_requested = true;
                    if let Some(p) = video.as_mut() {
                        p.restart();
                        next_video_restart = Instant::now() + RESTART_INTERVAL;
                    }
                }
                Record::MicCtl(d) => println!("[consumer] mic ctl {}", String::from_utf8_lossy(&d)),
                Record::ReturnToCar => {
                    // Phone returned to the native car UI: release the video
                    // overlay, stop forwarding input and lock both until an
                    // explicit resume signal (fence / Source active=true).
                    println!("[consumer] stage display=stopped reason=return_to_car");
                    video_allowed = false;
                    video_key_ok = false;
                    keyframe_requested = false;
                    input_enabled.store(false, Ordering::Relaxed);
                    if let Some(p) = video.as_mut() {
                        p.stop();
                    }
                    send_fb(&fb, &touch_feedback(0.0, 0.0, false));
                    send_fb(&fb, &display_feedback("stopped"));
                }
                Record::Other { kind, flags, data } => {
                    println!("[consumer] unknown record kind={kind} flags={flags} len={}", data.len());
                }
            }
        }
    }
    // Release input and sinks for this session.
    touch_stop.store(true, Ordering::SeqCst);
    key_stop.store(true, Ordering::SeqCst);
    input_enabled.store(false, Ordering::Relaxed);
    send_fb(&fb, &touch_feedback(0.0, 0.0, false));
    send_fb(&fb, &display_feedback("stopped"));
    drop(video);
    drop(audio);
    println!("[consumer] stage session=end video={n_video} audio={n_audio}");
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[consumer] {e}");
            std::process::exit(2);
        }
    };
    unsafe {
        let h = on_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGTERM, h);
        libc::signal(libc::SIGINT, h);
    }
    if let Some(parent) = Path::new(&args.live_socket).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if Path::new(&args.live_socket).exists() {
        let _ = std::fs::remove_file(&args.live_socket);
    }
    let listener = match UnixListener::bind(&args.live_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[consumer] bind {}: {e}", args.live_socket);
            std::process::exit(1);
        }
    };
    let _ = listener.set_nonblocking(true);
    // One recorder for the process: budgets persist across receiver reconnects.
    let mut recorder = args
        .record
        .as_ref()
        .map(|d| Recorder::new(d, args.record_max_mb, args.record_max_secs, args.record_min_free_mb));
    println!("[consumer] listening on {} (waiting for HelloCar receiver)", args.live_socket);
    println!("[consumer] stage listening path={}", args.live_socket);
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                serve(&args, stream, &mut recorder);
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                println!("[consumer] stage session=closed waiting_for_reconnect");
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("[consumer] accept: {e}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    drop(recorder);
    println!("[consumer] stage consumer=stopped");
}

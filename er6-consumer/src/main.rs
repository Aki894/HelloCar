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
//!   display=stopped (return_to_car), recording=stopped, session=end.
//! The video pipeline stage is also reported to HelloCar as a kind 129
//! {"type":"display-status","stage":...} feedback record.
//!
//! Recording is opt-in (--record DIR) and bounded: --record-max-mb (default 64),
//! --record-max-secs (default 300), --record-min-free-mb (default 256). Files
//! are created 0600 in a 0700 directory; recording stops automatically when a
//! cap is reached or free space falls below the reserve.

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

const DEFAULT_VIDEO_CMD: &str =
    "gst-launch-1.0 -q fdsrc ! video/x-h264,stream-format=byte-stream ! h264parse ! \
     ducatih264decvpe ! videoconvert ! waylandsink sync=false";
const DEFAULT_AUDIO_CMD: &str =
    "aplay -q -D default -f S16_LE -r 44100 -c 2 -t raw -";

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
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
    println!("  --video-cmd CMD     video pipeline (default: gst-launch ... waylandsink; empty disables)");
    println!("  --audio-cmd CMD     audio pipeline (default: aplay -D default ...; empty disables)");
    println!("  --no-video / --no-audio   disable that sink");
    println!("  --touch-dev PATH    evdev touch device (default /dev/input/event5)");
    println!("  --key-dev PATH      evdev key device (default /dev/input/event0)");
    println!("  --touch-area MINX,MINY,MAXX,MAXY   raw touch range (default 0,0,959,1279)");
    println!("  --no-input          do not open touch/key devices");
    println!("  --record DIR        debug recording (off by default); bounded by the limits below");
    println!("  --record-max-mb N   recording byte cap (default 64)");
    println!("  --record-max-secs N recording time cap (default 300)");
    println!("  --record-min-free-mb N  stop recording when free space drops below N MB (default 256)");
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

/// Bounded debug recorder (P1-4). Created only when --record DIR is given.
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
        Recorder {
            dir: dirp,
            max_bytes: max_mb.max(1).saturating_mul(1024 * 1024),
            max_secs: max_secs.max(1),
            min_free_bytes: min_free_mb.saturating_mul(1024 * 1024),
            first_write: None,
            written: 0,
            last_free_check: None,
            video: None,
            audio: None,
            stopped: None,
        }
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
            if let Some(free) = Self::free_bytes(&self.dir) {
                if free < self.min_free_bytes {
                    self.stop("low_disk");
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

/// One child pipeline with a stdin pipe (gst-launch / aplay reading from stdin).
/// stdout is parsed for GStreamer pipeline state lines so display readiness is
/// observable and reported back to HelloCar.
struct ProcSink {
    name: &'static str,
    cmd: String,
    envs: Vec<(String, String)>,
    fb: Arc<Mutex<UnixStream>>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl ProcSink {
    fn new(name: &'static str, cmd: &str, envs: &[(String, String)], fb: Arc<Mutex<UnixStream>>) -> Option<Self> {
        if cmd.trim().is_empty() {
            println!("[consumer] {name} sink disabled");
            return None;
        }
        let mut s = ProcSink { name, cmd: cmd.to_string(), envs: envs.to_vec(), fb, child: None, stdin: None };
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
                if let Some(out) = ch.stdout.take() {
                    let name = self.name;
                    let fb = self.fb.clone();
                    thread::spawn(move || {
                        let reader = BufReader::new(out);
                        for line in reader.lines() {
                            let Ok(line) = line else { break };
                            let l = line.trim();
                            if l.is_empty() {
                                continue;
                            }
                            println!("[consumer] [{name}] {l}");
                            if l.contains("Pipeline is PREROLLED") {
                                println!("[consumer] stage {name}=prerolled");
                                if name == "video" {
                                    send_fb(&fb, &display_feedback("prerolled"));
                                }
                            } else if l.contains("Setting pipeline to PLAYING") {
                                println!("[consumer] stage {name}=playing");
                                if name == "video" {
                                    send_fb(&fb, &display_feedback("playing"));
                                }
                            } else if l.starts_with("ERROR") || l.contains("ERROR:") {
                                println!("[consumer] stage {name}=error");
                                if name == "video" {
                                    send_fb(&fb, &display_feedback("error"));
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
    }
    fn stop(&mut self) {
        self.kill();
    }
    /// True while the child process is running; reaps an exited child.
    fn alive(&mut self) -> bool {
        let Some(ch) = self.child.as_mut() else { return false };
        match ch.try_wait() {
            Ok(Some(status)) => {
                println!("[consumer] stage {}_pipeline=exit status={status}", self.name);
                self.child = None;
                self.stdin = None;
                false
            }
            Ok(None) => true,
            Err(_) => true,
        }
    }
    fn write(&mut self, data: &[u8]) -> bool {
        match self.stdin.as_mut() {
            Some(s) => s.write_all(data).is_ok(),
            None => false,
        }
    }
}

impl Drop for ProcSink {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_touch(dev: String, area: TouchArea, fb: Arc<Mutex<UnixStream>>, stop: Arc<AtomicBool>) {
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

fn spawn_key(dev: String, fb: Arc<Mutex<UnixStream>>, stop: Arc<AtomicBool>) {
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
fn serve(args: &Args, stream: UnixStream) {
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
    let mut recorder = args
        .record
        .as_ref()
        .map(|d| Recorder::new(d, args.record_max_mb, args.record_max_secs, args.record_min_free_mb));
    let touch_stop = Arc::new(AtomicBool::new(false));
    let key_stop = Arc::new(AtomicBool::new(false));
    if !args.no_input {
        spawn_touch(args.touch_dev.clone(), args.touch_area, fb.clone(), touch_stop.clone());
        spawn_key(args.key_dev.clone(), fb.clone(), key_stop.clone());
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut audio_on = true;
    let mut n_video = 0u64;
    let mut n_audio = 0u64;
    // Display recovery state: the decoder must (re)start on a usable IDR.
    let mut video_key_ok = false;
    let mut video_wanted = video.is_some();
    let mut next_video_restart = Instant::now();
    let mut stream = stream;
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        // Pipeline health: restart a crashed/exited video pipeline (rate-limited)
        // and request a fresh keyframe from HelloCar.
        if let Some(p) = video.as_ref() {
            let exiting = video_wanted && p.child.is_some();
            if exiting {
                let now = Instant::now();
                if now >= next_video_restart {
                    let p = video.as_mut().unwrap();
                    if !p.alive() {
                        println!("[consumer] stage video=pipeline_exited_restart");
                        p.restart();
                        video_key_ok = false;
                        next_video_restart = now + Duration::from_secs(2);
                        send_fb(&fb, &keyframe_feedback());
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
                    let Some(p) = video.as_mut() else { continue };
                    if !video_key_ok {
                        if !idr {
                            continue; // decoder must start at a keyframe
                        }
                        video_key_ok = true;
                        if !video_wanted {
                            video_wanted = true;
                        }
                        if !p.alive() && Instant::now() >= next_video_restart {
                            p.restart();
                            next_video_restart = Instant::now() + Duration::from_secs(2);
                        }
                        println!("[consumer] stage video=keyframe");
                    }
                    if !p.write(&data) {
                        println!("[consumer] stage video=pipeline_write_failed_restart");
                        p.restart();
                        video_key_ok = false;
                        next_video_restart = Instant::now() + Duration::from_secs(2);
                        send_fb(&fb, &keyframe_feedback());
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
                            if !p.write(&data) {
                                println!("[consumer] stage audio=pipeline_write_failed_restart");
                                p.restart();
                            }
                        }
                    }
                }
                Record::Source { active } => println!("[consumer] source active={active}"),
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
                    // HelloCar asks the consumer to await a new keyframe.
                    println!("[consumer] stage video=fence");
                    video_key_ok = false;
                    video_wanted = video.is_some();
                    if let Some(p) = video.as_mut() {
                        p.restart();
                        next_video_restart = Instant::now() + Duration::from_secs(2);
                    }
                    send_fb(&fb, &keyframe_feedback());
                }
                Record::MicCtl(d) => println!("[consumer] mic ctl {}", String::from_utf8_lossy(&d)),
                Record::ReturnToCar => {
                    // Phone returned to the native car UI: release the video
                    // overlay so the original cockpit UI is visible again.
                    println!("[consumer] stage display=stopped reason=return_to_car");
                    video_key_ok = false;
                    video_wanted = false;
                    if let Some(p) = video.as_mut() {
                        p.stop();
                    }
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
    send_fb(&fb, &touch_feedback(0.0, 0.0, false));
    send_fb(&fb, &display_feedback("stopped"));
    drop(video);
    drop(audio);
    drop(recorder);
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
    println!("[consumer] listening on {} (waiting for HelloCar receiver)", args.live_socket);
    println!("[consumer] stage listening path={}", args.live_socket);
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                serve(&args, stream);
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
    println!("[consumer] stage consumer=stopped");
}

//! hicar-consumer — ER6 consumer for HelloCar's media.sock.
//!
//! Listens on --live-socket (Unix stream, we are the server), accepts the
//! HelloCar receiver, then:
//!   video (H.264) -> gst-launch-1.0 ... ducatih264decvpe ! videoconvert ! waylandsink
//!   audio (PCM s16le 44.1k stereo) -> aplay -D default ...
//!   touch (/dev/input/event5) / keys (/dev/input/event0) -> kind 129 feedback records
//! Optional --record DIR dumps video.h264 / audio.s16le for protocol validation.

use hicar_consumer::*;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

const DEFAULT_VIDEO_CMD: &str =
    "gst-launch-1.0 -q fdsrc ! video/x-h264,stream-format=byte-stream ! h264parse ! \
     ducatih264decvpe ! videoconvert ! waylandsink sync=false";
const DEFAULT_AUDIO_CMD: &str =
    "aplay -q -D default -f S16_LE -r 44100 -c 2 -t raw -";

struct Args {
    live_socket: String,
    video_cmd: String,
    audio_cmd: String,
    touch_dev: String,
    key_dev: String,
    touch_area: TouchArea,
    record: Option<String>,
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
    println!("  --record DIR        dump video.h264 / audio.s16le there");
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

/// One child pipeline with a stdin pipe (gst-launch / aplay reading from stdin).
struct ProcSink {
    cmd: String,
    envs: Vec<(String, String)>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl ProcSink {
    fn new(cmd: &str, envs: &[(String, String)]) -> Option<Self> {
        if cmd.trim().is_empty() {
            return None;
        }
        let mut s = ProcSink { cmd: cmd.to_string(), envs: envs.to_vec(), child: None, stdin: None };
        s.spawn();
        Some(s)
    }
    fn spawn(&mut self) {
        self.kill();
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg(&self.cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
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
                self.child = Some(ch);
                println!("[consumer] started pid={pid} : {}", self.cmd);
            }
            Err(e) => eprintln!("[consumer] spawn failed: {e}"),
        }
    }
    fn write(&mut self, data: &[u8]) {
        let ok = match self.stdin.as_mut() {
            Some(s) => s.write_all(data).is_ok(),
            None => return,
        };
        if !ok {
            println!("[consumer] pipeline pipe closed; restarting");
            self.spawn();
        }
    }
    fn restart(&mut self) {
        self.spawn();
    }
    fn kill(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        self.stdin = None;
    }
}

impl Drop for ProcSink {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_touch(dev: String, area: TouchArea, fb: Arc<Mutex<UnixStream>>) {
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
            if f.read_exact(&mut b).is_err() {
                break;
            }
            let (k, c, v) = decode_event(&b);
            if let Some((x, y, down)) = st.feed(k, c, v) {
                let (nx, ny) = if down { area.normalize(x, y) } else { (0.0, 0.0) };
                let cur = Some((nx, ny, down));
                if cur != last {
                    last = cur;
                    let rec = touch_feedback(nx, ny, down);
                    if let Ok(mut s) = fb.lock() {
                        let _ = s.write_all(&rec);
                    }
                }
            }
        }
        println!("[consumer] touch device closed");
    });
}

fn spawn_key(dev: String, fb: Arc<Mutex<UnixStream>>) {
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
            if f.read_exact(&mut b).is_err() {
                break;
            }
            let (k, c, v) = decode_event(&b);
            if k == 1 && v == 1 {
                if let Some(code) = map_key(c) {
                    println!("[consumer] key {c} -> key-press {code}");
                    let rec = key_feedback(code);
                    if let Ok(mut s) = fb.lock() {
                        let _ = s.write_all(&rec);
                    }
                }
            }
        }
        println!("[consumer] key device closed");
    });
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[consumer] {e}");
            std::process::exit(2);
        }
    };

    if let Some(dir) = &args.record {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("[consumer] cannot create record dir {dir}: {e}");
        }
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
    println!("[consumer] listening on {} (waiting for HelloCar receiver)", args.live_socket);
    let (stream, _) = match listener.accept() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[consumer] accept: {e}");
            std::process::exit(1);
        }
    };
    println!("[consumer] receiver connected");
    let fb = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            eprintln!("[consumer] cannot clone socket: {e}");
            std::process::exit(1);
        }
    };

    let env_pairs = vec![
        ("XDG_RUNTIME_DIR".to_string(), "/data/wayland".to_string()),
        ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
    ];
    let mut video = ProcSink::new(&args.video_cmd, &env_pairs);
    let mut audio = ProcSink::new(&args.audio_cmd, &env_pairs);

    let mut vfile = args.record.as_ref().and_then(|d| {
        OpenOptions::new().create(true).append(true).open(format!("{d}/video.h264")).ok()
    });
    let mut afile = args.record.as_ref().and_then(|d| {
        OpenOptions::new().create(true).append(true).open(format!("{d}/audio.s16le")).ok()
    });

    if !args.no_input {
        spawn_touch(args.touch_dev.clone(), args.touch_area, fb.clone());
        spawn_key(args.key_dev.clone(), fb.clone());
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut audio_on = true;
    let mut n_video = 0u64;
    let mut n_audio = 0u64;
    let mut stream = stream;
    loop {
        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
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
        for r in records {
            match r {
                Record::Config { width, height, fps } => {
                    println!("[consumer] config {width}x{height}@{fps}");
                }
                Record::Video { idr, data } => {
                    let _ = idr;
                    if let Some(f) = vfile.as_mut() {
                        let _ = f.write_all(&data);
                    }
                    n_video += 1;
                    if let Some(p) = video.as_mut() {
                        p.write(&data);
                    }
                }
                Record::Audio { data, .. } => {
                    if let Some(f) = afile.as_mut() {
                        let _ = f.write_all(&data);
                    }
                    n_audio += 1;
                    if audio_on {
                        if let Some(p) = audio.as_mut() {
                            p.write(&data);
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
                    println!("[consumer] video fence -> restart pipeline");
                    if let Some(p) = video.as_mut() {
                        p.restart();
                    }
                }
                Record::MicCtl(d) => println!("[consumer] mic ctl {}", String::from_utf8_lossy(&d)),
                Record::ReturnToCar => println!("[consumer] return_to_car requested by phone"),
                Record::Other { kind, flags, data } => {
                    println!("[consumer] unknown record kind={kind} flags={flags} len={}", data.len());
                }
            }
        }
    }
    println!("[consumer] receiver closed; video={n_video} audio={n_audio}");
    drop(video);
    drop(audio);
}

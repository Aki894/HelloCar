//! HiCar media protocol (HelloCar `media.sock`) + ER6 input mapping.
//!
//! Record layout (docs/media-protocol.md of HelloCar):
//!   u32 LE `N` | kind u8 | flags u8 | reserved u16 | pts_us u64 LE | payload (N-12 bytes)
//!
//! Receiver -> consumer kinds: 1 Config(w,h,fps), 2 H.264 Annex B (flags bit0 = IDR),
//! 3 PCM s16le 44100 stereo (flags 0 media, 3 modem/call), 4 Source (flags bit0 active),
//! 5 Audio on/off (payload[0] 0/1), 6 Video fence, 7 Mic ctl JSON, 8 return_to_car.
//!
//! Consumer -> receiver: kind 129, flags/reserved/pts = 0, UTF-8 JSON payload:
//!   {"type":"touch","contacts":[{"x":0.9,"y":0.5,"down":true}]}
//!   {"type":"touch","contacts":[]}
//!   {"type":"key-press","code":N}   (0 home,1 back,2 confirm,3 left,4 right,5 up,6 down,7 play/pause,8 next,9 previous)
//!   {"type":"keyframe"} / {"type":"return-projection"}

pub const KIND_CONFIG: u8 = 1;
pub const KIND_VIDEO: u8 = 2;
pub const KIND_AUDIO: u8 = 3;
pub const KIND_SOURCE: u8 = 4;
pub const KIND_AUDIO_CTL: u8 = 5;
pub const KIND_VIDEO_FENCE: u8 = 6;
pub const KIND_MIC_CTL: u8 = 7;
pub const KIND_RETURN_TO_CAR: u8 = 8;
pub const KIND_FEEDBACK: u8 = 129;

pub const MAX_RECORD: usize = 512 * 1024 + 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Config { width: u32, height: u32, fps: u32 },
    Video { idr: bool, data: Vec<u8> },
    Audio { flags: u8, data: Vec<u8> },
    Source { active: bool },
    AudioCtl { on: bool, flags: u8 },
    VideoFence,
    MicCtl(Vec<u8>),
    ReturnToCar,
    Other { kind: u8, flags: u8, data: Vec<u8> },
}

/// Drain as many complete records as available from `buf`.
pub fn drain_records(buf: &mut Vec<u8>) -> Result<Vec<Record>, String> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 4 {
            break;
        }
        let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if n < 12 || n > MAX_RECORD {
            return Err(format!("invalid record length {n}"));
        }
        if buf.len() < 4 + n {
            break;
        }
        let rec = &buf[4..4 + n];
        let kind = rec[0];
        let flags = rec[1];
        let data = rec[12..].to_vec();
        let r = match kind {
            KIND_CONFIG if data.len() >= 12 => Record::Config {
                width: u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
                height: u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
                fps: u32::from_le_bytes([data[8], data[9], data[10], data[11]]),
            },
            KIND_VIDEO => Record::Video { idr: flags & 1 != 0, data },
            KIND_AUDIO => Record::Audio { flags, data },
            KIND_SOURCE => Record::Source { active: flags & 1 != 0 },
            KIND_AUDIO_CTL if !data.is_empty() => Record::AudioCtl { on: data[0] != 0, flags },
            KIND_VIDEO_FENCE => Record::VideoFence,
            KIND_MIC_CTL => Record::MicCtl(data),
            KIND_RETURN_TO_CAR => Record::ReturnToCar,
            _ => Record::Other { kind, flags, data },
        };
        out.push(r);
        buf.drain(..4 + n);
    }
    Ok(out)
}

/// Encode a kind=129 feedback record (flags/reserved/pts zero).
pub fn feedback_record(json: &str) -> Vec<u8> {
    let n = 12 + json.len();
    let mut out = Vec::with_capacity(4 + n);
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.push(KIND_FEEDBACK);
    out.push(0);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(json.as_bytes());
    out
}

pub fn touch_feedback(x: f64, y: f64, down: bool) -> Vec<u8> {
    let x = x.clamp(0.0, 1.0);
    let y = y.clamp(0.0, 1.0);
    if down {
        feedback_record(&format!(
            "{{\"type\":\"touch\",\"contacts\":[{{\"x\":{x:.4},\"y\":{y:.4},\"down\":true}}]}}"
        ))
    } else {
        feedback_record("{\"type\":\"touch\",\"contacts\":[]}")
    }
}

pub fn key_feedback(code: u8) -> Vec<u8> {
    feedback_record(&format!("{{\"type\":\"key-press\",\"code\":{code}}}"))
}

pub fn keyframe_feedback() -> Vec<u8> {
    feedback_record("{\"type\":\"keyframe\"}")
}

pub fn return_projection_feedback() -> Vec<u8> {
    feedback_record("{\"type\":\"return-projection\"}")
}

/// Consumer -> receiver display pipeline status (P0-3). Stages: "prerolled",
/// "playing", "error", "stopped", "exit". HelloCar exposes the last value as
/// `consumer_display` in its status so the owner can emit a staged event.
pub fn display_feedback(stage: &str) -> Vec<u8> {
    let stage = match stage {
        "prerolled" | "playing" | "error" | "stopped" | "exit" => stage,
        _ => "error",
    };
    feedback_record(&format!("{{\"type\":\"display-status\",\"stage\":\"{stage}\"}}"))
}

/// Display pipeline stage derived from GStreamer's own bus messages
/// (`gst-launch-1.0 -m`, without `-q`, prints them to stdout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GstStage {
    /// Pipeline reached PAUSED after preroll: a decoded buffer reached the sink.
    Prerolled,
    /// Pipeline state-changed to PLAYING.
    Playing,
    /// Error message on the bus (or gst-launch fatal error line).
    Error,
    /// End of stream.
    Eos,
}

/// Classify one line of `gst-launch-1.0 -m` output. The structured bus lines look
/// like `Got message #12 from element "pipeline0" (state-changed): GstMessageState,
/// old-state=..., new-state=(GstState)PLAYING, ...`; the progress line
/// `Pipeline is PREROLLED ...` is printed by gst-launch when the pipeline
/// actually prerolled. Prints from a fake program are NOT accepted as proof by
/// the test-suite; real GStreamer output is used there.
pub fn classify_gst_line(line: &str) -> Option<GstStage> {
    if line.contains("from element \"pipeline0\" (state-changed)") {
        // GStreamer prints state nick names in lower case: (GstState)paused / (GstState)playing.
        let lower = line.to_ascii_lowercase();
        if lower.contains("new-state=(gststate)playing") {
            return Some(GstStage::Playing);
        }
        if lower.contains("new-state=(gststate)paused") {
            return Some(GstStage::Prerolled);
        }
        return None;
    }
    if line.contains("from element \"pipeline0\" (error)")
        || line.starts_with("ERROR:")
        || line.contains("ERROR: from element")
    {
        return Some(GstStage::Error);
    }
    if line.contains("from element \"pipeline0\" (eos)") || line.contains("Got EOS from element") {
        return Some(GstStage::Eos);
    }
    if line.contains("Pipeline is PREROLLED") {
        return Some(GstStage::Prerolled);
    }
    None
}

/// Evdev (armv7 32-bit `input_event`, 16 bytes): type u16 @8, code u16 @10, value i32 @12.
pub fn decode_event(buf: &[u8; 16]) -> (u16, u16, i32) {
    (
        u16::from_le_bytes([buf[8], buf[9]]),
        u16::from_le_bytes([buf[10], buf[11]]),
        i32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
    )
}

/// Touch area in raw evdev coordinates (ER6 touch: ABS_MT_POSITION_X/Y, typical 0..959 / 0..1279).
#[derive(Debug, Clone, Copy)]
pub struct TouchArea {
    pub min_x: i32,
    pub max_x: i32,
    pub min_y: i32,
    pub max_y: i32,
}

impl Default for TouchArea {
    fn default() -> Self {
        TouchArea { min_x: 0, max_x: 959, min_y: 0, max_y: 1279 }
    }
}

impl TouchArea {
    pub fn parse(s: &str) -> Result<Self, String> {
        let v: Vec<i32> = s
            .split(',')
            .map(|p| p.trim().parse::<i32>().map_err(|_| "invalid touch area".to_string()))
            .collect::<Result<_, _>>()?;
        if v.len() != 4 || v[2] <= v[0] || v[3] <= v[1] {
            return Err("touch area must be minX,minY,maxX,maxY with min<max".into());
        }
        Ok(TouchArea { min_x: v[0], min_y: v[1], max_x: v[2], max_y: v[3] })
    }
    pub fn normalize(&self, x: i32, y: i32) -> (f64, f64) {
        let w = (self.max_x - self.min_x) as f64;
        let h = (self.max_y - self.min_y) as f64;
        let nx = ((x - self.min_x) as f64 / w).clamp(0.0, 1.0);
        let ny = ((y - self.min_y) as f64 / h).clamp(0.0, 1.0);
        (nx, ny)
    }
}

/// Touch state machine (port of the ER6 host_er6.js event5 logic for slot 0).
#[derive(Debug)]
pub struct TouchState {
    slot: i32,
    x: i32,
    y: i32,
    touching: bool,
    uses_tracking: bool,
    sync_lost: bool,
}

impl Default for TouchState {
    fn default() -> Self {
        Self::new()
    }
}

impl TouchState {
    pub fn new() -> Self {
        TouchState { slot: 0, x: 0, y: 0, touching: false, uses_tracking: false, sync_lost: false }
    }

    /// Feed one event; returns `Some((x, y, down))` on SYN_REPORT (or a forced release).
    pub fn feed(&mut self, kind: u16, code: u16, value: i32) -> Option<(i32, i32, bool)> {
        if self.sync_lost {
            if kind == 0 && code == 0 {
                self.sync_lost = false;
            }
            return None;
        }
        match (kind, code) {
            (0, 3) => {
                // SYN_DROPPED
                self.sync_lost = true;
                if self.touching {
                    self.touching = false;
                    return Some((self.x, self.y, false));
                }
                None
            }
            (3, 47) => {
                self.slot = value;
                None
            }
            (3, 53) if self.slot == 0 => {
                self.x = value;
                None
            }
            (3, 54) if self.slot == 0 => {
                self.y = value;
                None
            }
            (3, 57) if self.slot == 0 => {
                self.uses_tracking = true;
                self.touching = value >= 0;
                None
            }
            (1, 330) if !self.uses_tracking => {
                self.touching = value != 0;
                None
            }
            (0, 0) => Some((self.x, self.y, self.touching)),
            _ => None,
        }
    }
}

/// Map ER6 key codes (event0) to HiCar key-press codes (docs/media-protocol.md).
///  402 prev -> 9 previous; 403 next -> 8 next; 164 play/pause -> 7;
///  139 MENU -> 0 home; 169 phone -> 2 confirm. (Provisional mapping; verify on car.)
pub fn map_key(code: u16) -> Option<u8> {
    match code {
        402 => Some(9),
        403 => Some(8),
        164 => Some(7),
        139 => Some(0),
        169 => Some(2),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let n = 12 + payload.len();
        let mut v = Vec::new();
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v.push(kind);
        v.push(flags);
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&[0u8; 8]);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn parse_config_video_audio_and_partial() {
        let mut buf = Vec::new();
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&800u32.to_le_bytes());
        cfg.extend_from_slice(&480u32.to_le_bytes());
        cfg.extend_from_slice(&30u32.to_le_bytes());
        buf.extend(rec(KIND_CONFIG, 0, &cfg));
        buf.extend(rec(KIND_VIDEO, 1, b"\x00\x00\x00\x01h264"));
        buf.extend(rec(KIND_AUDIO, 3, &[1, 2, 3, 4]));
        let partial = rec(KIND_VIDEO_FENCE, 0, &[]);
        buf.extend(&partial[..5]); // incomplete tail
        let rs = drain_records(&mut buf).unwrap();
        assert_eq!(rs.len(), 3);
        assert_eq!(rs[0], Record::Config { width: 800, height: 480, fps: 30 });
        assert_eq!(rs[1], Record::Video { idr: true, data: b"\x00\x00\x00\x01h264".to_vec() });
        assert_eq!(rs[2], Record::Audio { flags: 3, data: vec![1, 2, 3, 4] });
        assert_eq!(buf.len(), 5);
        buf.extend(&partial[5..]);
        let rs = drain_records(&mut buf).unwrap();
        assert_eq!(rs, vec![Record::VideoFence]);
        assert!(buf.is_empty());
    }

    #[test]
    fn control_records() {
        let mut buf = Vec::new();
        buf.extend(rec(KIND_SOURCE, 1, &[]));
        buf.extend(rec(KIND_SOURCE, 0, &[]));
        buf.extend(rec(KIND_AUDIO_CTL, 0, &[1]));
        buf.extend(rec(KIND_AUDIO_CTL, 3, &[0]));
        buf.extend(rec(KIND_RETURN_TO_CAR, 0, &[]));
        buf.extend(rec(KIND_MIC_CTL, 0, br#"{"generation":1,"active":true}"#));
        let rs = drain_records(&mut buf).unwrap();
        assert_eq!(rs[0], Record::Source { active: true });
        assert_eq!(rs[1], Record::Source { active: false });
        assert_eq!(rs[2], Record::AudioCtl { on: true, flags: 0 });
        assert_eq!(rs[3], Record::AudioCtl { on: false, flags: 3 });
        assert_eq!(rs[4], Record::ReturnToCar);
        assert!(matches!(rs[5], Record::MicCtl(_)));
    }

    #[test]
    fn invalid_length_rejected() {
        let mut buf = 5u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&[0; 10]);
        assert!(drain_records(&mut buf).is_err());
    }

    #[test]
    fn feedback_record_layout() {
        let r = key_feedback(8);
        let n = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
        assert_eq!(n, r.len() - 4);
        assert_eq!(r[4], KIND_FEEDBACK);
        assert_eq!(&r[5..16], &[0u8; 11]); // flags, reserved, pts zero
        assert_eq!(&r[16..], b"{\"type\":\"key-press\",\"code\":8}");
        let t = touch_feedback(1.5, -0.2, true);
        let s = String::from_utf8(t[16..].to_vec()).unwrap();
        assert!(s.contains("\"x\":1.0000") && s.contains("\"y\":0.0000") && s.contains("down\":true"));
        let up = touch_feedback(0.0, 0.0, false);
        assert_eq!(&up[16..], b"{\"type\":\"touch\",\"contacts\":[]}");
    }

    #[test]
    fn display_feedback_layout_and_stage_filter() {
        let r = display_feedback("playing");
        let n = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
        assert_eq!(n, r.len() - 4);
        assert_eq!(r[4], KIND_FEEDBACK);
        assert_eq!(&r[16..], b"{\"type\":\"display-status\",\"stage\":\"playing\"}");
        let bad = display_feedback("not a stage");
        assert_eq!(&bad[16..], b"{\"type\":\"display-status\",\"stage\":\"error\"}");
    }

    #[test]
    fn touch_state_machine_slot0() {
        let mut t = TouchState::new();
        assert_eq!(t.feed(3, 53, 100), None); // ABS_MT_POSITION_X
        assert_eq!(t.feed(3, 54, 200), None); // ABS_MT_POSITION_Y
        assert_eq!(t.feed(3, 57, 7), None); // TRACKING_ID >= 0 -> touching
        assert_eq!(t.feed(0, 0, 0), Some((100, 200, true))); // SYN_REPORT
        // events for slot 1 ignored
        assert_eq!(t.feed(3, 47, 1), None);
        assert_eq!(t.feed(3, 53, 999), None);
        assert_eq!(t.feed(0, 0, 0), Some((100, 200, true)));
        // back to slot 0: move
        assert_eq!(t.feed(3, 47, 0), None);
        assert_eq!(t.feed(3, 53, 300), None);
        assert_eq!(t.feed(0, 0, 0), Some((300, 200, true)));
        // release
        assert_eq!(t.feed(3, 57, -1), None);
        assert_eq!(t.feed(0, 0, 0), Some((300, 200, false)));
        // SYN_DROPPED while touching -> forced release, then swallow until SYN_REPORT
        assert_eq!(t.feed(3, 53, 10), None);
        assert_eq!(t.feed(3, 57, 5), None);
        assert_eq!(t.feed(0, 0, 0), Some((10, 200, true)));
        assert_eq!(t.feed(0, 3, 0), Some((10, 200, false)));
        assert_eq!(t.feed(3, 53, 11), None); // swallowed
        assert_eq!(t.feed(0, 0, 0), None); // sync restored
        assert_eq!(t.feed(0, 0, 0), Some((10, 200, false)));
    }

    #[test]
    fn touch_state_btn_touch_without_tracking_id() {
        let mut t = TouchState::new();
        assert_eq!(t.feed(3, 53, 50), None);
        assert_eq!(t.feed(3, 54, 60), None);
        assert_eq!(t.feed(1, 330, 1), None); // BTN_TOUCH down
        assert_eq!(t.feed(0, 0, 0), Some((50, 60, true)));
        assert_eq!(t.feed(1, 330, 0), None);
        assert_eq!(t.feed(0, 0, 0), Some((50, 60, false)));
    }

    #[test]
    fn touch_area_normalizes() {
        let a = TouchArea::parse("0,0,959,1279").unwrap();
        assert_eq!(a.normalize(0, 0), (0.0, 0.0));
        let (x, y) = a.normalize(959, 1279);
        assert!((x - 1.0).abs() < 1e-9 && (y - 1.0).abs() < 1e-9);
        let (x, y) = a.normalize(2000, -5);
        assert_eq!((x, y), (1.0, 0.0));
        assert!(TouchArea::parse("0,0,0,1").is_err());
        assert!(TouchArea::parse("a,b,c,d").is_err());
    }

    #[test]
    fn key_mapping() {
        assert_eq!(map_key(402), Some(9));
        assert_eq!(map_key(403), Some(8));
        assert_eq!(map_key(164), Some(7));
        assert_eq!(map_key(139), Some(0));
        assert_eq!(map_key(169), Some(2));
        assert_eq!(map_key(113), None);
    }

    #[test]
    fn evdev_decode_16_byte() {
        let mut b = [0u8; 16];
        b[8..10].copy_from_slice(&3u16.to_le_bytes());
        b[10..12].copy_from_slice(&53u16.to_le_bytes());
        b[12..16].copy_from_slice(&(0x1234_5678i32).to_le_bytes());
        assert_eq!(decode_event(&b), (3, 53, 0x1234_5678));
    }

    #[test]
    fn gst_bus_messages_are_classified() {
        use crate::{classify_gst_line, GstStage};
        // Real gst-launch 1.22 -m line shapes (structure string on the same line).
        // Captured from real gst-launch 1.22+ (`-m`): type name GstMessageStateChanged, lower-case state nicks.
        let playing = "Got message #56 from element \"pipeline0\" (state-changed): GstMessageStateChanged, old-state=(GstState)paused, new-state=(GstState)playing, pending-state=(GstState)void-pending;";
        let paused = "Got message #47 from element \"pipeline0\" (state-changed): GstMessageStateChanged, old-state=(GstState)ready, new-state=(GstState)paused, pending-state=(GstState)void-pending;";
        let upper = "Got message #42 from element \"pipeline0\" (state-changed): GstMessageState, old-state=(GstState)PAUSED, new-state=(GstState)PLAYING;";
        assert_eq!(classify_gst_line(upper), Some(GstStage::Playing));
        let err = "Got message #5 from element \"pipeline0\" (error): GstMessageError, gerror=(GError)NULL, debug=(string)NULL;";
        let eos = "Got message #99 from element \"pipeline0\" (eos): GstMessageEos, ...;";
        assert_eq!(classify_gst_line(playing), Some(GstStage::Playing));
        assert_eq!(classify_gst_line(paused), Some(GstStage::Prerolled));
        assert_eq!(classify_gst_line(err), Some(GstStage::Error));
        assert_eq!(classify_gst_line(eos), Some(GstStage::Eos));
        assert_eq!(classify_gst_line("Pipeline is PREROLLED ..."), Some(GstStage::Prerolled));
        assert_eq!(classify_gst_line("Setting pipeline to PLAYING ..."), None);
        // State changes of child elements do not count as pipeline readiness.
        let sink = "Got message #43 from element \"waylandsink0\" (state-changed): GstMessageState, old-state=(GstState)PAUSED, new-state=(GstState)PLAYING;";
        assert_eq!(classify_gst_line(sink), None);
        assert_eq!(classify_gst_line("[consumer] random text"), None);
    }
}

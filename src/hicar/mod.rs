//! Wireless HiCar discovery, authentication, session transport and media.
pub mod wire;
pub mod json;
pub mod media;
pub mod crypto;
pub mod identity;
pub mod session;
pub mod hisight;
pub mod dmsdp;
pub mod live;
#[cfg(unix)]
pub mod uplink;
#[cfg(unix)]
pub mod user_rfcomm;
#[cfg(unix)]
pub mod le_adv;
pub mod radio;
pub mod backend;
#[cfg(unix)]
pub mod native;
mod cli;

/// ER6 head-unit panel size: the centre display is portrait 960x1280
/// (HDMI-A-1). HiCar is told this size in `his_video_formats` so the phone
/// renders portrait video at the native panel resolution, and touch
/// coordinates are encoded in the same 960x1280 space.
pub const SCREEN_WIDTH: u32 = 960;
pub const SCREEN_HEIGHT: u32 = 1280;

pub type Result<T> = std::result::Result<T, String>;
pub fn run(args: &[String]) -> Result<()> { cli::run(args) }

pub fn hex(data: &[u8]) -> String { data.iter().map(|b|format!("{b:02x}")).collect() }
pub fn unhex(text: &str) -> Result<Vec<u8>> {
    if text.len()%2!=0 || text.len()>4*1024*1024 || !text.is_ascii() {
        return Err("invalid bounded hex input".into());
    }
    (0..text.len()).step_by(2).map(|i|u8::from_str_radix(&text[i..i+2],16)
        .map_err(|_|"invalid hex byte".into())).collect()
}

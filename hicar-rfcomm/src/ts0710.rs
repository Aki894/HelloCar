//! TS 07.10 (RFCOMM) frame codec.
//!
//! Frame layout carried inside L2CAP PSM 3 PDUs (no HDLC flags, no transparency):
//!
//! ```text
//! | Address(1) | Control(1) | Length(1..2) | [Credit(1)] | Information(0..N) | FCS(1) |
//! ```
//!
//! - Address: `EA(1) | C/R(1) | DLCI(6)`; single octet (EA=1).
//! - Control: base value `control & 0xEF`, P/F bit = 0x10.
//!   SABM=0x2F(P→0x3F), UA=0x63(F→0x73), DM=0x0F(F→0x1F), DISC=0x43(P→0x53), UIH=0xEF(P/F→0xFF).
//! - Length: `(len << 1) | 1` in one octet for len <= 127. Larger frames (UIH only)
//!   use two octets holding the 15-bit value `len << 1` little-endian:
//!   octet 0 = `(len & 0x7f) << 1` (EA=0), octet 1 = `len >> 7`. This matches
//!   Linux `net/bluetooth/rfcomm/core.c` (`__len16(len) = len << 1`), BlueKitchen
//!   btstack (`(len & 0x7f) << 1`, `len >> 7`) and Wireshark's btrfcomm dissector
//!   (`(l0 >> 1) | (l1 << 7)`); the second octet is *not* shifted again.
//! - Credit byte: present only for UIH with P/F=1 (credit-based flow control),
//!   not counted in Length.
//! - FCS: reversed CRC-8 (poly 0x07, reflected 0xE0), init 0xFF, final xor 0xFF.
//!   UIH frames: computed over Address + Control only (2 octets; RFCOMM 1.1 §5.1.1,
//!   Linux `__fcs`/`__check_fcs` for `type == RFCOMM_UIH`, btstack, the banma
//!   reference bridge). All other frame types: over Address + Control + the single
//!   Length octet (3 octets; Linux `__fcs2`). The credit byte and the information
//!   field are never covered.

pub const PF_BIT: u8 = 0x10;

/// Control base values (P/F bit stripped).
pub const SABM: u8 = 0x2F;
pub const UA: u8 = 0x63;
pub const DM: u8 = 0x0F;
pub const DISC: u8 = 0x43;
pub const UIH: u8 = 0xEF;

/// Largest information field representable by the 15-bit length field.
pub const MAX_INFO: usize = 0x7fff;

const fn make_fcs_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u8;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xE0 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static FCS_TABLE: [u8; 256] = make_fcs_table();

/// CRC-8 FCS over the given octets (the caller picks the scope: 2 for UIH,
/// 3 for commands, see the module docs).
pub fn fcs(bytes: &[u8]) -> u8 {
    let mut f = 0xFFu8;
    for &b in bytes {
        f = FCS_TABLE[(f ^ b) as usize];
    }
    !f
}

/// Address octet (EA=1, single octet, DLCI 0..=63).
pub fn address(cr: bool, dlci: u8) -> u8 {
    debug_assert!(dlci <= 63, "DLCI out of range");
    ((dlci & 0x3f) << 2) | ((cr as u8) << 1) | 1
}

pub fn dlci_of(addr: u8) -> u8 {
    addr >> 2
}

pub fn cr_of(addr: u8) -> bool {
    addr & 0x02 != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sabm,
    Ua,
    Dm,
    Disc,
    Uih,
    Other(u8),
}

impl Kind {
    pub fn from_ctrl(ctrl: u8) -> Kind {
        match ctrl & 0xEF {
            SABM => Kind::Sabm,
            UA => Kind::Ua,
            DM => Kind::Dm,
            DISC => Kind::Disc,
            UIH => Kind::Uih,
            other => Kind::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Raw address octet as received/sent.
    pub address: u8,
    /// Raw control octet.
    pub control: u8,
    pub kind: Kind,
    pub p_or_f: bool,
    /// Credit byte (UIH with P/F=1 only).
    pub credit: Option<u8>,
    pub payload: Vec<u8>,
    /// FCS check result for this frame type's scope (2 octets for UIH, 3 for
    /// other types). False also when a non-UIH frame carries a 2-octet length.
    pub fcs_ok: bool,
    /// Structural validity: single-octet address (EA=1) and a length field that
    /// is legal for the frame type (2-octet length only on UIH; commands carry no
    /// information field).
    pub valid: bool,
    /// Number of input octets consumed (frames have no flags to strip).
    pub consumed: usize,
}

impl Frame {
    pub fn dlci(&self) -> u8 {
        dlci_of(self.address)
    }
    pub fn cr(&self) -> bool {
        cr_of(self.address)
    }
    /// A frame the session state machines may act on.
    pub fn accepted(&self) -> bool {
        self.valid && self.fcs_ok
    }
}

fn push_header(out: &mut Vec<u8>, addr: u8, control: u8, len: usize) {
    out.push(addr);
    out.push(control);
    if len < 128 {
        out.push(((len as u8) << 1) | 1);
    } else {
        assert!(len <= MAX_INFO, "frame too long for 2-octet length field");
        // 15-bit little-endian value (len << 1): EA=0 on octet 0, octet 1 = len >> 7.
        out.push(((len & 0x7f) as u8) << 1);
        out.push((len >> 7) as u8);
    }
}

/// Encode a frame. UIH FCS covers Address + Control; command FCS covers
/// Address + Control + Length.
pub fn encode(addr: u8, control: u8, credit: Option<u8>, payload: &[u8]) -> Vec<u8> {
    let kind = Kind::from_ctrl(control);
    if kind == Kind::Uih {
        let mut out = Vec::with_capacity(payload.len() + 8);
        push_header(&mut out, addr, control, payload.len());
        let f = fcs(&out[..2]);
        if let Some(c) = credit {
            out.push(c);
        }
        out.extend_from_slice(payload);
        out.push(f);
        out
    } else {
        assert!(credit.is_none(), "credit byte is only valid on UIH frames");
        assert!(payload.is_empty(), "information field is only valid on UIH frames");
        let mut out = Vec::with_capacity(4);
        push_header(&mut out, addr, control, 0);
        let f = fcs(&out[..3]);
        out.push(f);
        out
    }
}

/// SABM with P=1 (initiator / open request).
pub fn sabm(dlci: u8, cr: bool) -> Vec<u8> {
    encode(address(cr, dlci), SABM | PF_BIT, None, &[])
}

/// UA with F=1, echoing the received address octet.
pub fn ua_reply(recv_addr: u8) -> Vec<u8> {
    encode(recv_addr, UA | PF_BIT, None, &[])
}

/// DM with F=1, echoing the received address octet.
pub fn dm_reply(recv_addr: u8) -> Vec<u8> {
    encode(recv_addr, DM | PF_BIT, None, &[])
}

/// DISC with P=1.
pub fn disc(dlci: u8, cr: bool) -> Vec<u8> {
    encode(address(cr, dlci), DISC | PF_BIT, None, &[])
}

/// UIH frame. `credit = Some(n)` sets P/F=1 and prepends the credit octet.
pub fn uih(dlci: u8, cr: bool, payload: &[u8], credit: Option<u8>) -> Vec<u8> {
    let ctrl = if credit.is_some() { UIH | PF_BIT } else { UIH };
    encode(address(cr, dlci), ctrl, credit, payload)
}

/// Multiplexer control command/response frame on DLCI 0.
///
/// `mo = (type << 2) | (cr_m << 1) | 1` (EA=1); body = `mo, LEN8(data.len()), data`.
/// `cr_addr` is the C/R bit used in the DLCI-0 address octet, `cr_m` the MCC C/R bit
/// (1 = command, 0 = response).
pub fn mcc(cr_addr: bool, cr_m: bool, mtype: u8, data: &[u8]) -> Vec<u8> {
    let addr = address(cr_addr, 0);
    let mo = ((mtype & 0x3f) << 2) | ((cr_m as u8) << 1) | 1;
    let mut body = Vec::with_capacity(data.len() + 2);
    body.push(mo);
    body.push(((data.len() as u8) << 1) | 1);
    body.extend_from_slice(data);
    encode(addr, UIH, None, &body)
}

/// Parse one frame from the front of `buf`. Returns `None` when incomplete.
pub fn parse_one(buf: &[u8]) -> Option<Frame> {
    if buf.len() < 3 {
        return None;
    }
    let addr = buf[0];
    let ctrl = buf[1];
    let l0 = buf[2];
    let (len, hlen, single) = if l0 & 1 != 0 {
        ((l0 >> 1) as usize, 3, true)
    } else {
        if buf.len() < 4 {
            return None;
        }
        // (l0 >> 1) | (l1 << 7): matches Linux/btstack/Wireshark.
        (((l0 >> 1) as usize) | ((buf[3] as usize) << 7), 4, false)
    };
    let kind = Kind::from_ctrl(ctrl);
    let has_credit = kind == Kind::Uih && (ctrl & PF_BIT) != 0;
    let extra = has_credit as usize;
    let total = hlen + extra + len + 1;
    if buf.len() < total {
        return None;
    }
    let credit = if has_credit { Some(buf[hlen]) } else { None };
    let payload = buf[hlen + extra..hlen + extra + len].to_vec();
    let length_ok = if kind == Kind::Uih { true } else { single && len == 0 };
    let fcs_ok = if kind == Kind::Uih {
        fcs(&buf[..2]) == buf[total - 1]
    } else if single {
        fcs(&buf[..3]) == buf[total - 1]
    } else {
        false
    };
    Some(Frame {
        address: addr,
        control: ctrl,
        kind,
        p_or_f: ctrl & PF_BIT != 0,
        credit,
        payload,
        fcs_ok,
        valid: (addr & 1 != 0) && length_ok,
        consumed: total,
    })
}

/// Parse all complete frames from `buf`, draining consumed octets.
pub fn parse_all(buf: &mut Vec<u8>) -> Vec<Frame> {
    let mut out = Vec::new();
    while let Some(f) = parse_one(buf) {
        buf.drain(..f.consumed);
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent expectations below were produced with the Linux kernel
    /// algorithm (`net/bluetooth/rfcomm/core.c`: `__fcs`, `__fcs2`, `__len16`),
    /// not with this crate's encoder.

    #[test]
    fn address_roundtrip() {
        assert_eq!(address(true, 0), 0x03);
        assert_eq!(address(false, 0), 0x01);
        assert_eq!(address(true, 2), 0x0b);
        assert_eq!(address(false, 6), 0x19);
        assert_eq!(dlci_of(0x1b), 6);
        assert!(cr_of(0x1b));
    }

    #[test]
    fn linux_kernel_command_vectors() {
        // SABM dlci 0 cr=1: 03 3f 01 1c (FCS over addr+ctrl+len)
        assert_eq!(sabm(0, true), vec![0x03, 0x3f, 0x01, 0x1c]);
        // SABM dlci 4 cr=1 (addr 0x13): 13 3f 01 96
        assert_eq!(sabm(4, true), vec![0x13, 0x3f, 0x01, 0x96]);
        // UA echoing 0x1b: 1b 73 01 18 ; UA echoing 0x03: 03 73 01 d7
        assert_eq!(ua_reply(0x1b), vec![0x1b, 0x73, 0x01, 0x18]);
        assert_eq!(ua_reply(0x03), vec![0x03, 0x73, 0x01, 0xd7]);
        assert_eq!(ua_reply(0x13), vec![0x13, 0x73, 0x01, 0x5d]);
        // DM 0x1b: 1b 1f 01 f9
        assert_eq!(dm_reply(0x1b), vec![0x1b, 0x1f, 0x01, 0xf9]);
        // DISC dlci 4 cr=1: 13 53 01 77
        assert_eq!(disc(4, true), vec![0x13, 0x53, 0x01, 0x77]);
        for v in [
            vec![0x03, 0x3f, 0x01, 0x1c],
            vec![0x1b, 0x73, 0x01, 0x18],
            vec![0x1b, 0x1f, 0x01, 0xf9],
            vec![0x13, 0x53, 0x01, 0x77],
        ] {
            let f = parse_one(&v).expect("frame");
            assert!(f.accepted(), "vector {v:02x?}");
            assert_eq!(f.consumed, 4);
        }
    }

    #[test]
    fn linux_kernel_uih_vectors_fcs_covers_address_and_control_only() {
        // Plain UIH dlci 6 cr=1, len 3 "ABC": 1b ef 07 41 42 43 8f
        assert_eq!(uih(6, true, b"ABC", None), vec![0x1b, 0xef, 0x07, 0x41, 0x42, 0x43, 0x8f]);
        // Credit UIH dlci 6 cr=1, len 0, credit 15: 1b ff 01 0f 93
        assert_eq!(uih(6, true, &[], Some(15)), vec![0x1b, 0xff, 0x01, 0x0f, 0x93]);
        // Credit UIH dlci 6 cr=0, credit 15: 19 ff 01 0f 49
        assert_eq!(uih(6, false, &[], Some(15)), vec![0x19, 0xff, 0x01, 0x0f, 0x49]);
        // MCC MSC command dlci0 cr=1: 03 ef 09 e3 05 0b 8d 70 (FCS over addr+ctrl)
        assert_eq!(mcc(true, true, 0x38, &[0x0b, 0x8d]), vec![0x03, 0xef, 0x09, 0xe3, 0x05, 0x0b, 0x8d, 0x70]);
        // A truncated FCS or one computed over header+length must be rejected.
        let mut good = uih(6, true, b"ABC", None);
        let f = parse_one(&good).unwrap();
        assert!(f.accepted());
        // Flipping a payload octet does not affect the UIH FCS (not covered).
        let mut payload_flip = good.clone();
        payload_flip[4] ^= 0xff;
        assert!(parse_one(&payload_flip).unwrap().accepted());
        // Flipping the FCS octet is detected.
        *good.last_mut().unwrap() ^= 0x01;
        let bad = parse_one(&good).unwrap();
        assert!(bad.valid && !bad.fcs_ok && !bad.accepted());
        // The 3-octet (command style) FCS for 1b ef 07 is 0xf2, not 0x8f.
        let wrong_scope = vec![0x1b, 0xef, 0x07, 0x41, 0x42, 0x43, 0xf2];
        assert!(!parse_one(&wrong_scope).unwrap().accepted());
    }

    #[test]
    fn command_fcs_covers_length_octet() {
        // Changing the length octet without recomputing FCS breaks a command frame.
        // A 4-byte buffer that claims a 1-byte information field is incomplete.
        let mut v = sabm(0, true);
        v[2] = 0x03; // len 1
        assert!(parse_one(&v).is_none());
        // With the extra octet present, the original FCS (computed over length 0x01)
        // no longer matches the length octet 0x03.
        let with_info = [0x03u8, 0x3f, 0x03, 0x41, 0x1c];
        let f = parse_one(&with_info).unwrap();
        assert!(!f.fcs_ok && !f.valid && !f.accepted());
        // UIH: the FCS covers only Address+Control, so the same FCS (0x8f for 1b ef)
        // is valid with another length octet when the boundary defined by the length
        // lines up with it: len 2, payload "AB".
        let u = [0x1b, 0xef, 0x05, 0x41, 0x42, 0x8f];
        let f = parse_one(&u).unwrap();
        assert!(f.fcs_ok && f.accepted());
        assert_eq!(f.payload, b"AB");
    }

    #[test]
    fn perl_test_vector_credit_uih() {
        // banma-er6-linuxplay/tests/test_rfcomm_parse.pl case 1:
        // 1b ff 01 0f 93  (dlci 6, len 0, credit 15)
        let mut v = vec![0x1b, 0xff, 0x01, 0x0f, 0x93];
        let f = parse_one(&v).expect("frame");
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.dlci(), 6);
        assert!(f.cr());
        assert!(f.p_or_f);
        assert_eq!(f.credit, Some(15));
        assert_eq!(f.payload.len(), 0);
        assert_eq!(f.consumed, 5);
        assert!(f.accepted());
        let parsed = parse_all(&mut v);
        assert_eq!(parsed.len(), 1);
        assert!(v.is_empty());
    }

    #[test]
    fn perl_test_vector_two_frames_no_misalignment() {
        // case 2: credit UIH(len 3, ABC) + SABM(dlci 0)
        let mut v: Vec<u8> = vec![
            0x1b, 0xff, 0x07, 0x0f, b'A', b'B', b'C', 0x93, 0x03, 0x3f, 0x01, 0x1c,
        ];
        let fs = parse_all(&mut v);
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0].kind, Kind::Uih);
        assert_eq!(fs[0].dlci(), 6);
        assert_eq!(fs[0].credit, Some(15));
        assert_eq!(fs[0].payload, b"ABC");
        assert!(fs[0].accepted());
        assert_eq!(fs[1].kind, Kind::Sabm);
        assert_eq!(fs[1].dlci(), 0);
        assert!(fs[1].accepted());
        assert!(v.is_empty());
    }

    #[test]
    fn perl_test_vector_plain_uih_placeholder_fcs_is_not_accepted() {
        // case 3 of the Perl test file: 03 ef 05 41 42 99 — its FCS octet was a
        // placeholder (neither the 2-octet 0x70 nor the 3-octet 0xf2). Parsing
        // must still recover the frame shape but mark the FCS invalid.
        let f = parse_one(&[0x03, 0xef, 0x05, 0x41, 0x42, 0x99]).expect("frame");
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.credit, None);
        assert_eq!(f.payload, b"AB");
        assert_eq!(f.consumed, 6);
        assert!(f.valid);
        assert!(!f.fcs_ok && !f.accepted());
    }

    #[test]
    fn incomplete_then_complete() {
        let full = uih(2, true, b"hello", None);
        for cut in 0..full.len() {
            assert!(parse_one(&full[..cut]).is_none(), "cut={cut}");
        }
        let f = parse_one(&full).unwrap();
        assert_eq!(f.payload, b"hello");
        assert!(f.accepted());
        assert_eq!(f.consumed, full.len());
    }

    #[test]
    fn two_octet_length_matches_linux_btstack_wireshark() {
        // len 128 -> l0 = 0x00, l1 = 0x01
        // len 200 -> l0 = 0x90, l1 = 0x01
        // len 300 -> l0 = 0x58, l1 = 0x02
        // len 666 -> l0 = 0x34, l1 = 0x05
        // len 0x7fff -> l0 = 0xfe, l1 = 0xff
        for (len, l0, l1) in [(128usize, 0x00u8, 0x01u8), (200, 0x90, 0x01), (300, 0x58, 0x02), (666, 0x34, 0x05), (0x7fff, 0xfe, 0xff)] {
            let payload = vec![0x5au8; len];
            // dlci 4 cr=0 -> addr 0x11
            let enc = uih(4, false, &payload, None);
            assert_eq!(&enc[..4], &[0x11, 0xef, l0, l1], "len {len}");
            assert_eq!(enc[len + 4], 0xbf, "FCS is over addr+ctrl only (len {len})");
            let f = parse_one(&enc).unwrap();
            assert_eq!(f.payload.len(), len);
            assert!(f.accepted());
            assert_eq!(f.consumed, enc.len());
        }
        // 127 stays single-octet: (127 << 1) | 1 = 0xff
        let enc = uih(4, false, &vec![1u8; 127], None);
        assert_eq!(enc[2], 0xff);
        // Decoding the old (wrong) EA-style bytes 0x90 0x03 would give 200 too,
        // but 0x58 0x05 decodes as 0x2c | (5 << 7) = 684, not 300.
        let wrong = [0x11u8, 0xef, 0x58, 0x05];
        let mut padded = wrong.to_vec();
        padded.extend(std::iter::repeat(0).take(684));
        padded.push(0xbf);
        let f = parse_one(&padded).unwrap();
        assert_eq!(f.payload.len(), 684);
    }

    #[test]
    fn two_octet_length_is_invalid_on_commands() {
        // A SABM with EA=0 length: structurally invalid and FCS cannot match.
        let v = vec![0x03u8, 0x3f, 0x00, 0x00, 0x00];
        let f = parse_one(&v).unwrap();
        assert!(!f.valid && !f.fcs_ok && !f.accepted());
        // Single-octet length with non-zero payload on a command is invalid too.
        let v = vec![0x03u8, 0x3f, 0x03, 0x41, 0x1c];
        let f = parse_one(&v).unwrap();
        assert!(!f.valid && !f.accepted());
        // Multi-octet address (EA=0) is not supported and marked invalid.
        let mut v = sabm(6, true);
        v[0] &= 0xfe;
        let f = parse_one(&v).unwrap();
        assert!(!f.valid && !f.accepted());
    }

    #[test]
    fn fcs_table_matches_linux_rfcomm_crc_table() {
        // Linux core.c rfcomm_crc_table[0..8] = 00 91 e3 72 07 96 e4 75
        assert_eq!(&FCS_TABLE[..8], &[0x00, 0x91, 0xe3, 0x72, 0x07, 0x96, 0xe4, 0x75]);
        assert_eq!(FCS_TABLE[0xff], 0xcf);
    }

    #[test]
    fn roundtrip_all_kinds() {
        let cases: Vec<Vec<u8>> = vec![
            sabm(0, true),
            sabm(4, true),
            ua_reply(0x03),
            ua_reply(0x13),
            dm_reply(0x1b),
            disc(4, true),
            uih(4, true, b"data", None),
            uih(4, true, b"", Some(1)),
            uih(6, true, b"ABC", Some(15)),
            mcc(true, true, 0x38, &[0x0b, 0x8d]),
            mcc(true, false, 0x20, &[0, 0xf0, 0, 0, 0x9a, 0x02, 0, 15]),
        ];
        for c in cases {
            let f = parse_one(&c).expect("parse");
            assert!(f.accepted(), "fcs/valid mismatch for {c:02x?}");
            assert_eq!(f.consumed, c.len());
        }
    }

    #[test]
    fn mcc_shape_matches_reference() {
        // mcc(1,1,0x38, [0x0b,0x8d]) : addr=0x03 (cr=1,dlci0), ctrl=0xef,
        // mo = (0x38<<2)|(1<<1)|1 = 0xe3, len8(2) = 0x05, md = 0b 8d
        let m = mcc(true, true, 0x38, &[0x0b, 0x8d]);
        assert_eq!(m, vec![0x03, 0xef, 0x09, 0xe3, 0x05, 0x0b, 0x8d, 0x70]);
        let f = parse_one(&m).unwrap();
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.dlci(), 0);
        assert!(f.accepted());
        let mo = f.payload[0];
        assert_eq!((mo >> 2) & 0x3f, 0x38);
        assert_eq!(mo & 2, 2);
        assert_eq!(f.payload[1] >> 1, 2);
        assert_eq!(&f.payload[2..4], &[0x0b, 0x8d]);
    }
}

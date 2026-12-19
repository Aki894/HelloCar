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
//! - Length: EA bit in bit0. One octet `(len<<1)|1` for len<128, otherwise
//!   `((len&0x7f)<<1)` then `((len>>7)<<1)|1`.
//! - Credit byte: present only for UIH with P/F=1 (credit-based flow control),
//!   not counted in Length.
//! - FCS: reversed CRC-8 (poly 0x07 reflected = 0xE0), init 0xFF, final xor 0xFF,
//!   computed over Address + Control + Length octets only (not information).

pub const PF_BIT: u8 = 0x10;

/// Control base values (P/F bit stripped).
pub const SABM: u8 = 0x2F;
pub const UA: u8 = 0x63;
pub const DM: u8 = 0x0F;
pub const DISC: u8 = 0x43;
pub const UIH: u8 = 0xEF;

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

/// CRC-8 FCS over the given header octets (address, control, length).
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
    /// FCS check result (true when header FCS matches the trailing octet).
    pub fcs_ok: bool,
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
}

fn push_header(out: &mut Vec<u8>, addr: u8, control: u8, len: usize) {
    out.push(addr);
    out.push(control);
    if len < 128 {
        out.push(((len as u8) << 1) | 1);
    } else {
        assert!(len < 16384, "frame too long for 2-octet length field");
        out.push(((len & 0x7f) as u8) << 1);
        out.push((((len >> 7) as u8) << 1) | 1);
    }
}

/// Encode a frame. FCS is computed over the header octets (address, control, length).
pub fn encode(addr: u8, control: u8, credit: Option<u8>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    push_header(&mut out, addr, control, payload.len());
    let f = fcs(&out);
    if let Some(c) = credit {
        out.push(c);
    }
    out.extend_from_slice(payload);
    out.push(f);
    out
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
    let (len, hlen) = if l0 & 1 != 0 {
        ((l0 >> 1) as usize, 3)
    } else {
        if buf.len() < 4 {
            return None;
        }
        let l1 = buf[3] as usize;
        (((l1 >> 1) << 7) | ((l0 >> 1) as usize), 4)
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
    let fcs_ok = fcs(&buf[..hlen]) == buf[total - 1];
    Some(Frame {
        address: addr,
        control: ctrl,
        kind,
        p_or_f: ctrl & PF_BIT != 0,
        credit,
        payload,
        fcs_ok,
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
    fn encode_known_shapes() {
        // UA reply: address echoed, control 0x73, length 0 -> 0x01, FCS.
        let ua = ua_reply(0x1b);
        assert_eq!(&ua[..3], &[0x1b, 0x73, 0x01]);
        assert_eq!(ua.len(), 4);
        assert_eq!(ua[3], fcs(&ua[..3]));

        // SABM mux: address 0x03 (cr=1, dlci=0), control 0x3f, length 0.
        let s = sabm(0, true);
        assert_eq!(&s[..3], &[0x03, 0x3f, 0x01]);

        // Credit UIH: control 0xff, length 0, credit 15.
        let c = uih(6, true, &[], Some(15));
        assert_eq!(&c[..4], &[0x1b, 0xff, 0x01, 0x0f]);
        assert_eq!(c.len(), 5);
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
        assert_eq!(fs[1].kind, Kind::Sabm);
        assert_eq!(fs[1].dlci(), 0);
        assert!(v.is_empty());
    }

    #[test]
    fn perl_test_vector_plain_uih_no_credit() {
        // case 3: plain UIH without P/F -> no credit byte, len 2 body AB
        let f = parse_one(&[0x03, 0xef, 0x05, 0x41, 0x42, 0x99]).expect("frame");
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.credit, None);
        assert_eq!(f.payload, b"AB");
        assert_eq!(f.consumed, 6);
    }

    #[test]
    fn incomplete_then_complete() {
        let full = uih(2, true, b"hello", None);
        for cut in 0..full.len() {
            assert!(parse_one(&full[..cut]).is_none(), "cut={cut}");
        }
        let f = parse_one(&full).unwrap();
        assert_eq!(f.payload, b"hello");
        assert!(f.fcs_ok);
        assert_eq!(f.consumed, full.len());
    }

    #[test]
    fn two_octet_length() {
        let payload = vec![0x5au8; 200];
        let enc = uih(4, false, &payload, None);
        // length 200 -> l0 = (200&0x7f)<<1 = 0x90, l1 = ((200>>7)<<1)|1 = 0x03
        assert_eq!(&enc[..4], &[0x11, 0xef, 0x90, 0x03]);
        let f = parse_one(&enc).unwrap();
        assert_eq!(f.payload.len(), 200);
        assert_eq!(f.payload, payload);
        assert!(f.fcs_ok);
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
            assert!(f.fcs_ok, "fcs mismatch for {c:02x?}");
            assert_eq!(f.consumed, c.len());
        }
    }

    #[test]
    fn mcc_shape_matches_reference() {
        // mcc(1,1,0x38, [0x0b,0x8d]) : addr=0x03 (cr=1,dlci0), ctrl=0xef,
        // mo = (0x38<<2)|(1<<1)|1 = 0xe3, len8(2) = 0x05, md = 0b 8d
        let m = mcc(true, true, 0x38, &[0x0b, 0x8d]);
        assert_eq!(m[0], 0x03);
        assert_eq!(m[1], 0xef);
        assert_eq!(m[2], ((2 + 2) << 1) | 1);
        assert_eq!(m[3], 0xe3);
        assert_eq!(m[4], 0x05);
        assert_eq!(&m[5..7], &[0x0b, 0x8d]);
        let f = parse_one(&m).unwrap();
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.dlci(), 0);
        // decode MCC
        let mo = f.payload[0];
        assert_eq!((mo >> 2) & 0x3f, 0x38);
        assert_eq!(mo & 2, 2);
        assert_eq!(f.payload[1] >> 1, 2);
        assert_eq!(&f.payload[2..4], &[0x0b, 0x8d]);
    }
}

//! RFCOMM session state machines (TS 07.10 multiplexing in user space).
//!
//! Two roles, mirroring the author's ER6 bridge (`linux-platform-er6.pl`):
//!
//! * [`ServerSession`] — inbound DLCI from the phone (phone is the RFCOMM
//!   initiator). Handles SABM/UA/DISC/DM, PN (DLC parameter negotiation),
//!   MSC, RPN/NSC/Test/FCon echoes, and delivers/accepts UIH data.
//!   Outbound data is sent in 120-byte UIH chunks without credit gating
//!   (as the Perl bridge does: the phone's initial PN k may be 0).
//!
//! * [`ClientSession`] — outbound: the car dials the phone's RFCOMM channel
//!   (DLCI = channel * 2). Startup: SABM(mux) -> PN command -> SABM(DLCI) ->
//!   MSC command. Outbound data is credit-gated (120-byte chunks), and each
//!   received data frame is acknowledged with a 1-credit UIH frame.
//!
//! Transport is abstracted: callers feed received L2CAP bytes via `feed()`
//! and write the returned frames to the L2CAP socket. No kernel RFCOMM needed.

use crate::ts0710::{self, Frame, Kind};

/// PN negotiation variants (from the Perl bridge's `@PN_VARIANTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PnVariant {
    pub name: &'static str,
    /// C/R bit of the DLCI-0 address octet on our PN response.
    pub a: bool,
    /// MCC C/R bit on our PN response (1 = command, 0 = response).
    pub m: bool,
    /// Include the peer's DLCI in the PN response (else 0).
    pub d: bool,
    /// Override MTU (0 = use the peer's MTU).
    pub mtu: u16,
}

pub const PN_VARIANTS: [PnVariant; 7] = [
    PnVariant { name: "A1M1D1", a: true, m: true, d: true, mtu: 0 },
    PnVariant { name: "A0M0D1", a: false, m: false, d: true, mtu: 0 },
    PnVariant { name: "A1M0D1", a: true, m: false, d: true, mtu: 0 },
    PnVariant { name: "A0M1D1", a: false, m: true, d: true, mtu: 0 },
    PnVariant { name: "A1M1D0", a: true, m: true, d: false, mtu: 0 },
    PnVariant { name: "A0M0D0", a: false, m: false, d: false, mtu: 0 },
    PnVariant { name: "A1M1D1M666", a: true, m: true, d: true, mtu: 666 },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Payload data for the peer application.
    Data(Vec<u8>),
    /// The data link (DLCI) became established.
    Established,
    /// Peer closed (DISC/DM).
    Closed,
}

/// Parsed multiplexer control message (UIH on DLCI 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mcc {
    pub mtype: u8,
    pub is_cmd: bool,
    pub data: Vec<u8>,
}

/// Decode an MCC payload (`mo, len8, data...`).
pub fn parse_mcc(body: &[u8]) -> Option<Mcc> {
    if body.len() < 2 {
        return None;
    }
    let mo = body[0];
    let mtype = (mo >> 2) & 0x3f;
    let is_cmd = mo & 0x02 != 0;
    let n = (body[1] >> 1) as usize;
    if body.len() < 2 + n {
        return None;
    }
    Some(Mcc {
        mtype,
        is_cmd,
        data: body[2..2 + n].to_vec(),
    })
}

/// PN payload fields (DLC parameter negotiation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pn {
    pub dlci: u8,
    pub flow: u8,
    pub ack: u8,
    pub mtu: u16,
    pub credits: u8,
}

pub fn parse_pn(md: &[u8]) -> Option<Pn> {
    if md.len() < 2 {
        return None;
    }
    Some(Pn {
        dlci: md[0],
        flow: md[1] & 0xf0,
        ack: if md.len() >= 4 { md[3] } else { 0 },
        mtu: if md.len() >= 6 {
            u16::from_le_bytes([md[4], md[5]])
        } else {
            666
        },
        credits: if md.len() >= 8 { md[7] } else { 0 },
    })
}

/// Encode a PN payload: `dlci, flow, 0, ack, mtu(le16), 0, credits`.
pub fn pn_payload(dlci: u8, flow: u8, ack: u8, mtu: u16, credits: u8) -> Vec<u8> {
    let mut v = vec![dlci, flow, 0, ack];
    v.extend_from_slice(&mtu.to_le_bytes());
    v.push(0);
    v.push(credits);
    v
}

fn flush_server(s: &mut ServerSession, out: &mut Vec<Vec<u8>>) {
    let Some(dlci) = s.dlci else { return };
    if !s.established {
        return;
    }
    while !s.pending_tx.is_empty() {
        let n = s.pending_tx.len().min(s.chunk);
        let part: Vec<u8> = s.pending_tx.drain(..n).collect();
        out.push(ts0710::uih(dlci, false, &part, None));
    }
}

/// Inbound RFCOMM session (phone initiates; we are the acceptor).
#[derive(Debug)]
pub struct ServerSession {
    rx: Vec<u8>,
    dlci: Option<u8>,
    established: bool,
    closed: bool,
    pending_tx: Vec<u8>,
    tx_credits: u32,
    flow_on: bool,
    mtu: u16,
    variant: PnVariant,
    chunk: usize,
}

impl Default for ServerSession {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerSession {
    pub fn new() -> Self {
        ServerSession {
            rx: Vec::new(),
            dlci: None,
            established: false,
            closed: false,
            pending_tx: Vec::new(),
            tx_credits: 0,
            flow_on: false,
            mtu: 666,
            variant: PN_VARIANTS[0],
            chunk: 120,
        }
    }

    pub fn set_variant(&mut self, v: PnVariant) {
        self.variant = v;
    }
    pub fn is_established(&self) -> bool {
        self.established
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn active_dlci(&self) -> Option<u8> {
        self.dlci
    }
    pub fn tx_credits(&self) -> u32 {
        self.tx_credits
    }

    /// Feed received L2CAP bytes. Returns frames to send and application events.
    pub fn feed(&mut self, bytes: &[u8]) -> (Vec<Vec<u8>>, Vec<Event>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        if self.closed {
            return (out, events);
        }
        self.rx.extend_from_slice(bytes);
        let frames = ts0710::parse_all(&mut self.rx);
        for f in frames {
            self.handle_frame(&f, &mut out, &mut events);
            if self.closed {
                break;
            }
            flush_server(self, &mut out);
        }
        (out, events)
    }

    fn handle_frame(&mut self, f: &Frame, out: &mut Vec<Vec<u8>>, events: &mut Vec<Event>) {
        let d = f.dlci();
        match f.kind {
            Kind::Sabm => {
                out.push(ts0710::ua_reply(f.address));
                if d != 0 {
                    if self.dlci.is_none() {
                        self.dlci = Some(d);
                    }
                    if self.dlci == Some(d) && !self.established {
                        self.established = true;
                        events.push(Event::Established);
                        // MSC command with encoded DLC address byte + 0x8d (DV/RTR).
                        out.push(ts0710::mcc(false, true, 0x38, &[f.address, 0x8d]));
                    }
                }
            }
            Kind::Dm => {
                if Some(d) == self.dlci && d != 0 {
                    self.closed = true;
                    events.push(Event::Closed);
                }
            }
            Kind::Ua => {}
            Kind::Disc => {
                out.push(ts0710::ua_reply(f.address));
                self.closed = true;
                events.push(Event::Closed);
            }
            Kind::Uih => {
                if d == 0 {
                    if let Some(mcc) = parse_mcc(&f.payload) {
                        self.handle_mcc(&mcc, out);
                    }
                } else if Some(d) == self.dlci && !f.payload.is_empty() {
                    events.push(Event::Data(f.payload.clone()));
                }
            }
            Kind::Other(_) => {}
        }
    }

    fn handle_mcc(&mut self, m: &Mcc, out: &mut Vec<Vec<u8>>) {
        match m.mtype {
            0x20 => {
                // PN
                if let Some(pn) = parse_pn(&m.data) {
                    if pn.dlci != 0 {
                        self.dlci = Some(pn.dlci);
                    }
                    if pn.mtu > 32 && pn.mtu < 1013 {
                        self.mtu = pn.mtu;
                    }
                    self.tx_credits = pn.credits as u32;
                    self.flow_on = pn.flow != 0;
                    if m.is_cmd {
                        let v = self.variant;
                        let dfield = if v.d { pn.dlci } else { 0 };
                        let rmtu = if v.mtu != 0 {
                            v.mtu
                        } else if pn.mtu != 0 {
                            pn.mtu
                        } else {
                            666
                        };
                        let payload = pn_payload(dfield, pn.flow, pn.ack, rmtu, 15);
                        out.push(ts0710::mcc(v.a, false, 0x20, &payload));
                    }
                }
            }
            0x38 => {
                // MSC: echo commands as responses.
                if m.is_cmd {
                    out.push(ts0710::mcc(self.variant.a, false, 0x38, &m.data));
                }
            }
            0x24 | 0x04 | 0x08 | 0xa0 | 0x60 => {
                // RPN / NSC / Test / FCon / FConOff
                if m.is_cmd {
                    out.push(ts0710::mcc(self.variant.a, false, m.mtype, &m.data));
                }
            }
            _ => {}
        }
    }

    /// Queue application data for the phone; returns frames to send (empty if
    /// the DLCI is not established yet — data stays buffered).
    pub fn send(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.pending_tx.extend_from_slice(data);
        let mut out = Vec::new();
        flush_server(self, &mut out);
        out
    }
}

fn flush_client(c: &mut ClientSession, out: &mut Vec<Vec<u8>>) {
    if !c.established {
        return;
    }
    while !c.pending_tx.is_empty() && c.tx_credits > 0 {
        let n = c.pending_tx.len().min(c.chunk);
        let part: Vec<u8> = c.pending_tx.drain(..n).collect();
        out.push(ts0710::uih(c.dlci, true, &part, None));
        c.tx_credits -= 1;
    }
}

/// Outbound RFCOMM session (car initiates to the phone).
#[derive(Debug)]
pub struct ClientSession {
    dlci: u8,
    rx: Vec<u8>,
    mux_ok: bool,
    dlc_ok: bool,
    established: bool,
    closed: bool,
    pending_tx: Vec<u8>,
    tx_credits: u32,
    chunk: usize,
}

impl ClientSession {
    /// `channel` is the phone's RFCOMM channel from SDP (1..=30).
    pub fn new(channel: u8) -> Self {
        ClientSession {
            dlci: (channel << 1) & 0x3f,
            rx: Vec::new(),
            mux_ok: false,
            dlc_ok: false,
            established: false,
            closed: false,
            pending_tx: Vec::new(),
            tx_credits: 0,
            chunk: 120,
        }
    }

    pub fn dlci(&self) -> u8 {
        self.dlci
    }
    pub fn is_established(&self) -> bool {
        self.established
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn tx_credits(&self) -> u32 {
        self.tx_credits
    }

    /// First frame: SABM on the multiplexer DLCI (C/R=1).
    pub fn startup(&self) -> Vec<Vec<u8>> {
        vec![ts0710::sabm(0, true)]
    }

    pub fn feed(&mut self, bytes: &[u8]) -> (Vec<Vec<u8>>, Vec<Event>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        if self.closed {
            return (out, events);
        }
        self.rx.extend_from_slice(bytes);
        let frames = ts0710::parse_all(&mut self.rx);
        for f in frames {
            self.handle_frame(&f, &mut out, &mut events);
            if self.closed {
                break;
            }
            flush_client(self, &mut out);
        }
        (out, events)
    }

    fn handle_frame(&mut self, f: &Frame, out: &mut Vec<Vec<u8>>, events: &mut Vec<Event>) {
        let d = f.dlci();
        match f.kind {
            Kind::Ua => {
                if d == 0 && !self.mux_ok {
                    self.mux_ok = true;
                    // PN command (we grant 15 credits), then DLC SABM.
                    let pn = pn_payload(self.dlci, 0xf0, 0, 666, 15);
                    out.push(ts0710::mcc(true, true, 0x20, &pn));
                    out.push(ts0710::sabm(self.dlci, true));
                } else if d == self.dlci && !self.dlc_ok {
                    self.dlc_ok = true;
                    self.established = true;
                    // MSC command: encoded DLC address byte + 0x8d.
                    let addr = ts0710::address(true, self.dlci);
                    out.push(ts0710::mcc(true, true, 0x38, &[addr, 0x8d]));
                    events.push(Event::Established);
                }
            }
            Kind::Sabm => {
                out.push(ts0710::ua_reply(f.address));
            }
            Kind::Dm => {
                if d == self.dlci {
                    self.closed = true;
                    events.push(Event::Closed);
                }
            }
            Kind::Disc => {
                out.push(ts0710::ua_reply(f.address));
                self.closed = true;
                events.push(Event::Closed);
            }
            Kind::Uih => {
                if d == 0 {
                    if let Some(mcc) = parse_mcc(&f.payload) {
                        self.handle_mcc(&mcc, out);
                    }
                } else if d == self.dlci {
                    if !f.payload.is_empty() {
                        events.push(Event::Data(f.payload.clone()));
                        // Credit replenishment: UIH P/F=1, len 0, credit 1.
                        out.push(ts0710::uih(self.dlci, true, &[], Some(1)));
                    } else if let Some(c) = f.credit {
                        self.tx_credits += c as u32;
                    }
                }
            }
            Kind::Other(_) => {}
        }
    }

    fn handle_mcc(&mut self, m: &Mcc, out: &mut Vec<Vec<u8>>) {
        match m.mtype {
            0x20 => {
                if let Some(pn) = parse_pn(&m.data) {
                    if m.is_cmd {
                        let payload = pn_payload(pn.dlci, pn.flow, pn.ack, pn.mtu, 15);
                        out.push(ts0710::mcc(true, false, 0x20, &payload));
                    } else {
                        self.tx_credits += pn.credits as u32;
                    }
                }
            }
            0x38 => {
                if m.is_cmd {
                    out.push(ts0710::mcc(true, false, 0x38, &m.data));
                }
            }
            0x24 | 0x04 | 0x08 | 0xa0 | 0x60 => {
                if m.is_cmd {
                    out.push(ts0710::mcc(true, false, m.mtype, &m.data));
                }
            }
            _ => {}
        }
    }

    /// Queue application data; frames are emitted only while credits remain.
    pub fn send(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.pending_tx.extend_from_slice(data);
        let mut out = Vec::new();
        flush_client(self, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcc_roundtrip() {
        let m = ts0710::mcc(true, true, 0x38, &[0x0b, 0x8d]);
        let f = ts0710::parse_one(&m).unwrap();
        let mcc = parse_mcc(&f.payload).unwrap();
        assert_eq!(mcc.mtype, 0x38);
        assert!(mcc.is_cmd);
        assert_eq!(mcc.data, vec![0x0b, 0x8d]);
    }

    #[test]
    fn pn_payload_layout() {
        let p = pn_payload(4, 0xf0, 0, 666, 15);
        assert_eq!(p.len(), 8);
        assert_eq!(p[0], 4);
        assert_eq!(p[1], 0xf0);
        assert_eq!(u16::from_le_bytes([p[4], p[5]]), 666);
        assert_eq!(p[7], 15);
        let pn = parse_pn(&p).unwrap();
        assert_eq!(pn.dlci, 4);
        assert_eq!(pn.mtu, 666);
        assert_eq!(pn.credits, 15);
    }

    /// End-to-end loopback: client (car) and server (phone role) handshake and
    /// exchange data through the two state machines.
    #[test]
    fn client_server_loopback() {
        let mut server = ServerSession::new(); // stands in for the phone's RFCOMM peer
        let mut client = ClientSession::new(2); // channel 2 -> dlci 4

        let mut s2c: Vec<Vec<u8>> = Vec::new(); // server -> client
        let mut c2s: Vec<Vec<u8>> = client.startup();

        let mut established = false;
        for _ in 0..12 {
            let mut next = Vec::new();
            for f in c2s.drain(..) {
                let (o, _ev) = server.feed(&f);
                next.extend(o);
            }
            s2c.extend(next);
            let mut next = Vec::new();
            for f in s2c.drain(..) {
                let (o, _ev) = client.feed(&f);
                next.extend(o);
            }
            c2s.extend(next);
            if client.is_established() && server.is_established() {
                established = true;
                break;
            }
            if c2s.is_empty() && s2c.is_empty() {
                break;
            }
        }
        assert!(established, "handshake did not complete: client_est={} server_est={} c2s={} s2c={}", client.is_established(), server.is_established(), c2s.len(), s2c.len());
        assert_eq!(server.active_dlci(), Some(4));
        assert_eq!(client.dlci(), 4);

        // client -> server data, credit-gated
        assert!(client.tx_credits() > 0);
        let out = client.send(b"hello hicar");
        assert_eq!(out.len(), 1);
        let (o, ev) = server.feed(&out[0]);
        assert!(o.is_empty());
        assert_eq!(ev, vec![Event::Data(b"hello hicar".to_vec())]);

        // server -> client data (not credit gated)
        let out = server.send(b"world");
        assert_eq!(out.len(), 1);
        let (o, ev) = client.feed(&out[0]);
        assert_eq!(ev, vec![Event::Data(b"world".to_vec())]);
        // client replies with a credit replenish frame (UIH credit=1)
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.dlci(), 4);
        assert_eq!(f.credit, Some(1));
        assert!(f.payload.is_empty());
    }

    #[test]
    fn client_tx_waits_for_credit() {
        let mut client = ClientSession::new(1); // dlci 2
        // Force established state by walking the handshake frames manually.
        // UA for mux -> PN + SABM(dlci)
        let ua_mux = ts0710::ua_reply(0x03);
        let (o, _) = client.feed(&ua_mux);
        assert_eq!(o.len(), 2);
        let ua_dlc = ts0710::ua_reply(0x0b);
        let (o, _) = client.feed(&ua_dlc);
        assert_eq!(o.len(), 1); // MSC cmd
        assert!(client.is_established());
        assert_eq!(client.tx_credits(), 0);
        // No credits: send() yields nothing.
        assert!(client.send(b"abc").is_empty());
        // PN response from the peer granting 2 credits: pending "abc" flushes
        // immediately using one credit.
        let pn_rsp = ts0710::mcc(true, false, 0x20, &pn_payload(2, 0xf0, 0, 666, 2));
        let (o, _) = client.feed(&pn_rsp);
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().payload, b"abc");
        assert_eq!(client.tx_credits(), 1);
        // The last credit sends one more chunk; then sending blocks again.
        let out = client.send(b"def");
        assert_eq!(out.len(), 1);
        assert_eq!(client.tx_credits(), 0);
        assert!(client.send(b"ghi").is_empty());
    }

    #[test]
    fn server_answers_pn_and_msc() {
        let mut server = ServerSession::new();
        // Phone sends PN command for dlci 4 with k=0, mtu 666.
        let pn_cmd = ts0710::mcc(false, true, 0x20, &pn_payload(4, 0xf0, 0, 666, 0));
        let (o, _) = server.feed(&pn_cmd);
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        let m = parse_mcc(&f.payload).unwrap();
        assert_eq!(m.mtype, 0x20);
        assert!(!m.is_cmd); // response
        let pn = parse_pn(&m.data).unwrap();
        assert_eq!(pn.dlci, 4);
        assert_eq!(pn.credits, 15);
        assert_eq!(server.active_dlci(), Some(4));

        // Phone sends SABM on dlci 4 -> UA + MSC command, Established.
        let sabm = ts0710::sabm(4, true);
        let (o, ev) = server.feed(&sabm);
        assert_eq!(ev, vec![Event::Established]);
        assert_eq!(o.len(), 2);
        let ua = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(ua.kind, Kind::Ua);
        let msc = ts0710::parse_one(&o[1]).unwrap();
        let mm = parse_mcc(&msc.payload).unwrap();
        assert_eq!(mm.mtype, 0x38);
        assert!(mm.is_cmd);
        assert_eq!(mm.data, vec![0x13, 0x8d]); // addr(4, cr=1)=0x13 + 0x8d

        // Phone sends MSC command -> server echoes as response.
        let msc_cmd = ts0710::mcc(false, true, 0x38, &[0x13, 0x8d]);
        let (o, _) = server.feed(&msc_cmd);
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        let m = parse_mcc(&f.payload).unwrap();
        assert_eq!(m.mtype, 0x38);
        assert!(!m.is_cmd);
        assert_eq!(m.data, vec![0x13, 0x8d]);
    }

    #[test]
    fn server_chunks_outbound_and_buffers_until_established() {
        let mut server = ServerSession::new();
        // Before establishment, send buffers data and emits nothing.
        assert!(server.send(b"early").is_empty());
        // PN cmd sets dlci; SABM establishes and flushes pending data.
        let pn_cmd = ts0710::mcc(false, true, 0x20, &pn_payload(4, 0xf0, 0, 666, 0));
        let _ = server.feed(&pn_cmd);
        let (o, ev) = server.feed(&ts0710::sabm(4, true));
        assert_eq!(ev, vec![Event::Established]);
        // o = UA + MSC cmd + flushed UIH("early")
        assert_eq!(o.len(), 3);
        let uih = ts0710::parse_one(&o[2]).unwrap();
        assert_eq!(uih.kind, Kind::Uih);
        assert_eq!(uih.dlci(), 4);
        assert!(!uih.cr());
        assert_eq!(uih.payload, b"early");

        // Large payload chunks into 120-byte UIH frames.
        let big = vec![0x42u8; 250];
        let out = server.send(&big);
        assert_eq!(out.len(), 3);
        let sizes: Vec<usize> = out
            .iter()
            .map(|b| ts0710::parse_one(b).unwrap().payload.len())
            .collect();
        assert_eq!(sizes, vec![120, 120, 10]);
    }

    #[test]
    fn client_replies_ua_to_sabm_and_ua_to_disc() {
        let mut client = ClientSession::new(1);
        let (o, _) = client.feed(&ts0710::sabm(2, true));
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().kind, Kind::Ua);
        let (o, ev) = client.feed(&ts0710::disc(2, true));
        assert_eq!(o.len(), 1);
        assert_eq!(ev, vec![Event::Closed]);
        assert!(client.is_closed());
    }
}

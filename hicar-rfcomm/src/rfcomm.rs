//! RFCOMM session state machines (TS 07.10 multiplexing in user space).
//!
//! Two roles, mirroring the author's ER6 bridge (`linux-platform-er6.pl`):
//!
//! * [`ServerSession`] — inbound multiplexer (the phone is the RFCOMM
//!   initiator, we are the responder). One L2CAP PSM 3 connection carries a
//!   *multiplexer*: DLCI 0 plus any number of data link connections (DLCs),
//!   each identified by its DLCI (`server_channel << 1 | 1` for DLCs opened by
//!   the initiator). Handles SABM/UA/DISC/DM, PN (DLC parameter negotiation),
//!   MSC, RPN/NSC/Test/FCon echoes, and delivers/accepts UIH data per DLC.
//!   Outbound data is credit-gated per DLC and capped by the MTU negotiated in
//!   the peer's PN (initial credits = PN credits; a PN with 0 credits blocks TX
//!   until the peer grants credits with a UIH P/F frame, as TS 07.10 requires).
//!   Incoming data frames consume the credits we granted in our PN response;
//!   when fewer than 5 remain and credit-based flow control was negotiated we
//!   grant 15 more.
//!
//! * [`ClientSession`] — outbound: the car dials the phone's RFCOMM channel
//!   (DLCI = channel * 2). Startup: SABM(mux) -> PN command -> SABM(DLCI) ->
//!   MSC command. Outbound data is credit-gated and capped by the MTU the
//!   peer returns in its PN response (<= 120-byte chunks), and each received
//!   data frame is acknowledged with a 1-credit UIH frame. Credits carried by
//!   a frame that also has a payload are applied as well.
//!
//! Every received frame must pass structural validation and the FCS check
//! (2-octet scope for UIH, 3-octet scope for commands, per `ts0710`); frames
//! that fail are dropped and counted.
//!
//! Transport is abstracted: callers feed received L2CAP bytes via `feed()`
//! and write the returned frames to the L2CAP socket. No kernel RFCOMM needed.

use crate::ts0710::{self, Frame, Kind};
use std::collections::BTreeMap;

/// Initial credits granted to the peer in a PN response and on replenishment.
pub const GRANTED_CREDITS: u8 = 15;
/// Replenish when fewer than this many receive credits remain.
const RX_REPLENISH_BELOW: u8 = 5;
const CHUNK: usize = 120;
/// Drop the receive buffer if a malformed peer stops frame parsing.
const RX_LIMIT: usize = 65536;

/// Thin wrapper so tests and session code share one MCC construction path.
fn mcc_frame(cr_addr: bool, is_cmd: bool, mtype: u8, data: &[u8]) -> Vec<u8> {
    ts0710::mcc(cr_addr, is_cmd, mtype, data)
}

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
    /// Payload data for the peer application on `dlci`.
    Data { dlci: u8, data: Vec<u8> },
    /// The data link `dlci` became established.
    Established { dlci: u8 },
    /// Peer closed `dlci` (or the multiplexer when `dlci == 0`).
    Closed { dlci: u8 },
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

// ---------------------------------------------------------------------------
// Server (acceptor / responder) session with multiple DLCs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Dlc {
    established: bool,
    mtu: u16,
    tx_credits: u32,
    flow_on: bool,
    pending_tx: Vec<u8>,
    rx_credits_left: u8,
    /// True when the peer's PN requested/confirmed credit-based flow control
    /// (convergence layer CBFC). In basic TS 07.10 mode data is not gated by
    /// credits and no credit bytes are exchanged.
    credit_mode: bool,
}

impl Dlc {
    fn new() -> Self {
        Dlc { established: false, mtu: 666, tx_credits: 0, flow_on: false, pending_tx: Vec::new(), rx_credits_left: 0, credit_mode: false }
    }
}

/// Maximum number of trace lines retained for `take_trace()`.
const TRACE_LIMIT: usize = 512;

fn push_trace(s: &mut ServerSession, line: String) {
    if s.trace.len() >= TRACE_LIMIT {
        s.trace.drain(..TRACE_LIMIT / 2);
    }
    s.trace.push(line);
}

fn flush_server(s: &mut ServerSession, out: &mut Vec<Vec<u8>>) {
    let cap = s.chunk;
    let mut notes: Vec<String> = Vec::new();
    for (dlci, dlc) in s.dlcs.iter_mut() {
        if !dlc.established {
            continue;
        }
        // TS 07.10 credit-based flow control: one frame per credit, and no
        // frame larger than the MTU negotiated in the peer's PN. In basic
        // TS 07.10 mode (no CBFC convergence layer) send without credits.
        let chunk = cap.min(dlc.mtu.max(1) as usize);
        while !dlc.pending_tx.is_empty() && (!dlc.credit_mode || dlc.tx_credits > 0) {
            let n = dlc.pending_tx.len().min(chunk);
            let part: Vec<u8> = dlc.pending_tx.drain(..n).collect();
            if dlc.credit_mode {
                dlc.tx_credits -= 1;
            }
            notes.push(format!(
                "tx UIH dlci={} len={} credit=none credit_mode={} tx_credits_left={} pending_left={}",
                dlci, n, dlc.credit_mode, dlc.tx_credits, dlc.pending_tx.len()
            ));
            out.push(ts0710::uih(*dlci, false, &part, None));
        }
    }
    for n in notes {
        push_trace(s, n);
    }
}

/// Inbound RFCOMM multiplexer (phone initiates; we are the acceptor).
#[derive(Debug)]
pub struct ServerSession {
    rx: Vec<u8>,
    dlcs: BTreeMap<u8, Dlc>,
    closed: bool,
    variant: PnVariant,
    chunk: usize,
    bad_frames: u64,
    trace: Vec<String>,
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
            dlcs: BTreeMap::new(),
            closed: false,
            variant: PN_VARIANTS[0],
            chunk: CHUNK,
            bad_frames: 0,
            trace: Vec::new(),
        }
    }

    /// Drain concise, payload-free frame/credit trace lines for diagnostics.
    pub fn take_trace(&mut self) -> Vec<String> {
        std::mem::take(&mut self.trace)
    }

    pub fn set_variant(&mut self, v: PnVariant) {
        self.variant = v;
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    /// Frames dropped because of a bad FCS or invalid structure.
    pub fn bad_frames(&self) -> u64 {
        self.bad_frames
    }
    pub fn is_established(&self, dlci: u8) -> bool {
        self.dlcs.get(&dlci).is_some_and(|d| d.established)
    }
    pub fn active_dlcis(&self) -> Vec<u8> {
        self.dlcs.iter().filter(|(_, d)| d.established).map(|(k, _)| *k).collect()
    }
    pub fn tx_credits(&self, dlci: u8) -> Option<u32> {
        self.dlcs.get(&dlci).map(|d| d.tx_credits)
    }
    pub fn rx_credits_left(&self, dlci: u8) -> Option<u8> {
        self.dlcs.get(&dlci).map(|d| d.rx_credits_left)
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
        if self.rx.len() > RX_LIMIT {
            // Unterminated garbage: drop it rather than growing without bound.
            self.rx.clear();
            self.bad_frames += 1;
        }
        for f in frames {
            push_trace(
                self,
                format!(
                    "rx {:?} dlci={} cr={} pf={} len={} credit={:?} accepted={}",
                    f.kind, f.dlci(), f.cr(), f.p_or_f, f.payload.len(), f.credit, f.accepted()
                ),
            );
            if !f.accepted() {
                self.bad_frames += 1;
                continue;
            }
            self.handle_frame(&f, &mut out, &mut events);
            flush_server(self, &mut out);
            if self.closed {
                break;
            }
        }
        (out, events)
    }

    fn handle_frame(&mut self, f: &Frame, out: &mut Vec<Vec<u8>>, events: &mut Vec<Event>) {
        let d = f.dlci();
        let mut notes: Vec<String> = Vec::new();
        match f.kind {
            Kind::Sabm => {
                out.push(ts0710::ua_reply(f.address));
                if d != 0 {
                    let fresh = match self.dlcs.get_mut(&d) {
                        Some(dlc) => {
                            let fresh = !dlc.established;
                            dlc.established = true;
                            fresh
                        }
                        None => {
                            let mut dlc = Dlc::new();
                            dlc.established = true;
                            self.dlcs.insert(d, dlc);
                            true
                        }
                    };
                    if fresh {
                        events.push(Event::Established { dlci: d });
                        // MSC command with encoded DLC address byte + 0x8d (DV/RTR).
                        out.push(mcc_frame(false, true, 0x38, &[f.address, 0x8d]));
                    }
                }
            }
            Kind::Dm => {
                if d == 0 {
                    self.closed = true;
                    events.push(Event::Closed { dlci: 0 });
                } else if self.dlcs.remove(&d).is_some() {
                    events.push(Event::Closed { dlci: d });
                }
            }
            Kind::Ua => {}
            Kind::Disc => {
                out.push(ts0710::ua_reply(f.address));
                if d == 0 {
                    self.closed = true;
                    events.push(Event::Closed { dlci: 0 });
                } else if self.dlcs.remove(&d).is_some() {
                    events.push(Event::Closed { dlci: d });
                }
            }
            Kind::Uih => {
                if d == 0 {
                    if let Some(mcc) = parse_mcc(&f.payload) {
                        self.handle_mcc(&mcc, out);
                    }
                } else if let Some(dlc) = self.dlcs.get_mut(&d) {
                    // A credit byte grants us transmit credits in CBFC mode.
                    if dlc.credit_mode {
                        if let Some(c) = f.credit {
                            dlc.tx_credits = dlc.tx_credits.saturating_add(c as u32);
                        }
                    }
                    if !f.payload.is_empty() && dlc.established {
                        if dlc.credit_mode && dlc.rx_credits_left > 0 {
                            dlc.rx_credits_left -= 1;
                        }
                        events.push(Event::Data { dlci: d, data: f.payload.clone() });
                        if dlc.credit_mode && dlc.flow_on && dlc.rx_credits_left < RX_REPLENISH_BELOW {
                            out.push(ts0710::uih(d, false, &[], Some(GRANTED_CREDITS)));
                            dlc.rx_credits_left = dlc.rx_credits_left.saturating_add(GRANTED_CREDITS);
                            notes.push(format!(
                                "tx credit dlci={} credit={} rx_credits_left={}",
                                d, GRANTED_CREDITS, dlc.rx_credits_left
                            ));
                        }
                    }
                }
            }
            Kind::Other(_) => {}
        }
        for n in notes {
            push_trace(self, n);
        }
    }

    fn handle_mcc(&mut self, m: &Mcc, out: &mut Vec<Vec<u8>>) {
        let mut notes: Vec<String> = Vec::new();
        match m.mtype {
            0x20 => {
                // PN
                if let Some(pn) = parse_pn(&m.data) {
                    let d = pn.dlci;
                    if d != 0 {
                        let v = self.variant;
                        let credit_mode = matches!(pn.flow, 0xf0 | 0xe0);
                        let note;
                        {
                            let dlc = self.dlcs.entry(d).or_insert_with(Dlc::new);
                            if pn.mtu > 32 && pn.mtu < 1013 {
                                dlc.mtu = pn.mtu;
                            }
                            if m.is_cmd {
                                dlc.credit_mode = credit_mode;
                                dlc.tx_credits = if credit_mode { pn.credits as u32 } else { 0 };
                            } else if dlc.credit_mode {
                                // A PN response grants additional transmit credits.
                                dlc.tx_credits = dlc.tx_credits.saturating_add(pn.credits as u32);
                            }
                            dlc.flow_on = credit_mode;
                            note = format!(
                                "pn {} dlci={} cl=0x{:02x} mtu={} k={} credit_mode={} tx_credits={}",
                                if m.is_cmd { "cmd" } else { "rsp" }, d, pn.flow, pn.mtu, pn.credits,
                                dlc.credit_mode, dlc.tx_credits
                            );
                            if m.is_cmd {
                                let dfield = if v.d { pn.dlci } else { 0 };
                                let rmtu = if v.mtu != 0 {
                                    v.mtu
                                } else if pn.mtu != 0 {
                                    pn.mtu
                                } else {
                                    666
                                };
                                // TS 07.10 §5.5.3: a responder answers CBFC_I (15)
                                // with CBFC_R (14) and anything else with 0. Android
                                // only enables credit flow control when the PN
                                // response carries CBFC_R (0xE0); echoing 0xF0 made
                                // it fall back to basic TS 07.10 (no credit renewal).
                                let rcl = if credit_mode { 0xe0 } else { 0x00 };
                                let rk = if credit_mode { GRANTED_CREDITS } else { 0 };
                                let payload = pn_payload(dfield, rcl, pn.ack, rmtu, rk);
                                out.push(mcc_frame(v.a, false, 0x20, &payload));
                                dlc.rx_credits_left = rk;
                                notes.push(format!("{} => rsp cl=0x{:02x} mtu={} k={}", note, rcl, rmtu, rk));
                            } else {
                                notes.push(note);
                            }
                        }
                    }
                }
            }
            0x38 => {
                // MSC: echo commands as responses.
                if m.is_cmd {
                    out.push(mcc_frame(self.variant.a, false, 0x38, &m.data));
                }
            }
            0x24 | 0x04 | 0x08 | 0xa0 | 0x60 => {
                // RPN / NSC / Test / FCon / FConOff
                if m.is_cmd {
                    out.push(mcc_frame(self.variant.a, false, m.mtype, &m.data));
                }
            }
            _ => {}
        }
        for n in notes {
            push_trace(self, n);
        }
    }

    /// Close one DLC from our side: drop its state and return the DISC frame
    /// to send (responder command: C/R=0, P=1).
    pub fn close_dlc(&mut self, dlci: u8) -> Vec<Vec<u8>> {
        self.dlcs.remove(&dlci);
        vec![ts0710::disc(dlci, false)]
    }

    /// Queue application data for `dlci`; returns frames to send (empty while
    /// that DLCI is not established yet — data stays buffered per DLCI).
    pub fn send(&mut self, dlci: u8, data: &[u8]) -> Vec<Vec<u8>> {
        let mut note = None;
        if let Some(dlc) = self.dlcs.get_mut(&dlci) {
            dlc.pending_tx.extend_from_slice(data);
            note = Some(format!(
                "queue dlci={} bytes={} pending={} established={} credit_mode={} tx_credits={}",
                dlci, data.len(), dlc.pending_tx.len(), dlc.established, dlc.credit_mode, dlc.tx_credits
            ));
        }
        if let Some(n) = note {
            push_trace(self, n);
        }
        let mut out = Vec::new();
        flush_server(self, &mut out);
        out
    }
}

// ---------------------------------------------------------------------------
// Client (initiator) session
// ---------------------------------------------------------------------------

fn flush_client(c: &mut ClientSession, out: &mut Vec<Vec<u8>>) {
    if !c.established {
        return;
    }
    let chunk = c.chunk.min(c.peer_mtu.max(1) as usize);
    while !c.pending_tx.is_empty() && c.tx_credits > 0 {
        let n = c.pending_tx.len().min(chunk);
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
    peer_mtu: u16,
    bad_frames: u64,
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
            chunk: CHUNK,
            peer_mtu: 666,
            bad_frames: 0,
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
    pub fn bad_frames(&self) -> u64 {
        self.bad_frames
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
        if self.rx.len() > RX_LIMIT {
            self.rx.clear();
            self.bad_frames += 1;
        }
        for f in frames {
            if !f.accepted() {
                self.bad_frames += 1;
                continue;
            }
            self.handle_frame(&f, &mut out, &mut events);
            flush_client(self, &mut out);
            if self.closed {
                break;
            }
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
                    let pn = pn_payload(self.dlci, 0xf0, 0, 666, GRANTED_CREDITS);
                    out.push(mcc_frame(true, true, 0x20, &pn));
                    out.push(ts0710::sabm(self.dlci, true));
                } else if d == self.dlci && !self.dlc_ok {
                    self.dlc_ok = true;
                    self.established = true;
                    // MSC command: encoded DLC address byte + 0x8d.
                    let addr = ts0710::address(true, self.dlci);
                    out.push(mcc_frame(true, true, 0x38, &[addr, 0x8d]));
                    events.push(Event::Established { dlci: self.dlci });
                }
            }
            Kind::Sabm => {
                out.push(ts0710::ua_reply(f.address));
            }
            Kind::Dm => {
                if d == self.dlci || d == 0 {
                    self.closed = true;
                    events.push(Event::Closed { dlci: d });
                }
            }
            Kind::Disc => {
                out.push(ts0710::ua_reply(f.address));
                self.closed = true;
                events.push(Event::Closed { dlci: d });
            }
            Kind::Uih => {
                if d == 0 {
                    if let Some(mcc) = parse_mcc(&f.payload) {
                        self.handle_mcc(&mcc, out);
                    }
                } else if d == self.dlci {
                    // Credits apply whether or not this frame also carries data.
                    if let Some(c) = f.credit {
                        self.tx_credits = self.tx_credits.saturating_add(c as u32);
                    }
                    if !f.payload.is_empty() {
                        events.push(Event::Data { dlci: d, data: f.payload.clone() });
                        // Credit replenishment: UIH P/F=1, len 0, credit 1.
                        out.push(ts0710::uih(self.dlci, true, &[], Some(1)));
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
                        let credit_mode = matches!(pn.flow, 0xf0 | 0xe0);
                        let rcl = if credit_mode { 0xe0 } else { 0x00 };
                        let rk = if credit_mode { GRANTED_CREDITS } else { 0 };
                        let payload = pn_payload(pn.dlci, rcl, pn.ack, pn.mtu, rk);
                        out.push(mcc_frame(true, false, 0x20, &payload));
                    } else {
                        if pn.mtu > 0 && pn.mtu <= 1013 {
                            self.peer_mtu = pn.mtu;
                        }
                        self.tx_credits = self.tx_credits.saturating_add(pn.credits as u32);
                    }
                }
            }
            0x38 => {
                if m.is_cmd {
                    out.push(mcc_frame(true, false, 0x38, &m.data));
                }
            }
            0x24 | 0x04 | 0x08 | 0xa0 | 0x60 => {
                if m.is_cmd {
                    out.push(mcc_frame(true, false, m.mtype, &m.data));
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

    fn phone_pn(dlci: u8, flow: u8, credits: u8) -> Vec<u8> {
        phone_pn_mtu(dlci, flow, credits, 666)
    }

    fn phone_pn_mtu(dlci: u8, flow: u8, credits: u8, mtu: u16) -> Vec<u8> {
        mcc_frame(false, true, 0x20, &pn_payload(dlci, flow, 0, mtu, credits))
    }

    fn established_client(channel: u8) -> ClientSession {
        let mut client = ClientSession::new(channel);
        let ua_mux = ts0710::ua_reply(0x03);
        let (_, _) = client.feed(&ua_mux);
        let ua_dlc = ts0710::ua_reply(ts0710::address(true, client.dlci()));
        let (_, ev) = client.feed(&ua_dlc);
        assert_eq!(ev, vec![Event::Established { dlci: client.dlci() }]);
        client
    }

    fn established_server(channel: u8) -> (ServerSession, u8) {
        let mut server = ServerSession::new();
        let dlci = (channel << 1) | 1; // DLC opened by the initiator (phone)
        let _ = server.feed(&phone_pn(dlci, 0xf0, GRANTED_CREDITS));
        let (_, ev) = server.feed(&ts0710::sabm(dlci, true));
        assert_eq!(ev, vec![Event::Established { dlci }]);
        (server, dlci)
    }

    #[test]
    fn mcc_roundtrip() {
        let m = mcc_frame(true, true, 0x38, &[0x0b, 0x8d]);
        let f = ts0710::parse_one(&m).unwrap();
        assert!(f.accepted());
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

        let mut s2c: Vec<Vec<u8>> = Vec::new();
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
            if client.is_established() && server.is_established(4) {
                established = true;
                break;
            }
            if c2s.is_empty() && s2c.is_empty() {
                break;
            }
        }
        assert!(established, "handshake did not complete: client_est={} server_dlcis={:?}", client.is_established(), server.active_dlcis());
        assert_eq!(server.active_dlcis(), vec![4]);
        assert_eq!(client.dlci(), 4);

        // client -> server data, credit-gated (PN response from the server granted 15)
        assert!(client.tx_credits() > 0);
        let out = client.send(b"hello hicar");
        assert_eq!(out.len(), 1);
        let (o, ev) = server.feed(&out[0]);
        assert!(o.is_empty());
        assert_eq!(ev, vec![Event::Data { dlci: 4, data: b"hello hicar".to_vec() }]);

        // server -> client data (not credit gated)
        let out = server.send(4, b"world");
        assert_eq!(out.len(), 1);
        let (o, ev) = client.feed(&out[0]);
        assert_eq!(ev, vec![Event::Data { dlci: 4, data: b"world".to_vec() }]);
        // client replies with a credit replenish frame (UIH credit=1)
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert!(f.accepted());
        assert_eq!(f.kind, Kind::Uih);
        assert_eq!(f.dlci(), 4);
        assert_eq!(f.credit, Some(1));
        assert!(f.payload.is_empty());
    }

    #[test]
    fn client_tx_waits_for_credit() {
        let mut client = ClientSession::new(1); // dlci 2
        let ua_mux = ts0710::ua_reply(0x03);
        let (o, _) = client.feed(&ua_mux);
        assert_eq!(o.len(), 2);
        let ua_dlc = ts0710::ua_reply(ts0710::address(true, 2));
        let (o, ev) = client.feed(&ua_dlc);
        assert_eq!(o.len(), 1); // MSC cmd
        assert_eq!(ev, vec![Event::Established { dlci: 2 }]);
        assert!(client.is_established());
        assert_eq!(client.tx_credits(), 0);
        assert!(client.send(b"abc").is_empty());
        let pn_rsp = mcc_frame(true, false, 0x20, &pn_payload(2, 0xf0, 0, 666, 2));
        let (o, _) = client.feed(&pn_rsp);
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert!(f.accepted());
        assert_eq!(f.payload, b"abc");
        assert_eq!(client.tx_credits(), 1);
        let out = client.send(b"def");
        assert_eq!(out.len(), 1);
        assert_eq!(client.tx_credits(), 0);
        assert!(client.send(b"ghi").is_empty());
    }

    #[test]
    fn client_credit_on_data_frame_is_applied() {
        // P0-1: a UIH frame with both payload and a credit byte must update
        // the transmit credit balance and still deliver the payload.
        let mut client = established_client(1); // dlci 2
        assert_eq!(client.tx_credits(), 0);
        let frame = ts0710::uih(2, true, b"DATA", Some(3));
        let f = ts0710::parse_one(&frame).unwrap();
        assert_eq!(f.credit, Some(3));
        assert_eq!(f.payload, b"DATA");
        let (o, ev) = client.feed(&frame);
        assert_eq!(ev, vec![Event::Data { dlci: 2, data: b"DATA".to_vec() }]);
        assert_eq!(client.tx_credits(), 3);
        // The 1-credit replenish for the received data frame is still emitted.
        assert_eq!(o.len(), 1);
        let r = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(r.credit, Some(1));
        assert!(r.payload.is_empty());
        // Credits are now usable.
        let out = client.send(&[7u8; 300]); // 120 + 120 + 60 = 3 frames
        assert_eq!(out.len(), 3);
        for f in &out {
            assert!(ts0710::parse_one(f).unwrap().accepted());
        }
        assert_eq!(client.tx_credits(), 0);
        assert!(client.send(b"more").is_empty());
    }

    #[test]
    fn server_answers_pn_and_msc() {
        let mut server = ServerSession::new();
        // Phone sends PN command for dlci 4 with k=0, mtu 666.
        let pn_cmd = phone_pn(4, 0xf0, GRANTED_CREDITS);
        let (o, _) = server.feed(&pn_cmd);
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert!(f.accepted());
        let m = parse_mcc(&f.payload).unwrap();
        assert_eq!(m.mtype, 0x20);
        assert!(!m.is_cmd); // response
        let pn = parse_pn(&m.data).unwrap();
        assert_eq!(pn.dlci, 4);
        assert_eq!(pn.credits, 15);
        // TS 07.10 §5.5.3 / AOSP PORT_ParNegCnf: the responder must answer
        // CBFC_I (0xF0) with CBFC_R (0xE0); echoing 0xF0 drops Android to
        // basic TS 07.10 and silently kills credit renewal.
        assert_eq!(pn.flow, 0xe0);
        assert!(!server.is_established(4));

        // Phone sends SABM on dlci 4 -> UA + MSC command, Established.
        let sabm = ts0710::sabm(4, true);
        let (o, ev) = server.feed(&sabm);
        assert_eq!(ev, vec![Event::Established { dlci: 4 }]);
        assert_eq!(o.len(), 2);
        let ua = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(ua.kind, Kind::Ua);
        assert!(ua.accepted());
        let msc = ts0710::parse_one(&o[1]).unwrap();
        assert!(msc.accepted());
        let mm = parse_mcc(&msc.payload).unwrap();
        assert_eq!(mm.mtype, 0x38);
        assert!(mm.is_cmd);
        assert_eq!(mm.data, vec![0x13, 0x8d]); // addr(4, cr=1)=0x13 + 0x8d

        // Phone sends MSC command -> server echoes as response.
        let msc_cmd = mcc_frame(false, true, 0x38, &[0x13, 0x8d]);
        let (o, _) = server.feed(&msc_cmd);
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert!(f.accepted());
        let m = parse_mcc(&f.payload).unwrap();
        assert_eq!(m.mtype, 0x38);
        assert!(!m.is_cmd);
        assert_eq!(m.data, vec![0x13, 0x8d]);
    }

    #[test]
    fn server_chunks_outbound_and_buffers_until_established() {
        let mut server = ServerSession::new();
        // Before any PN/SABM, send to an unknown dlci emits nothing.
        assert!(server.send(4, b"early").is_empty());
        // PN cmd creates the DLC (not established yet): send buffers.
        let pn_cmd = phone_pn(4, 0xf0, GRANTED_CREDITS);
        let _ = server.feed(&pn_cmd);
        assert!(server.send(4, b"early").is_empty());
        let (o, ev) = server.feed(&ts0710::sabm(4, true));
        assert_eq!(ev, vec![Event::Established { dlci: 4 }]);
        // o = UA + MSC cmd + flushed UIH("early")
        assert_eq!(o.len(), 3);
        let uih = ts0710::parse_one(&o[2]).unwrap();
        assert!(uih.accepted());
        assert_eq!(uih.kind, Kind::Uih);
        assert_eq!(uih.dlci(), 4);
        assert!(!uih.cr());
        assert_eq!(uih.payload, b"early");

        // Large payload chunks into 120-byte UIH frames.
        let big = vec![0x42u8; 250];
        let out = server.send(4, &big);
        assert_eq!(out.len(), 3);
        let sizes: Vec<usize> = out
            .iter()
            .map(|b| {
                let f = ts0710::parse_one(b).unwrap();
                assert!(f.accepted());
                f.payload.len()
            })
            .collect();
        assert_eq!(sizes, vec![120, 120, 10]);
    }

    #[test]
    fn server_ts710_pn_answers_zero_convergence_and_does_not_gate_tx() {
        let mut server = ServerSession::new();
        let (o, _) = server.feed(&phone_pn(4, 0x00, 0));
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        let m = parse_mcc(&f.payload).unwrap();
        let pn = parse_pn(&m.data).unwrap();
        assert_eq!(pn.flow, 0x00, "TS 07.10 request (cl=0) is answered with cl=0");
        assert_eq!(pn.credits, 0);
        let (_, ev) = server.feed(&ts0710::sabm(4, true));
        assert_eq!(ev, vec![Event::Established { dlci: 4 }]);
        // Basic TS 07.10: no credit budget, all pending data flows immediately
        // (still split at the 120-byte chunk limit).
        let out = server.send(4, &vec![0x55u8; 200]);
        assert_eq!(out.len(), 2, "120 + 80 bytes without waiting for credits");
        let sizes: Vec<usize> = out.iter().map(|b| ts0710::parse_one(b).unwrap().payload.len()).collect();
        assert_eq!(sizes, vec![120, 80]);
        for b in &out {
            let f = ts0710::parse_one(b).unwrap();
            assert!(f.accepted());
            assert_eq!(f.credit, None);
        }
        // No credit replenishment frames in basic mode: 20 inbound frames
        // produce no outbound credit UIH.
        let mut replies = Vec::new();
        for _ in 0..20 {
            let (o, _) = server.feed(&ts0710::uih(4, true, b"x", None));
            replies.extend(o);
        }
        assert!(replies.is_empty(), "unexpected credit frame in TS 07.10 mode: {replies:?}");
    }

    #[test]
    fn server_credit_replenishes_before_budget_runs_out_and_trace_is_payload_free() {
        let mut server = ServerSession::new();
        let (o, _) = server.feed(&phone_pn(4, 0xf0, 2));
        assert_eq!(o.len(), 1);
        let (_, _) = server.feed(&ts0710::sabm(4, true));
        // Only 2 credits: a 300-byte payload yields 2 frames (240 bytes) now,
        // the rest waits for a credit frame from the peer.
        let out = server.send(4, &[b'S'; 300]);
        assert_eq!(out.len(), 2);
        assert_eq!(server.tx_credits(4), Some(0));
        let (o, _) = server.feed(&ts0710::uih(4, true, b"", Some(5)));
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(f.payload.len(), 60);
        // Sending 11 inbound data frames drives rx_credits_left from 15 to 4,
        // which must emit one replenishment UIH with credit 15.
        let mut replenished = Vec::new();
        for _ in 0..11 {
            let (o, _) = server.feed(&ts0710::uih(4, true, b"d", None));
            replenished.extend(o);
        }
        assert_eq!(replenished.len(), 1);
        let r = ts0710::parse_one(&replenished[0]).unwrap();
        assert!(r.accepted() && r.p_or_f);
        assert_eq!(r.credit, Some(15));
        let trace = server.take_trace();
        assert!(trace.iter().any(|l| l.contains("pn cmd dlci=4 cl=0xf0") && l.contains("rsp cl=0xe0")));
        assert!(trace.iter().any(|l| l.starts_with("tx credit dlci=4 credit=15")));
        assert!(trace.iter().any(|l| l.starts_with("rx Uih dlci=4")));
        // Trace lines never contain payload bytes.
        assert!(!trace.iter().any(|l| l.contains("SSSS")));
    }

    #[test]
    fn server_dlci_zero_sabm_and_disc_manage_the_multiplexer() {
        let mut server = ServerSession::new();
        let (o, ev) = server.feed(&ts0710::sabm(0, true));
        assert_eq!(o, vec![ts0710::ua_reply(0x03)]);
        assert!(ev.is_empty());
        assert!(!server.is_closed());
        let (o, ev) = server.feed(&ts0710::disc(0, true));
        assert_eq!(o, vec![ts0710::ua_reply(0x03)]);
        assert_eq!(ev, vec![Event::Closed { dlci: 0 }]);
        assert!(server.is_closed());
    }

    #[test]
    fn server_multiple_dlcis_on_one_connection_are_isolated() {
        let mut server = ServerSession::new();
        // Phone opens two DLCs over one multiplexer (e.g. HiCar control + business).
        let dlci_a = (2u8 << 1) | 1; // channel 2 -> dlci 5
        let dlci_b = (3u8 << 1) | 1; // channel 3 -> dlci 7
        let pn_a = phone_pn(dlci_a, 0xf0, GRANTED_CREDITS);
        let pn_b = phone_pn(dlci_b, 0xf0, GRANTED_CREDITS);
        let mut out = Vec::new();
        let (o, ev) = server.feed(&pn_a);
        out.extend(o);
        assert!(ev.is_empty());
        let (o, ev) = server.feed(&pn_b);
        out.extend(o);
        assert!(ev.is_empty());
        assert_eq!(out.len(), 2, "two PN responses");
        for r in &out {
            let f = ts0710::parse_one(r).unwrap();
            assert!(f.accepted());
            assert_eq!(f.dlci(), 0);
        }
        // Establish A then B (and a repeated SABM for A is idempotent).
        let (o, ev) = server.feed(&ts0710::sabm(dlci_a, true));
        assert_eq!(ev, vec![Event::Established { dlci: dlci_a }]);
        assert_eq!(o.len(), 2); // UA + MSC cmd
        let (o, ev) = server.feed(&ts0710::sabm(dlci_b, true));
        assert_eq!(ev, vec![Event::Established { dlci: dlci_b }]);
        assert_eq!(o.len(), 2);
        let (o, ev) = server.feed(&ts0710::sabm(dlci_a, true));
        assert_eq!(o.len(), 1, "repeated SABM only gets UA");
        assert!(ev.is_empty());
        assert_eq!(server.active_dlcis(), vec![dlci_a, dlci_b]);

        // Data for each DLCI is isolated.
        let (o, ev) = server.feed(&ts0710::uih(dlci_a, true, b"aaa", None));
        assert!(o.is_empty());
        assert_eq!(ev, vec![Event::Data { dlci: dlci_a, data: b"aaa".to_vec() }]);
        let (_, ev) = server.feed(&ts0710::uih(dlci_b, true, b"bbb", None));
        assert_eq!(ev, vec![Event::Data { dlci: dlci_b, data: b"bbb".to_vec() }]);
        // Data for an unknown DLCI is ignored (not delivered to another DLC).
        let (o, ev) = server.feed(&ts0710::uih(9, true, b"zzz", None));
        assert!(o.is_empty() && ev.is_empty());

        // Outbound data goes to the right DLCI with the responder C/R bit (0).
        let out_a = server.send(dlci_a, b"to-a");
        let out_b = server.send(dlci_b, b"to-b");
        assert_eq!(out_a.len(), 1);
        assert_eq!(out_b.len(), 1);
        let fa = ts0710::parse_one(&out_a[0]).unwrap();
        let fb = ts0710::parse_one(&out_b[0]).unwrap();
        assert!(fa.accepted() && fb.accepted());
        assert_eq!((fa.dlci(), fa.cr(), fa.payload.as_slice()), (dlci_a, false, &b"to-a"[..]));
        assert_eq!((fb.dlci(), fb.cr(), fb.payload.as_slice()), (dlci_b, false, &b"to-b"[..]));

        // Closing one DLC does not close the other.
        let (o, ev) = server.feed(&ts0710::disc(dlci_a, true));
        assert_eq!(o, vec![ts0710::ua_reply(ts0710::address(true, dlci_a))]);
        assert_eq!(ev, vec![Event::Closed { dlci: dlci_a }]);
        assert!(!server.is_established(dlci_a));
        assert!(server.is_established(dlci_b));
        assert!(!server.is_closed());
        let (_, ev) = server.feed(&ts0710::uih(dlci_b, true, b"still", None));
        assert_eq!(ev, vec![Event::Data { dlci: dlci_b, data: b"still".to_vec() }]);
        // DM removes the remaining DLC too.
        let (_, ev) = server.feed(&ts0710::dm_reply(ts0710::address(true, dlci_b)));
        assert_eq!(ev, vec![Event::Closed { dlci: dlci_b }]);
        assert!(server.active_dlcis().is_empty());
        // Data after close is ignored.
        let (_, ev) = server.feed(&ts0710::uih(dlci_b, true, b"late", None));
        assert!(ev.is_empty());
    }

    #[test]
    fn server_replenishes_rx_credits() {
        let (mut server, dlci) = established_server(2);
        // PN response granted 15 credits to the phone.
        assert_eq!(server.rx_credits_left(dlci), Some(15));
        let mut credit_frames = 0;
        for i in 1..=11u8 {
            let (o, ev) = server.feed(&ts0710::uih(dlci, true, b"x", None));
            assert_eq!(ev.len(), 1, "frame {i}");
            for f in &o {
                let f = ts0710::parse_one(f).unwrap();
                assert!(f.accepted());
                if f.kind == Kind::Uih && f.credit.is_some() {
                    credit_frames += 1;
                    assert_eq!(f.dlci(), dlci);
                    assert_eq!(f.credit, Some(GRANTED_CREDITS));
                    assert!(!f.cr(), "responder UIH has C/R=0");
                    assert!(f.payload.is_empty());
                }
            }
            if i <= 10 {
                assert_eq!(credit_frames, 0, "no replenish before credits drop below 5 (i={i})");
            }
        }
        assert_eq!(credit_frames, 1, "one replenish after the 11th frame");
        assert_eq!(server.rx_credits_left(dlci), Some(15 - 11 + 15));
    }

    #[test]
    fn server_does_not_replenish_without_credit_flow_control() {
        let mut server = ServerSession::new();
        let dlci = 5u8;
        let pn_cmd = phone_pn(dlci, 0x00, 0); // flow_ctrl = 0
        let _ = server.feed(&pn_cmd);
        let _ = server.feed(&ts0710::sabm(dlci, true));
        for _ in 0..20 {
            let (o, _) = server.feed(&ts0710::uih(dlci, true, b"y", None));
            assert!(o.is_empty(), "no credit frames when flow control is off");
        }
    }

    #[test]
    fn bad_fcs_frames_are_dropped_without_events_or_replies() {
        let (mut server, dlci) = established_server(2);
        let before = server.bad_frames();
        // Corrupt data frame (flip FCS).
        let mut bad_data = ts0710::uih(dlci, true, b"payload", None);
        *bad_data.last_mut().unwrap() ^= 0xff;
        let (o, ev) = server.feed(&bad_data);
        assert!(o.is_empty() && ev.is_empty());
        // Corrupt SABM (wrong FCS): no UA.
        let mut bad_sabm = ts0710::sabm(9, true);
        *bad_sabm.last_mut().unwrap() ^= 1;
        let (o, ev) = server.feed(&bad_sabm);
        assert!(o.is_empty() && ev.is_empty());
        // Corrupt PN command: no PN response.
        let mut bad_pn = phone_pn(11, 0xf0, 0);
        *bad_pn.last_mut().unwrap() ^= 1;
        let (o, ev) = server.feed(&bad_pn);
        assert!(o.is_empty() && ev.is_empty());
        assert_eq!(server.bad_frames(), before + 3);
        // A valid frame right after is still processed normally.
        let (_, ev) = server.feed(&ts0710::uih(dlci, true, b"ok", None));
        assert_eq!(ev, vec![Event::Data { dlci, data: b"ok".to_vec() }]);

        // Client side.
        let mut client = established_client(1);
        let mut bad = ts0710::uih(2, true, b"zz", None);
        *bad.last_mut().unwrap() ^= 1;
        let (o, ev) = client.feed(&bad);
        assert!(o.is_empty() && ev.is_empty());
        assert_eq!(client.bad_frames(), 1);
    }

    #[test]
    fn client_bad_fcs_ua_does_not_complete_handshake() {
        let mut client = ClientSession::new(1);
        let mut ua = ts0710::ua_reply(0x03);
        *ua.last_mut().unwrap() ^= 1;
        let (o, ev) = client.feed(&ua);
        assert!(o.is_empty() && ev.is_empty());
        assert!(!client.is_established());
        assert_eq!(client.bad_frames(), 1);
    }

    #[test]
    fn two_octet_length_frames_are_accepted_by_sessions() {
        // Phone (server side) sends a 300-byte UIH frame: header 0x58 0x02.
        let (mut server, dlci) = established_server(2);
        let payload = vec![0x5au8; 300];
        let frame = ts0710::uih(dlci, true, &payload, None);
        assert_eq!(&frame[2..4], &[0x58, 0x02]);
        let (_, ev) = server.feed(&frame);
        assert_eq!(ev, vec![Event::Data { dlci, data: payload.clone() }]);

        // Phone (responder) sends a 200-byte UIH frame to the client.
        let mut client = established_client(1); // dlci 2
        let payload = vec![0xa5u8; 200];
        let frame = ts0710::uih(2, false, &payload, None);
        assert_eq!(&frame[2..4], &[0x90, 0x01]);
        let (o, ev) = client.feed(&frame);
        assert_eq!(ev, vec![Event::Data { dlci: 2, data: payload }]);
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().credit, Some(1));
    }

    #[test]
    fn client_replies_ua_to_sabm_and_ua_to_disc() {
        let mut client = ClientSession::new(1);
        let (o, _) = client.feed(&ts0710::sabm(2, true));
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().kind, Kind::Ua);
        let (o, ev) = client.feed(&ts0710::disc(2, true));
        assert_eq!(o.len(), 1);
        assert_eq!(ev, vec![Event::Closed { dlci: 2 }]);
        assert!(client.is_closed());
    }

    #[test]
    fn server_truncated_then_complete_frames_are_buffered() {
        let mut server = ServerSession::new();
        let sabm = ts0710::sabm((1u8 << 1) | 1, true);
        let (o, ev) = server.feed(&sabm[..2]);
        assert!(o.is_empty() && ev.is_empty());
        let (o, ev) = server.feed(&sabm[2..]);
        assert_eq!(ev, vec![Event::Established { dlci: 3 }]);
        assert_eq!(o.len(), 2);
    }

    #[test]
    fn server_tx_respects_negotiated_credits_and_mtu() {
        // Re-review P0-1: PN MTU 64 + initial credits 1 -> exactly one frame of
        // at most 64 bytes, the rest waits for credits granted by UIH P/F.
        let mut server = ServerSession::new();
        let dlci = 5u8;
        let _ = server.feed(&phone_pn_mtu(dlci, 0xf0, 1, 64));
        let _ = server.feed(&ts0710::sabm(dlci, true));
        assert_eq!(server.tx_credits(dlci), Some(1));
        let data: Vec<u8> = (0..250u32).map(|i| (i % 251) as u8).collect();
        let out = server.send(dlci, &data);
        assert_eq!(out.len(), 1, "only one credit -> one frame");
        let f = ts0710::parse_one(&out[0]).unwrap();
        assert!(f.accepted());
        assert_eq!(f.payload.len(), 64, "frame must not exceed the negotiated MTU 64");
        assert_eq!(&f.payload[..], &data[..64]);
        assert_eq!(server.tx_credits(dlci), Some(0));
        // No credit -> send() produces nothing, data stays queued.
        assert!(server.send(dlci, b"").is_empty());
        let mut received: Vec<u8> = f.payload.clone();
        // Grant credits one at a time: each yields one frame of <= 64 bytes.
        for expected_len in [64usize, 64, 58] {
            let (o, _) = server.feed(&ts0710::uih(dlci, true, &[], Some(1)));
            assert_eq!(o.len(), 1, "each granted credit releases exactly one frame");
            let f = ts0710::parse_one(&o[0]).unwrap();
            assert!(f.accepted());
            assert_eq!(f.dlci(), dlci);
            assert!(!f.cr());
            assert_eq!(f.payload.len(), expected_len);
            received.extend_from_slice(&f.payload);
            assert_eq!(server.tx_credits(dlci), Some(0));
        }
        assert_eq!(received, data, "reassembled payload equals the queued bytes");
        // Queue drained: more credits produce nothing.
        let (o, _) = server.feed(&ts0710::uih(dlci, true, &[], Some(2)));
        assert!(o.is_empty());
        assert_eq!(server.tx_credits(dlci), Some(2));
    }

    #[test]
    fn server_two_dlcs_gate_independently_and_one_close_keeps_the_other() {
        let mut server = ServerSession::new();
        let a = (2u8 << 1) | 1;
        let b = (3u8 << 1) | 1;
        // A gets 0 credits and MTU 100; B gets 2 credits and MTU 666.
        let _ = server.feed(&phone_pn_mtu(a, 0xf0, 0, 100));
        let _ = server.feed(&phone_pn_mtu(b, 0xf0, 2, 666));
        let _ = server.feed(&ts0710::sabm(a, true));
        let _ = server.feed(&ts0710::sabm(b, true));
        // A is blocked (no credit) while B flows: two 120-byte chunks.
        let out_a = server.send(a, &[0xaa; 150]);
        assert!(out_a.is_empty(), "A has no credits");
        let out_b = server.send(b, &[0xbb; 200]);
        assert_eq!(out_b.len(), 2);
        let mut sizes = Vec::new();
        for f in &out_b {
            let f = ts0710::parse_one(f).unwrap();
            assert!(f.accepted());
            assert_eq!(f.dlci(), b);
            sizes.push(f.payload.len());
        }
        assert_eq!(sizes, vec![120, 80]);
        assert_eq!(server.tx_credits(b), Some(0));
        assert_eq!(server.tx_credits(a), Some(0));
        // One credit for A releases one frame capped at A's MTU 100.
        let (o, _) = server.feed(&ts0710::uih(a, true, &[], Some(1)));
        assert_eq!(o.len(), 1);
        let fa = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(fa.dlci(), a);
        assert_eq!(fa.payload.len(), 100);
        // Closing A (DISC) leaves B usable; A's pending data is discarded.
        let (o, ev) = server.feed(&ts0710::disc(a, true));
        assert_eq!(ev, vec![Event::Closed { dlci: a }]);
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().kind, Kind::Ua);
        assert!(server.send(a, b"late").is_empty());
        // Re-open the same DLCI on the same multiplexer (phone reconnects a channel).
        let (_, ev) = server.feed(&phone_pn_mtu(a, 0xf0, 1, 80));
        assert!(ev.is_empty());
        let (_, ev) = server.feed(&ts0710::sabm(a, true));
        assert_eq!(ev, vec![Event::Established { dlci: a }]);
        let reopened = server.send(a, &[0xcc; 150]);
        assert_eq!(reopened.len(), 1);
        let fr = ts0710::parse_one(&reopened[0]).unwrap();
        assert_eq!((fr.dlci(), fr.payload.len()), (a, 80));
        // B still flows after A's DISC/reopen: its earlier queue is drained, so the
        // granted credit is banked and pays for the next send.
        let (o, _) = server.feed(&ts0710::uih(b, true, &[], Some(1)));
        assert!(o.is_empty());
        assert_eq!(server.tx_credits(b), Some(1));
        let out_b2 = server.send(b, b"more");
        assert_eq!(out_b2.len(), 1);
        let fb2 = ts0710::parse_one(&out_b2[0]).unwrap();
        assert_eq!((fb2.dlci(), fb2.payload.as_slice()), (b, &b"more"[..]));
    }

    #[test]
    fn server_holds_tx_until_pn_grants_credits() {
        // PN with 0 credits (some peers do this) must not emit data frames.
        let (mut server, dlci) = {
            let mut server = ServerSession::new();
            let dlci = 5u8;
            let _ = server.feed(&phone_pn(dlci, 0xf0, 0));
            let _ = server.feed(&ts0710::sabm(dlci, true));
            (server, dlci)
        };
        assert_eq!(server.tx_credits(dlci), Some(0));
        assert!(server.send(dlci, b"hello").is_empty());
        let (o, _) = server.feed(&ts0710::uih(dlci, true, &[], Some(3)));
        assert_eq!(o.len(), 1);
        assert_eq!(ts0710::parse_one(&o[0]).unwrap().payload, b"hello");
        assert_eq!(server.tx_credits(dlci), Some(2));
    }

    #[test]
    fn client_tx_respects_peer_mtu_and_credits() {
        let mut client = established_client(1); // dlci 2
        // Peer PN response: MTU 64, 2 credits.
        let pn_rsp = mcc_frame(true, false, 0x20, &pn_payload(2, 0xf0, 0, 64, 2));
        let (_, _) = client.feed(&pn_rsp);
        assert_eq!(client.tx_credits(), 2);
        let data: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        let out = client.send(&data);
        assert_eq!(out.len(), 2);
        let mut got = Vec::new();
        for f in &out {
            let f = ts0710::parse_one(f).unwrap();
            assert!(f.accepted());
            assert_eq!(f.payload.len(), 64, "capped by peer MTU 64");
            got.extend_from_slice(&f.payload);
        }
        assert_eq!(client.tx_credits(), 0);
        let (o, _) = client.feed(&ts0710::uih(2, false, &[], Some(1)));
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(f.payload.len(), 64);
        got.extend_from_slice(&f.payload);
        let (o, _) = client.feed(&ts0710::uih(2, false, &[], Some(1)));
        assert_eq!(o.len(), 1);
        let f = ts0710::parse_one(&o[0]).unwrap();
        assert_eq!(f.payload.len(), data.len() - 192);
        got.extend_from_slice(&f.payload);
        assert_eq!(got, data);
    }
}

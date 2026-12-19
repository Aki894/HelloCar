//! Minimal SDP (Service Discovery Protocol) record and PDU codec.
//!
//! Mirrors HelloCar's two service records (FE35 "NearbyServerSocket" and
//! FE36 "NearbyBusinessSocket") as SDP protocol descriptor lists with an
//! RFCOMM channel, plus the server side that answers ServiceSearch /
//! ServiceAttribute / ServiceSearchAttribute requests over an L2CAP PSM 1
//! stream, and a client-side query builder/parser that replaces `sdptool`.
//!
//! Reference: HelloCar `src/hicar/radio.rs::service_record()` and the author's
//! Perl `sdp_attrs`/`sdp_handle` in `linux-platform-er6.pl`.

pub const PDU_ERROR_RESPONSE: u8 = 0x01;
pub const PDU_SERVICE_SEARCH_REQUEST: u8 = 0x02;
pub const PDU_SERVICE_SEARCH_RESPONSE: u8 = 0x03;
pub const PDU_SERVICE_ATTRIBUTE_REQUEST: u8 = 0x04;
pub const PDU_SERVICE_ATTRIBUTE_RESPONSE: u8 = 0x05;
pub const PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x06;
pub const PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x07;

pub const ATTR_SERVICE_RECORD_HANDLE: u16 = 0x0000;
pub const ATTR_SERVICE_CLASS_ID_LIST: u16 = 0x0001;
pub const ATTR_PROTOCOL_DESCRIPTOR_LIST: u16 = 0x0004;
pub const ATTR_BROWSE_GROUP_LIST: u16 = 0x0005;
pub const ATTR_SERVICE_NAME: u16 = 0x0100;

/// L2CAP protocol UUID (0x0100) and RFCOMM protocol UUID (0x0003).
pub const PROTO_L2CAP: u16 = 0x0100;
pub const PROTO_RFCOMM: u16 = 0x0003;
/// PublicBrowseRoot.
pub const BROWSE_ROOT: u16 = 0x1002;

/// Bluetooth base UUID: 00000000-0000-1000-8000-00805f9b34fb.
pub fn uuid16_to_128(u: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[2] = (u >> 8) as u8;
    b[3] = u as u8;
    b[4..16].copy_from_slice(&[
        0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
    ]);
    b
}

// ---------- Data element encoding ----------

pub fn de_u8(v: u8) -> Vec<u8> {
    vec![0x08, v]
}
pub fn de_u16(v: u16) -> Vec<u8> {
    vec![0x09, (v >> 8) as u8, v as u8]
}
pub fn de_u32(v: u32) -> Vec<u8> {
    vec![
        0x0a,
        (v >> 24) as u8,
        (v >> 16) as u8,
        (v >> 8) as u8,
        v as u8,
    ]
}
pub fn de_uuid16(u: u16) -> Vec<u8> {
    vec![0x19, (u >> 8) as u8, u as u8]
}
pub fn de_uuid128(u: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![0x1c];
    v.extend_from_slice(u);
    v
}
pub fn de_text(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut v = Vec::with_capacity(b.len() + 2);
    if b.len() < 256 {
        v.push(0x25);
        v.push(b.len() as u8);
    } else {
        v.push(0x26);
        v.extend_from_slice(&(b.len() as u16).to_be_bytes());
    }
    v.extend_from_slice(b);
    v
}
pub fn de_bool(b: bool) -> Vec<u8> {
    vec![0x28, b as u8]
}
/// Sequence (0x35 8-bit length / 0x36 16-bit / 0x37 32-bit).
pub fn de_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        body.extend_from_slice(it);
    }
    let mut out = Vec::with_capacity(body.len() + 5);
    if body.len() < 256 {
        out.push(0x35);
        out.push(body.len() as u8);
    } else if body.len() < 65536 {
        out.push(0x36);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    } else {
        out.push(0x37);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(&body);
    out
}

// ---------- Data element decoding ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum De {
    Nil,
    Uint(u128),
    Uuid16(u16),
    Uuid32(u32),
    Uuid128([u8; 16]),
    Text(Vec<u8>),
    Bool(bool),
    Seq(Vec<De>),
    Other { ty: u8, data: Vec<u8> },
}

fn read_len(buf: &[u8], pos: usize, size_idx: u8) -> Option<(usize, usize)> {
    // returns (len, header_after_first_byte)
    match size_idx {
        0..=4 => Some((1usize << size_idx, 1)),
        5 => Some((*buf.get(pos)? as usize, 2)),
        6 => Some((u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize, 3)),
        7 => Some((
            u32::from_be_bytes([
                *buf.get(pos)?,
                *buf.get(pos + 1)?,
                *buf.get(pos + 2)?,
                *buf.get(pos + 3)?,
            ]) as usize,
            5,
        )),
        _ => None,
    }
}

/// Parse one SDP data element. Returns `(De, consumed)`.
pub fn parse_de(buf: &[u8]) -> Option<(De, usize)> {
    let head = *buf.first()?;
    let ty = head >> 3;
    let size_idx = head & 7;
    if ty == 0 {
        // Nil
        return Some((De::Nil, 1));
    }
    let (len, hdr) = read_len(buf, 1, size_idx)?;
    if buf.len() < hdr + len {
        return None;
    }
    let data = &buf[hdr..hdr + len];
    let consumed = hdr + len;
    let de = match ty {
        1 => {
            // unsigned integer (big-endian, 1..16 bytes)
            let mut v = 0u128;
            for &b in data {
                v = (v << 8) | b as u128;
            }
            De::Uint(v)
        }
        3 => {
            // UUID
            match len {
                2 => De::Uuid16(u16::from_be_bytes([data[0], data[1]])),
                4 => De::Uuid32(u32::from_be_bytes([data[0], data[1], data[2], data[3]])),
                16 => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(data);
                    De::Uuid128(a)
                }
                _ => De::Other {
                    ty: 3,
                    data: data.to_vec(),
                },
            }
        }
        4 => De::Text(data.to_vec()),
        5 => De::Bool(len > 0 && data.iter().any(|&b| b != 0)),
        6 | 7 => {
            // sequence / alternative: parse children
            let mut kids = Vec::new();
            let mut p = 0usize;
            while p < data.len() {
                let (child, n) = parse_de(&data[p..])?;
                p += n;
                kids.push(child);
            }
            De::Seq(kids)
        }
        _ => De::Other {
            ty,
            data: data.to_vec(),
        },
    };
    Some((de, consumed))
}

// ---------- Service records ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub handle: u32,
    pub uuid16: u16,
    pub channel: u8,
    pub name: String,
}

impl ServiceRecord {
    /// HelloCar's records: FE35/control and FE36/business.
    pub fn hellocar(channel: u8) -> Vec<ServiceRecord> {
        vec![
            ServiceRecord {
                handle: 0x0001_0000,
                uuid16: 0xfe35,
                channel,
                name: "NearbyServerSocket".to_string(),
            },
            ServiceRecord {
                handle: 0x0001_0001,
                uuid16: 0xfe36,
                channel: channel.saturating_add(1),
                name: "NearbyBusinessSocket".to_string(),
            },
        ]
    }

    fn protocol_descriptor_list(&self) -> Vec<Vec<u8>> {
        vec![
            de_seq(&[de_uuid16(PROTO_L2CAP)]),
            de_seq(&[de_uuid16(PROTO_RFCOMM), de_u8(self.channel)]),
        ]
    }

    /// Attribute list as `(attribute_id, encoded value)`.
    pub fn attributes(&self) -> Vec<(u16, Vec<u8>)> {
        vec![
            (ATTR_SERVICE_RECORD_HANDLE, de_u32(self.handle)),
            (ATTR_SERVICE_CLASS_ID_LIST, de_seq(&[de_uuid16(self.uuid16)])),
            (
                ATTR_PROTOCOL_DESCRIPTOR_LIST,
                de_seq(&self.protocol_descriptor_list()),
            ),
            (ATTR_BROWSE_GROUP_LIST, de_seq(&[de_uuid16(BROWSE_ROOT)])),
            (ATTR_SERVICE_NAME, de_text(&self.name)),
        ]
    }
}

/// Encode `(attr_id, value)` pairs as an SDP attribute list blob
/// (each: 0x09, id_hi, id_lo, value).
pub fn attrs_blob(attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (id, val) in attrs {
        v.push(0x09);
        v.push((*id >> 8) as u8);
        v.push(*id as u8);
        v.extend_from_slice(val);
    }
    v
}

/// Filter attributes by a requested id list: pairs (start,end) and single ids.
fn filter_attrs(all: &[(u16, Vec<u8>)], ranges: Option<&[(u16, u16)]>) -> Vec<(u16, Vec<u8>)> {
    match ranges {
        None => all.to_vec(),
        Some(rs) => all
            .iter()
            .filter(|(id, _)| rs.iter().any(|(a, b)| *id >= *a && *id <= *b))
            .cloned()
            .collect(),
    }
}

fn parse_attr_id_list(de: &De) -> Option<Vec<(u16, u16)>> {
    let De::Seq(items) = de else {
        return None;
    };
    let mut nums: Vec<u16> = Vec::new();
    for it in items {
        match it {
            De::Uint(v) => {
                if *v > 0xffff {
                    return None;
                }
                nums.push(*v as u16);
            }
            _ => return None,
        }
    }
    // SDP attribute ID list: a pair (start,end) where start<=end means range;
    // otherwise odd leftovers are single IDs (start=end).
    let mut out = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        if i + 1 < nums.len() && nums[i] <= nums[i + 1] && (i + 2 == nums.len() || nums[i + 1] != nums[i]) {
            out.push((nums[i], nums[i + 1]));
            i += 2;
        } else {
            out.push((nums[i], nums[i]));
            i += 1;
        }
    }
    // "0x0000..0xFFFF" = all attributes.
    Some(out)
}

fn uuid_matches(pattern: &De, uuid16: u16) -> bool {
    match pattern {
        De::Uuid16(u) => *u == uuid16,
        De::Uuid32(u) => *u == uuid16 as u32,
        De::Uuid128(a) => *a == uuid16_to_128(uuid16),
        _ => false,
    }
}

fn pattern_matches(patterns: &[De], rec: &ServiceRecord) -> bool {
    patterns.iter().any(|p| uuid_matches(p, rec.uuid16))
}

// ---------- PDU helpers ----------

/// Encode an SDP PDU header + parameters.
pub fn pdu(id: u8, tid: u16, params: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(params.len() + 5);
    v.push(id);
    v.extend_from_slice(&tid.to_be_bytes());
    v.extend_from_slice(&(params.len() as u16).to_be_bytes());
    v.extend_from_slice(params);
    v
}

/// Error response with status code (e.g. 0x0001 invalid/unsupported PDU id).
pub fn error_response(tid: u16, code: u16) -> Vec<u8> {
    pdu(PDU_ERROR_RESPONSE, tid, &code.to_be_bytes())
}

/// Parse SDP request header. Returns `(id, tid, params)` or None when incomplete.
pub fn parse_pdu(buf: &[u8]) -> Option<(u8, u16, &[u8])> {
    if buf.len() < 5 {
        return None;
    }
    let id = buf[0];
    let tid = u16::from_be_bytes([buf[1], buf[2]]);
    let plen = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + plen {
        return None;
    }
    Some((id, tid, &buf[5..5 + plen]))
}

fn service_search_request(tid: u16, uuids: &[u16], max: u16) -> Vec<u8> {
    let pat = de_seq(&uuids.iter().map(|u| de_uuid16(*u)).collect::<Vec<_>>());
    let mut params = pat;
    params.extend_from_slice(&max.to_be_bytes());
    params.push(0x00); // continuation state: empty
    pdu(PDU_SERVICE_SEARCH_REQUEST, tid, &params)
}

fn attr_list_de(ranges: &[(u16, u16)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (a, b) in ranges {
        if a == b {
            body.extend_from_slice(&de_u16(*a));
        } else {
            body.extend_from_slice(&de_u16(*a));
            body.extend_from_slice(&de_u16(*b));
        }
    }
    let mut out = Vec::with_capacity(body.len() + 5);
    if body.len() < 256 {
        out.push(0x35);
        out.push(body.len() as u8);
    } else {
        out.push(0x36);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&body);
    out
}

fn service_attribute_request(tid: u16, handle: u32, max: u16, ranges: &[(u16, u16)]) -> Vec<u8> {
    let mut params = Vec::new();
    params.extend_from_slice(&handle.to_be_bytes());
    params.extend_from_slice(&max.to_be_bytes());
    params.extend_from_slice(&attr_list_de(ranges));
    params.push(0x00);
    pdu(PDU_SERVICE_ATTRIBUTE_REQUEST, tid, &params)
}

fn service_search_attribute_request_with_max(
    tid: u16,
    uuids: &[u16],
    max: u16,
    ranges: &[(u16, u16)],
) -> Vec<u8> {
    let pat = de_seq(&uuids.iter().map(|u| de_uuid16(*u)).collect::<Vec<_>>());
    let mut params = pat;
    params.extend_from_slice(&max.to_be_bytes());
    params.extend_from_slice(&attr_list_de(ranges));
    params.push(0x00);
    pdu(PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST, tid, &params)
}

/// Public helper: build a ServiceSearchAttributeRequest for one UUID16 and the
/// given attribute id ranges (e.g. `&[(0x0004,0x0004)]`).
pub fn build_search_attr_request(tid: u16, uuid16: u16, ranges: &[(u16, u16)]) -> Vec<u8> {
    service_search_attribute_request_with_max(tid, &[uuid16], 0xffff, ranges)
}

/// Build a ServiceSearchRequest for the given UUID16s.
pub fn build_search_request(tid: u16, uuids: &[u16]) -> Vec<u8> {
    service_search_request(tid, uuids, 0x0030)
}

// ---------- Server side ----------

/// Stateful SDP server: answers requests against a fixed record list.
#[derive(Debug, Clone)]
pub struct SdpServer {
    pub records: Vec<ServiceRecord>,
}

impl SdpServer {
    pub fn new(records: Vec<ServiceRecord>) -> Self {
        SdpServer { records }
    }
    pub fn hellocar(channel: u8) -> Self {
        SdpServer::new(ServiceRecord::hellocar(channel))
    }

    /// Handle one complete request PDU; returns the response PDU (None if incomplete).
    pub fn handle(&self, buf: &[u8]) -> Option<Vec<u8>> {
        let (id, tid, params) = parse_pdu(buf)?;
        Some(self.dispatch(id, tid, params))
    }

    fn dispatch(&self, id: u8, tid: u16, params: &[u8]) -> Vec<u8> {
        match id {
            PDU_SERVICE_SEARCH_REQUEST => {
                let Some((De::Seq(patterns), n)) = parse_de(params) else {
                    return error_response(tid, 0x0002);
                };
                if params.len() < n + 2 {
                    return error_response(tid, 0x0002);
                }
                let max = u16::from_be_bytes([params[n], params[n + 1]]) as usize;
                let hits: Vec<u32> = self
                    .records
                    .iter()
                    .filter(|r| pattern_matches(&patterns, r))
                    .take(if max == 0 { usize::MAX } else { max })
                    .map(|r| r.handle)
                    .collect();
                let mut p = Vec::new();
                p.extend_from_slice(&(hits.len() as u16).to_be_bytes());
                p.extend_from_slice(&(hits.len() as u16).to_be_bytes());
                for h in &hits {
                    p.extend_from_slice(&h.to_be_bytes());
                }
                p.push(0x00); // continuation state: empty
                pdu(PDU_SERVICE_SEARCH_RESPONSE, tid, &p)
            }
            PDU_SERVICE_ATTRIBUTE_REQUEST => {
                if params.len() < 6 {
                    return error_response(tid, 0x0002);
                }
                let handle = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
                let _max = u16::from_be_bytes([params[4], params[5]]);
                let ranges = match parse_de(&params[6..]) {
                    Some((de, _)) => parse_attr_id_list(&de),
                    None => None,
                };
                let Some(rec) = self.records.iter().find(|r| r.handle == handle) else {
                    return error_response(tid, 0x0002);
                };
                let attrs = filter_attrs(&rec.attributes(), ranges.as_deref());
                let blob = attrs_blob(&attrs);
                let list = de_seq_of_raw(&blob);
                let mut p = Vec::new();
                p.extend_from_slice(&(list.len() as u16).to_be_bytes());
                p.extend_from_slice(&list);
                p.push(0x00);
                pdu(PDU_SERVICE_ATTRIBUTE_RESPONSE, tid, &p)
            }
            PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST => {
                let Some((De::Seq(patterns), n)) = parse_de(params) else {
                    return error_response(tid, 0x0002);
                };
                if params.len() < n + 2 {
                    return error_response(tid, 0x0002);
                }
                let _max = u16::from_be_bytes([params[n], params[n + 1]]);
                let ranges = match parse_de(&params[n + 2..]) {
                    Some((de, _)) => parse_attr_id_list(&de),
                    None => None,
                };
                let mut recs: Vec<Vec<u8>> = Vec::new();
                for rec in &self.records {
                    if !pattern_matches(&patterns, rec) {
                        continue;
                    }
                    let attrs = filter_attrs(&rec.attributes(), ranges.as_deref());
                    recs.push(de_seq(&[attrs_blob(&attrs)]));
                }
                // Outer sequence of (sequence of attribute blobs) — each record is a
                // DE sequence whose content is the attribute list into another seq.
                let mut inner = Vec::new();
                for r in &recs {
                    // r = de_seq([blob]) => body inside outer seq = each record as
                    // SEQ(attrs) where attrs themselves are the blob bytes directly.
                    inner.extend_from_slice(r);
                }
                let list = de_seq_of_raw(&inner);
                let mut p = Vec::new();
                p.extend_from_slice(&(list.len() as u16).to_be_bytes());
                p.extend_from_slice(&list);
                p.push(0x00);
                pdu(PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE, tid, &p)
            }
            _ => error_response(tid, 0x0001),
        }
    }
}

/// Wrap raw bytes in a DE sequence header (same as de_seq for a single raw body).
fn de_seq_of_raw(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    if body.len() < 256 {
        out.push(0x35);
        out.push(body.len() as u8);
    } else if body.len() < 65536 {
        out.push(0x36);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    } else {
        out.push(0x37);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

// ---------- Client helpers ----------

/// Walk parsed data elements to find a `[Uuid16(0x0003), Uint(channel)]`
/// pair (RFCOMM protocol descriptor) anywhere in the tree.
fn find_rfcomm_channel_de(de: &De) -> Option<u16> {
    if let De::Seq(items) = de {
        // adjacency inside this sequence
        for w in items.windows(2) {
            if let (De::Uuid16(0x0003), De::Uint(ch)) = (&w[0], &w[1]) {
                if *ch >= 1 && *ch <= 30 {
                    return Some(*ch as u16);
                }
            }
        }
        for it in items {
            if let Some(ch) = find_rfcomm_channel_de(it) {
                return Some(ch);
            }
        }
    }
    None
}

/// Extract the RFCOMM channel from a ServiceSearchAttributeResponse (or
/// ServiceAttributeResponse) PDU. Returns Ok(None) if no RFCOMM descriptor.
pub fn parse_channel_from_response(resp: &[u8]) -> Result<Option<u16>, String> {
    if resp.len() < 5 {
        return Err("short SDP response".into());
    }
    let id = resp[0];
    let _tid = u16::from_be_bytes([resp[1], resp[2]]);
    let plen = u16::from_be_bytes([resp[3], resp[4]]) as usize;
    if resp.len() < 5 + plen {
        return Err("truncated SDP response".into());
    }
    if id == PDU_ERROR_RESPONSE {
        return Err(format!(
            "SDP error response code 0x{:04x}",
            u16::from_be_bytes([resp[5], resp[6]])
        ));
    }
    if id != PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE && id != PDU_SERVICE_ATTRIBUTE_RESPONSE {
        return Err(format!("unexpected SDP PDU id 0x{id:02x}"));
    }
    let params = &resp[5..5 + plen];
    if params.len() < 2 {
        return Err("short response parameters".into());
    }
    let blen = u16::from_be_bytes([params[0], params[1]]) as usize;
    if params.len() < 2 + blen {
        return Err("truncated attribute list".into());
    }
    let body = &params[2..2 + blen];
    let mut p = 0usize;
    while p < body.len() {
        let Some((de, n)) = parse_de(&body[p..]) else {
            break;
        };
        p += n;
        if let Some(ch) = find_rfcomm_channel_de(&de) {
            return Ok(Some(ch));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn de_roundtrip_basic() {
        for enc in [
            de_u8(7),
            de_u16(0xfe35),
            de_u32(0x1234_5678),
            de_uuid16(0xfe35),
            de_uuid128(&uuid16_to_128(0xfe35)),
            de_text("NearbyServerSocket"),
            de_bool(true),
            de_seq(&[de_uuid16(0x0100)]),
        ] {
            let (de, n) = parse_de(&enc).expect("parse");
            assert_eq!(n, enc.len());
            assert!(!matches!(de, De::Other { .. }), "unexpected Other for {enc:02x?}");
        }
    }

    #[test]
    fn attrs_blob_starts_with_handle() {
        let recs = ServiceRecord::hellocar(23);
        let blob = attrs_blob(&recs[0].attributes());
        // first attribute: 0x09 0x0000 0x0a 0x00010000
        assert_eq!(&blob[..8], &[0x09, 0x00, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn search_request_hits_and_misses() {
        let srv = SdpServer::hellocar(23);
        let req = build_search_request(1, &[0xfe35]);
        let rsp = srv.handle(&req).expect("response");
        assert_eq!(rsp[0], PDU_SERVICE_SEARCH_RESPONSE);
        assert_eq!(u16::from_be_bytes([rsp[1], rsp[2]]), 1);
        // params: total=1, current=1, handle=0x00010000, cont=0
        let p = &rsp[5..];
        assert_eq!(&p[..2], &1u16.to_be_bytes());
        assert_eq!(&p[2..4], &1u16.to_be_bytes());
        assert_eq!(&p[4..8], &0x0001_0000u32.to_be_bytes());
        assert_eq!(p[8], 0);

        let miss = srv.handle(&build_search_request(2, &[0x1234])).unwrap();
        let p = &miss[5..];
        assert_eq!(&p[..2], &0u16.to_be_bytes());
        assert_eq!(p[4], 0);

        // FE36 hits the second record.
        let r36 = srv.handle(&build_search_request(3, &[0xfe36])).unwrap();
        let p = &r36[5..];
        assert_eq!(&p[4..8], &0x0001_0001u32.to_be_bytes());
    }

    #[test]
    fn attr_request_and_search_attr_yield_channel() {
        let srv = SdpServer::hellocar(23);
        // ServiceAttributeRequest for handle 0x00010000, all attrs (0..0xffff)
        let req = service_attribute_request(7, 0x0001_0000, 0xffff, &[(0x0000, 0xffff)]);
        let rsp = srv.handle(&req).unwrap();
        assert_eq!(rsp[0], PDU_SERVICE_ATTRIBUTE_RESPONSE);
        assert_eq!(parse_channel_from_response(&rsp).unwrap(), Some(23));

        // ServiceSearchAttributeRequest for FE36
        let req = build_search_attr_request(8, 0xfe36, &[(0x0004, 0x0004)]);
        let rsp = srv.handle(&req).unwrap();
        assert_eq!(rsp[0], PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE);
        assert_eq!(parse_channel_from_response(&rsp).unwrap(), Some(24));
    }

    #[test]
    fn unknown_pdu_returns_error() {
        let srv = SdpServer::hellocar(23);
        let rsp = srv.handle(&pdu(0x99, 0x4242, &[])).unwrap();
        assert_eq!(rsp[0], PDU_ERROR_RESPONSE);
        assert_eq!(&rsp[1..3], &0x4242u16.to_be_bytes());
        assert_eq!(&rsp[5..7], &0x0001u16.to_be_bytes());
    }

    #[test]
    fn incomplete_request_returns_none() {
        let srv = SdpServer::hellocar(23);
        let req = build_search_request(1, &[0xfe35]);
        for cut in 0..req.len() {
            assert!(srv.handle(&req[..cut]).is_none());
        }
    }

    #[test]
    fn uuid128_pattern_matches() {
        let srv = SdpServer::hellocar(23);
        let pat = de_seq(&[de_uuid128(&uuid16_to_128(0xfe35))]);
        let mut params = pat;
        params.extend_from_slice(&0x30u16.to_be_bytes());
        params.push(0);
        let rsp = srv.handle(&pdu(PDU_SERVICE_SEARCH_REQUEST, 9, &params)).unwrap();
        let p = &rsp[5..];
        assert_eq!(&p[..2], &1u16.to_be_bytes());
    }
}

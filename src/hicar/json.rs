//! Strict business JSON, including duplicate-key rejection at every depth.
use super::Result;
use serde::{Deserialize,Deserializer,de::{self,Visitor,MapAccess,SeqAccess}};
use serde_json::{Value,Map,Number};
use std::fmt;

struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value=Strict;
            fn expecting(&self,f:&mut fmt::Formatter)->fmt::Result{f.write_str("strict JSON value")}
            fn visit_bool<E:de::Error>(self,v:bool)->std::result::Result<Strict,E>{Ok(Strict(v.into()))}
            fn visit_i64<E:de::Error>(self,v:i64)->std::result::Result<Strict,E>{Ok(Strict(v.into()))}
            fn visit_u64<E:de::Error>(self,v:u64)->std::result::Result<Strict,E>{Ok(Strict(v.into()))}
            fn visit_f64<E:de::Error>(self,v:f64)->std::result::Result<Strict,E>{Number::from_f64(v).map(|n|Strict(Value::Number(n))).ok_or_else(||E::custom("non-finite JSON"))}
            fn visit_str<E:de::Error>(self,v:&str)->std::result::Result<Strict,E>{Ok(Strict(v.into()))}
            fn visit_string<E:de::Error>(self,v:String)->std::result::Result<Strict,E>{Ok(Strict(v.into()))}
            fn visit_unit<E:de::Error>(self)->std::result::Result<Strict,E>{Ok(Strict(Value::Null))}
            fn visit_seq<A:SeqAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{let mut v=Vec::new();while let Some(Strict(i))=a.next_element()?{v.push(i);}Ok(Strict(v.into()))}
            fn visit_map<A:MapAccess<'de>>(self,mut a:A)->std::result::Result<Strict,A::Error>{
                let mut m=Map::new();while let Some((k,Strict(v)))=a.next_entry::<String,Strict>()?{
                    if m.insert(k,v).is_some(){return Err(de::Error::custom("duplicate JSON field"));}
                }Ok(Strict(Value::Object(m)))
            }
        }d.deserialize_any(V)
    }
}
pub fn parse(data:&[u8])->Result<Value>{
    if data.is_empty()||data.len()>65536{return Err("JSON size outside limit".into());}
    serde_json::from_slice::<Strict>(data).map(|s|s.0).map_err(|_|"invalid strict JSON".into())
}
pub struct Stream {buffer:Vec<u8>,depth:usize,quoted:bool,escaped:bool,failed:bool}
impl Stream {
    pub fn new()->Self{Self{buffer:Vec::new(),depth:0,quoted:false,escaped:false,failed:false}}
    pub fn feed(&mut self,data:&[u8])->Result<Vec<Value>>{
        if self.failed{return Err("JSON stream requires reset".into());}
        let result=(||{
            let mut values=Vec::new();for &b in data {
                if self.buffer.is_empty()&&b.is_ascii_whitespace(){continue;}
                if self.buffer.is_empty()&&b!=b'{'{return Err("expected JSON object".into());}
                self.buffer.push(b);if self.buffer.len()>65536{return Err("JSON exceeds limit".into());}
                if self.quoted {
                    if self.escaped{self.escaped=false;}else if b==b'\\'{self.escaped=true;}else if b==b'"'{self.quoted=false;}
                }else{match b {
                    b'"'=>self.quoted=true,
                    b'{'|b'['=>{self.depth+=1;if self.depth>32{return Err("JSON nesting exceeds limit".into());}},
                    b'}'|b']'=>{self.depth=self.depth.checked_sub(1).ok_or("invalid JSON nesting")?;
                        if self.depth==0{values.push(parse(&self.buffer)?);self.buffer.clear();}},
                    _=>{},
                }}
            }
            if let Err(e)=std::str::from_utf8(&self.buffer){if e.error_len().is_some(){return Err("invalid UTF-8".into());}}
            Ok(values)
        })();
        if result.is_err(){self.failed=true;self.buffer.clear();}result
    }
    pub fn finish(&self)->Result<()>{if self.failed||!self.buffer.is_empty(){Err("incomplete or failed JSON stream".into())}else{Ok(())}}
    /// Bytes held back waiting for a complete top-level object.
    pub fn pending_len(&self)->usize{self.buffer.len()}
    pub fn failed(&self)->bool{self.failed}
}

/// Payload-free numeric summary of an auth envelope for diagnostics. Text
/// values (device IDs, trace IDs, data strings) are never included.
pub fn envelope_summary(v:&serde_json::Value)->serde_json::Value{
    let mut out=serde_json::Map::new();
    if let Some(n)=v.get("oper_type").and_then(serde_json::Value::as_u64){out.insert("oper_type".into(),n.into());}
    if let Some(s)=v.get("version").and_then(serde_json::Value::as_str){out.insert("version_len".into(),(s.len() as u64).into());}
    if let Some(d)=v.get("discover_type"){out.insert("discover_type_is_number".into(),d.as_u64().is_some().into());}
    if let Some(m)=v.as_object(){
        let known=["version","discover_type","oper_type","data","usb_connection","synctime","trace_id"];
        let known_present=m.keys().filter(|k|known.contains(&k.as_str())).count() as u64;
        out.insert("key_count".into(),(m.len() as u64).into());
        out.insert("other_keys".into(),((m.len() as u64).saturating_sub(known_present)).into());
        out.insert("data_present".into(),m.contains_key("data").into());
        out.insert("synctime_present".into(),m.contains_key("synctime").into());
        out.insert("trace_id_len".into(),m.get("trace_id").and_then(serde_json::Value::as_str).map(|s|(s.len() as u64).into()).unwrap_or(serde_json::Value::Null));
    }
    match v.get("data"){
        Some(serde_json::Value::String(s))=>{
            out.insert("data_len".into(),(s.len() as u64).into());
            match serde_json::from_str::<serde_json::Value>(s){
                Ok(inner)=>{
                    out.insert("inner_json".into(),true.into());
                    out.insert("inner_object".into(),inner.is_object().into());
                    if let Some(m)=inner.get("message").and_then(|m|m.as_u64().or_else(||m.as_str().and_then(|s|s.parse::<u64>().ok()))){out.insert("message".into(),m.into());}
                    if let Some(p)=inner.get("payload").and_then(serde_json::Value::as_object){out.insert("payload_keys".into(),(p.len() as u64).into());}
                }
                Err(_)=>{out.insert("inner_json".into(),false.into());}
            }
        }
        Some(other)=>{
            let kind=match other{
                serde_json::Value::Null=>"null",serde_json::Value::Bool(_)=>"bool",serde_json::Value::Number(_)=>"number",
                serde_json::Value::Array(_)=>"array",serde_json::Value::Object(_)=>"object",_=>"other"};
            out.insert("data_type".into(),kind.into());
        }
        None=>{}
    }
    serde_json::Value::Object(out)
}

pub fn envelope(data:&[u8],identity_seen:bool)->Result<(u64,Value)> {
    let outer=parse(data)?;let map=outer.as_object().ok_or("auth envelope must be an object")?;
    // A_0/discover_type=1 describe our response. Harmony 4.2 sends its own
    // application version (observed 14.2.0.400) and omits discover_type.
    if map.get("version").is_some_and(|v|!v.as_str().is_some_and(|s|!s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-'))))
        || map.get("discover_type").is_some_and(|v|!v.as_u64().is_some_and(|n|n<=255))
        || map.get("usb_connection").is_some_and(|v|v!=&Value::Bool(false)) {return Err("unsupported auth envelope metadata".into());}
    let operation=map.get("oper_type").and_then(Value::as_u64).ok_or("invalid auth operation")?;
    if !matches!(operation,1|3|4)||operation!=1&&!identity_seen{return Err("invalid auth sequence".into());}
    if operation==4 {
        // HarmonyOS 14.2 sends a post-authentication notification envelope
        // (oper_type 4, no data field, ~63 bytes) once HiChain reports
        // success. It carries no HiChain payload; accept it without tearing
        // down the authenticated session. Optional string data must still be
        // a JSON object.
        let inner=match map.get("data"){
            None|Some(Value::Null)=>Value::Object(Map::new()),
            Some(Value::String(s)) if s.is_empty()=>Value::Object(Map::new()),
            Some(Value::String(s))=>{let inner=parse(s.as_bytes())?;if !inner.is_object(){return Err("auth body must be object".into());}inner}
            Some(_)=>return Err("auth data must be JSON text".into()),
        };
        return Ok((4,inner));
    }
    let inner=parse(map.get("data").and_then(Value::as_str).ok_or("auth data must be JSON text")?.as_bytes())?;
    if !inner.is_object(){return Err("auth body must be object".into());}
    if operation==1 {
        if identity_seen||inner.get("usb_connection").is_some_and(|v|v!=&Value::Bool(false)){return Err("invalid wireless identity handshake".into());}
        let id=inner.get("deviceId").and_then(Value::as_str).ok_or("peer identity absent")?;
        if id.is_empty()||id.len()>64{return Err("peer identity outside limit".into());}}
    Ok((operation,inner))
}

#[cfg(test)]mod tests {
    use super::*;
    #[test]fn split_utf8_escaping_and_coalescing(){
        let bytes="{\"x\":\"中文}\\\"\"}{\"a\":1}".as_bytes();
        for split in 0..=bytes.len(){let mut s=Stream::new();let mut out=s.feed(&bytes[..split]).unwrap();out.extend(s.feed(&bytes[split..]).unwrap());s.finish().unwrap();assert_eq!(out.len(),2);}
    }
    #[test]fn duplicate_nested_constant_and_poison(){
        for input in [b"{\"x\":1,\"x\":2}".as_slice(),b"{\"x\":{\"a\":1,\"a\":2}}",b"{\"x\":NaN}"]{assert!(parse(input).is_err());}
        let mut s=Stream::new();assert!(s.feed(&[b'{';33]).is_err());assert!(s.feed(b"{}").is_err());
    }
    #[test]fn wireless_envelope_sequence_and_peer_limits(){
        let request=|operation:u64,inner:Value|serde_json::to_vec(&serde_json::json!({
            "version":"A_0","discover_type":1,"oper_type":operation,"data":inner.to_string(),"usb_connection":false})).unwrap();
        let identity=request(1,serde_json::json!({"deviceId":"AB".repeat(32)}));
        assert_eq!(envelope(&identity,false).unwrap().0,1);
        assert!(envelope(&identity,true).is_err());
        assert!(envelope(&request(1,serde_json::json!({"deviceId":"X".repeat(65)})),false).is_err());
        assert!(envelope(&request(1,serde_json::json!({"deviceId":"peer","usb_connection":true})),false).is_err());
        let auth=request(3,serde_json::json!({"message":17}));
        assert!(envelope(&auth,false).is_err());assert_eq!(envelope(&auth,true).unwrap().0,3);
        // HarmonyOS 14.2 op4 notification: no data field, accepted only after identity.
        let note=serde_json::json!({"version":"14.2.0.400","oper_type":4,"synctime":0,"trace_id":""});
        assert!(envelope(note.to_string().as_bytes(),false).is_err());
        assert_eq!(envelope(note.to_string().as_bytes(),true).unwrap().0,4);
        let with_data=serde_json::json!({"version":"14.2.0.400","oper_type":4,"data":"{}"});
        assert_eq!(envelope(with_data.to_string().as_bytes(),true).unwrap().0,4);
        let with_bad=serde_json::json!({"version":"14.2.0.400","oper_type":4,"data":"not json"});
        assert!(envelope(with_bad.to_string().as_bytes(),true).is_err());
        let unknown=serde_json::json!({"version":"14.2.0.400","oper_type":5});
        assert!(envelope(unknown.to_string().as_bytes(),true).is_err());
        let s=envelope_summary(&note);
        assert_eq!(s["oper_type"],4);assert_eq!(s["key_count"],4);assert_eq!(s["other_keys"],0);
        assert_eq!(s["data_present"],false);assert_eq!(s["synctime_present"],true);assert_eq!(s["trace_id_len"],0);
    }
    #[test]fn harmony_request_metadata_differs_from_accessory_response(){
        let request=serde_json::json!({"version":"14.2.0.400","oper_type":1,"synctime":0,"trace_id":"synthetic",
            "data":serde_json::json!({"deviceId":"synthetic-peer","usb_connection":false,"has_pin":false}).to_string()});
        assert_eq!(envelope(request.to_string().as_bytes(),false).unwrap().0,1);
        let mut bad=request;bad["version"]=true.into();assert!(envelope(bad.to_string().as_bytes(),false).is_err());
    }
    #[test]fn envelope_summary_is_payload_free(){
        let request=serde_json::json!({"version":"14.2.0.400","oper_type":3,"trace_id":"TRACE-SECRET-123",
            "data":serde_json::json!({"message":17,"payload":{"pin":"654321"}}).to_string()});
        let s=envelope_summary(&request);let text=s.to_string();
        assert_eq!(s["oper_type"],3);assert_eq!(s["version_len"],10);assert_eq!(s["message"],17);
        assert_eq!(s["payload_keys"],1);assert_eq!(s["inner_object"],true);
        assert!(!text.contains("TRACE-SECRET")&&!text.contains("654321"));
        let bad=envelope_summary(&serde_json::json!({"oper_type":3,"data":"not json"}));
        assert_eq!(bad["inner_json"],false);assert!(bad.get("message").is_none());
        let mut stream=Stream::new();assert_eq!(stream.pending_len(),0);
        let (head,tail)=b"{\"a\":1}{\"b\":2}".split_at(4);
        assert!(stream.feed(head).unwrap().is_empty());assert_eq!(stream.pending_len(),4);
        assert_eq!(stream.feed(tail).unwrap().len(),2);assert_eq!(stream.pending_len(),0);assert!(!stream.failed());
    }
}

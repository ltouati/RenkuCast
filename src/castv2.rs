// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

//! Minimal pure-Rust Google Cast (CASTV2) Protobuf wire codec (zero `protoc` / `prost`).

pub const MAX_CAST_FRAME_BYTES: usize = 64 * 1024;

pub const NS_CONNECTION: &str = "urn:x-cast:com.google.cast.tp.connection";
pub const NS_HEARTBEAT: &str = "urn:x-cast:com.google.cast.tp.heartbeat";
pub const NS_RECEIVER: &str = "urn:x-cast:com.google.cast.receiver";
pub const NS_MEDIA: &str = "urn:x-cast:com.google.cast.media";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastMessage {
    pub protocol_version: u32, // field 1 (varint, 0 = CASTV2_1_0)
    pub source_id: String,     // field 2 (len-delimited)
    pub destination_id: String,// field 3 (len-delimited)
    pub namespace: String,     // field 4 (len-delimited)
    pub payload_utf8: String,  // field 6 (len-delimited, payload_type field 5 = 0)
}

impl CastMessage {
    pub fn connect(source: &str, dest: &str) -> Self {
        Self {
            protocol_version: 0,
            source_id: source.to_string(),
            destination_id: dest.to_string(),
            namespace: NS_CONNECTION.to_string(),
            payload_utf8: r#"{"type":"CONNECT"}"#.to_string(),
        }
    }

    pub fn ping(source: &str, dest: &str) -> Self {
        Self {
            protocol_version: 0,
            source_id: source.to_string(),
            destination_id: dest.to_string(),
            namespace: NS_HEARTBEAT.to_string(),
            payload_utf8: r#"{"type":"PING"}"#.to_string(),
        }
    }

    pub fn encode_framed(&self) -> Result<Vec<u8>, String> {
        let approx = self.source_id.len()
            + self.destination_id.len()
            + self.namespace.len()
            + self.payload_utf8.len()
            + 32;
        if approx > MAX_CAST_FRAME_BYTES {
            return Err("CastMessage exceeds 64 KiB limit".into());
        }
        let mut body = Vec::with_capacity(approx);
        // Field 1: protocol_version (varint, tag = 1<<3 | 0 = 0x08)
        body.push(0x08);
        encode_varint(u64::from(self.protocol_version), &mut body);
        // Field 2: source_id
        encode_string_field(2, &self.source_id, &mut body);
        // Field 3: destination_id
        encode_string_field(3, &self.destination_id, &mut body);
        // Field 4: namespace
        encode_string_field(4, &self.namespace, &mut body);
        // Field 5: payload_type = 0 (STRING)
        body.push(5 << 3);
        body.push(0);
        // Field 6: payload_utf8
        encode_string_field(6, &self.payload_utf8, &mut body);

        if body.len() > MAX_CAST_FRAME_BYTES {
            return Err("CastMessage exceeds 64 KiB limit".into());
        }
        let mut framed = Vec::with_capacity(4 + body.len());
        framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
        framed.extend_from_slice(&body);
        Ok(framed)
    }

    pub fn decode_framed(framed: &[u8]) -> Result<Self, String> {
        if framed.len() < 4 {
            return Err("truncated CASTV2 length prefix".into());
        }
        let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        if len > MAX_CAST_FRAME_BYTES {
            return Err("CASTV2 frame exceeds 64 KiB cap".into());
        }
        if framed.len() < 4 + len {
            return Err("truncated CASTV2 body".into());
        }
        let body = &framed[4..4 + len];
        let mut pos = 0usize;
        let mut msg = CastMessage {
            protocol_version: 0,
            source_id: String::new(),
            destination_id: String::new(),
            namespace: String::new(),
            payload_utf8: String::new(),
        };

        while pos < body.len() {
            let (tag, next) = decode_varint(body, pos)?;
            pos = next;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match wire_type {
                0 => {
                    let (val, n) = decode_varint(body, pos)?;
                    pos = n;
                    if field_num == 1 {
                        msg.protocol_version =
                            u32::try_from(val).map_err(|_| "protocol_version overflow")?;
                    }
                }
                2 => {
                    let (slen, n) = decode_varint(body, pos)?;
                    pos = n;
                    let slen = usize::try_from(slen).map_err(|_| "field length overflow")?;
                    if pos.checked_add(slen).is_none_or(|e| e > body.len()) {
                        return Err("truncated protobuf bytes field".into());
                    }
                    let slice = &body[pos..pos + slen];
                    pos += slen;
                    if matches!(field_num, 2 | 3 | 4 | 6) {
                        let s = std::str::from_utf8(slice)
                            .map_err(|_| "invalid UTF-8 in CastMessage")?
                            .to_string();
                        match field_num {
                            2 => msg.source_id = s,
                            3 => msg.destination_id = s,
                            4 => msg.namespace = s,
                            6 => msg.payload_utf8 = s,
                            _ => {}
                        }
                    }
                }
                _ => return Err(format!("unsupported protobuf wire type {wire_type}")),
            }
        }
        Ok(msg)
    }
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if pos >= buf.len() {
            return Err("truncated varint".into());
        }
        let b = buf[pos];
        pos += 1;
        if shift == 63 && b > 1 {
            return Err("varint 10th-byte overflow".into());
        }
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
    Err("varint overflow".into())
}

fn encode_string_field(field: u8, s: &str, out: &mut Vec<u8>) {
    out.push((field << 3) | 2);
    encode_varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_cast_message() {
        let orig = CastMessage::connect("sender-0", "receiver-0");
        let bytes = orig.encode_framed().unwrap();
        let decoded = CastMessage::decode_framed(&bytes).unwrap();
        assert_eq!(orig, decoded);
    }

    #[test]
    fn rejects_oversized_frame_length() {
        let evil = [0x01, 0x00, 0x00, 0x00, 0x08, 0x00]; // 16 MiB claim
        assert!(CastMessage::decode_framed(&evil).is_err());
    }
}

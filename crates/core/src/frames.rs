//! The frames that cross the agent's WebSocket (`protocol/tunnel-transport`).
//!
//! One binary message is one frame: a type byte, a 4-byte big-endian stream
//! id, then the payload. A stream is one relayed call. Head frames carry JSON;
//! body frames carry raw bytes.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// Body bytes per frame. Well under the platform's 32 MiB message limit.
pub const CHUNK: usize = 256 * 1024;

const HEADER: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    RequestHead = 1,
    RequestBody = 2,
    RequestEnd = 3,
    ResponseHead = 4,
    ResponseBody = 5,
    ResponseEnd = 6,
    Error = 7,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::RequestHead,
            2 => Self::RequestBody,
            3 => Self::RequestEnd,
            4 => Self::ResponseHead,
            5 => Self::ResponseBody,
            6 => Self::ResponseEnd,
            7 => Self::Error,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub stream: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(kind: Kind, stream: u32, payload: Bytes) -> Self {
        Self { kind, stream, payload }
    }

    pub fn empty(kind: Kind, stream: u32) -> Self {
        Self::new(kind, stream, Bytes::new())
    }

    pub fn json<T: Serialize>(kind: Kind, stream: u32, value: &T) -> serde_json::Result<Self> {
        Ok(Self::new(kind, stream, Bytes::from(serde_json::to_vec(value)?)))
    }

    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(HEADER + self.payload.len());
        out.put_u8(self.kind as u8);
        out.put_u32(self.stream);
        out.extend_from_slice(&self.payload);
        out.freeze()
    }

    /// `None` for a message too short to be a frame or of an unknown kind.
    pub fn decode(message: Bytes) -> Option<Self> {
        if message.len() < HEADER {
            return None;
        }
        let kind = Kind::from_byte(message[0])?;
        let stream = u32::from_be_bytes([message[1], message[2], message[3], message[4]]);
        Some(Self {
            kind,
            stream,
            payload: message.slice(HEADER..),
        })
    }
}

/// What the edge sends to start a call: the request the shard built, credential attached.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RequestHead {
    pub method: String,
    /// Scheme and host of the provider, pinned on the connection by the control plane.
    pub origin: String,
    /// Path and query, starting with `/`.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// The agent's time from starting the provider call to its response headers, in ms.
    pub provider_ms: f64,
}

/// Why the agent could not complete a call. A code, never request contents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_survives_encode_and_decode() {
        let frame = Frame::new(Kind::ResponseBody, 0x0102_0304, Bytes::from_static(b"abc"));
        let wire = frame.encode();
        assert_eq!(&wire[..5], &[5, 1, 2, 3, 4]);
        assert_eq!(Frame::decode(wire), Some(frame));
    }

    #[test]
    fn a_short_or_unknown_message_is_not_a_frame() {
        assert_eq!(Frame::decode(Bytes::from_static(&[1, 0, 0, 0])), None);
        assert_eq!(Frame::decode(Bytes::from_static(&[9, 0, 0, 0, 1])), None);
    }

    #[test]
    fn the_request_head_uses_the_wire_names() {
        let head: RequestHead = serde_json::from_str(
            r#"{"method":"GET","origin":"https://api.example.com","path":"/v1/x?y=1","headers":[["accept","*/*"]],"hasBody":false}"#,
        )
        .unwrap();
        assert_eq!(head.origin, "https://api.example.com");
        assert!(!head.has_body);
    }
}

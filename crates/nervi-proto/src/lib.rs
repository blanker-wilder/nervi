//! The Nervi wire protocol: what travels on the one WebSocket between `nervi-agent` and `nervi-hub`.
//!
//! Every binary message is one frame: `[type u8][channel u32 big-endian][payload]`.
//! Channel 0 carries JSON-RPC (`Rpc`) and agent-to-hub events (`Event`); the other channels carry console bytes,
//! captures and proxied TCP, one channel per stream.

pub mod rpc;

use std::fmt;

/// Bytes before the payload: one type byte and a four-byte channel.
pub const HEADER_LEN: usize = 5;

/// The control channel: JSON-RPC requests and responses, and events.
pub const CONTROL_CHANNEL: u32 = 0;

/// Largest payload a frame may carry. A peer sending more is broken or hostile; the frame is refused.
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// What a frame is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Opens a stream on a channel (the payload says what: a console, a capture, a TCP target).
    Open = 1,
    /// Bytes of an open stream.
    Data = 2,
    /// A terminal was resized (the payload is `cols u16 BE, rows u16 BE`).
    Resize = 3,
    /// Closes a stream; the payload is the reason, as text, so a viewer can be told why.
    Close = 4,
    /// A JSON-RPC request or response (channel 0).
    Rpc = 5,
    /// An event pushed by the agent: a state change, telemetry (channel 0).
    Event = 6,
}

impl FrameType {
    pub fn from_byte(byte: u8) -> Result<Self, DecodeError> {
        match byte {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Resize),
            4 => Ok(Self::Close),
            5 => Ok(Self::Rpc),
            6 => Ok(Self::Event),
            other => Err(DecodeError::UnknownType(other)),
        }
    }
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameType,
    pub channel: u32,
    pub payload: Vec<u8>,
}

/// Why bytes could not become a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than a header.
    TooShort(usize),
    /// A type byte the protocol does not define.
    UnknownType(u8),
    /// A payload over [`MAX_PAYLOAD`].
    TooLarge(usize),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(
                f,
                "frame of {n} bytes is shorter than its {HEADER_LEN}-byte header"
            ),
            Self::UnknownType(t) => write!(f, "unknown frame type {t}"),
            Self::TooLarge(n) => write!(
                f,
                "payload of {n} bytes is over the {MAX_PAYLOAD}-byte limit"
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

impl Frame {
    pub fn new(kind: FrameType, channel: u32, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            channel,
            payload: payload.into(),
        }
    }

    /// The frame as bytes, ready for one binary WebSocket message.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(self.kind as u8);
        out.extend_from_slice(&self.channel.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// One binary WebSocket message as a frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::TooShort(bytes.len()));
        }
        let kind = FrameType::from_byte(bytes[0])?;
        let channel = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let payload = &bytes[HEADER_LEN..];
        if payload.len() > MAX_PAYLOAD {
            return Err(DecodeError::TooLarge(payload.len()));
        }
        Ok(Self {
            kind,
            channel,
            payload: payload.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [FrameType; 6] = [
        FrameType::Open,
        FrameType::Data,
        FrameType::Resize,
        FrameType::Close,
        FrameType::Rpc,
        FrameType::Event,
    ];

    #[test]
    fn every_type_round_trips() {
        for kind in ALL {
            let frame = Frame::new(kind, 0xDEAD_BEEF, b"hello".to_vec());
            assert_eq!(Frame::decode(&frame.encode()), Ok(frame));
        }
    }

    #[test]
    fn empty_payload_round_trips() {
        let frame = Frame::new(FrameType::Close, 7, Vec::new());
        assert_eq!(frame.encode().len(), HEADER_LEN);
        assert_eq!(Frame::decode(&frame.encode()), Ok(frame));
    }

    #[test]
    fn channel_is_big_endian_after_the_type() {
        let bytes = Frame::new(FrameType::Data, 0x0102_0304, vec![9]).encode();
        assert_eq!(bytes, [2, 1, 2, 3, 4, 9]);
    }

    #[test]
    fn binary_payload_survives() {
        let payload: Vec<u8> = (0..=255).collect();
        let frame = Frame::new(FrameType::Data, CONTROL_CHANNEL + 1, payload);
        assert_eq!(Frame::decode(&frame.encode()), Ok(frame));
    }

    #[test]
    fn short_input_is_refused() {
        for n in 0..HEADER_LEN {
            assert_eq!(Frame::decode(&vec![1; n]), Err(DecodeError::TooShort(n)));
        }
    }

    #[test]
    fn unknown_types_are_refused() {
        for byte in [0u8, 7, 255] {
            assert_eq!(
                Frame::decode(&[byte, 0, 0, 0, 0]),
                Err(DecodeError::UnknownType(byte))
            );
        }
    }

    #[test]
    fn oversized_payload_is_refused() {
        let mut bytes = vec![2, 0, 0, 0, 1];
        bytes.resize(HEADER_LEN + MAX_PAYLOAD + 1, 0);
        assert_eq!(
            Frame::decode(&bytes),
            Err(DecodeError::TooLarge(MAX_PAYLOAD + 1))
        );
    }
}

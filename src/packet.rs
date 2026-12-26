//! MQTT 3.1.1 control packets: the fixed header, the remaining-length
//! encoding, and the seven packets a Location meets. A body is read and
//! written through codec's byte cursor and writer; MQTT's length-prefixed
//! string and binary data are [`Mqtt`] and [`MqttWrite`] over them, and
//! the remaining length is codec's varint.
//!
//! What is not here: wills, retained-message state, `QoS` 2's four-way
//! handshake. A Location publishes at `QoS` 0 or 1 and subscribes at the same;
//! exactly-once is a Journey's business, not a packet's (ADR-0013 4c).

use std::borrow::Cow;
use std::io::{Read, Write};

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::{MAX_BODY, ceiling};
use transport::Zeroizing;
use transport::error::{Result, classify, fitting, protocol_error};

/// The most a remaining length may say: four bytes of seven bits.
const MAX_REMAINING: usize = 268_435_455;

/// One application message, as PUBLISH carries it: borrowed where it is
/// written, so a Message is never copied to be sent, and owned where it
/// was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publish<'a> {
    pub topic: Cow<'a, str>,
    pub qos: u8,
    pub retain: bool,
    /// Present at `QoS` 1 and above.
    pub id: Option<u16>,
    pub payload: Cow<'a, [u8]>,
}

/// The control packets this transport speaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Connect {
        client_id: String,
        /// Whether the broker discards the session when the connection
        /// ends; a kept session is what unacknowledged `QoS` 1 deliveries
        /// are sent again from when the client reconnects.
        clean_session: bool,
        username: Option<String>,
        password: Option<Zeroizing<Vec<u8>>>,
        keep_alive: u16,
    },
    ConnAck {
        session_present: bool,
        code: u8,
    },
    Publish(Publish<'a>),
    PubAck(u16),
    Subscribe {
        id: u16,
        filters: Vec<(String, u8)>,
    },
    SubAck {
        id: u16,
        codes: Vec<u8>,
    },
    PingReq,
    PingResp,
    Disconnect,
}

/// Encode `packet` as bytes on the wire.
///
/// # Errors
/// A body over [`MAX_REMAINING`], or a string over 65535 bytes.
pub fn encode(packet: &Packet<'_>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let head = match packet {
        Packet::Connect {
            client_id,
            clean_session,
            username,
            password,
            keep_alive,
        } => {
            body.string("MQTT")?.byte(4);
            let mut flags = if *clean_session { 0x02 } else { 0 };
            if username.is_some() {
                flags |= 0x80;
            }
            if password.is_some() {
                flags |= 0x40;
            }
            body.byte(flags).u16_be(*keep_alive).string(client_id)?;
            if let Some(name) = username {
                body.string(name)?;
            }
            if let Some(secret) = password {
                body.binary(secret)?;
            }
            0x10
        }
        Packet::ConnAck {
            session_present,
            code,
        } => {
            body.byte(u8::from(*session_present)).byte(*code);
            0x20
        }
        Packet::Publish(publish) => {
            // The topic and the id beside the payload, known before a byte
            // is written; a size past usize is refused below as over MQTT.
            body.reserve(
                publish
                    .payload
                    .len()
                    .saturating_add(publish.topic.len())
                    .saturating_add(4),
            );
            body.string(&publish.topic)?;
            if publish.qos > 0 {
                body.u16_be(publish.id.unwrap_or(1));
            }
            body.bytes(&publish.payload);
            0x30 | (publish.qos.min(2) << 1) | u8::from(publish.retain)
        }
        Packet::PubAck(id) => {
            body.u16_be(*id);
            0x40
        }
        Packet::Subscribe { id, filters } => {
            body.u16_be(*id);
            for (filter, qos) in filters {
                body.string(filter)?.byte(*qos);
            }
            0x82
        }
        Packet::SubAck { id, codes } => {
            body.u16_be(*id).bytes(codes);
            0x90
        }
        Packet::PingReq => 0xc0,
        Packet::PingResp => 0xd0,
        Packet::Disconnect => 0xe0,
    };
    if body.len() > MAX_REMAINING {
        return Err(protocol_error("a packet over what MQTT can frame"));
    }
    // The remaining length is a varint of at most four bytes, which
    // MAX_REMAINING holds it to, so the head is five bytes at most.
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    out.byte(head).varint(body.len() as u64).bytes(&body);
    Ok(out)
}

/// Write `packet` to `writer` and flush it: the one way a client and a
/// session put a packet on the wire.
///
/// # Errors
/// As [`encode`], or where the peer went away.
pub fn write(writer: &mut impl Write, packet: &Packet<'_>) -> Result<()> {
    writer
        .write_all(&encode(packet)?)
        .map_err(|e| classify("writing a packet", &e))?;
    writer
        .flush()
        .map_err(|e| classify("flushing a packet", &e))
}

/// Read one packet, or `None` when the peer closed between packets.
///
/// # Errors
/// A connection that closes mid-packet, a malformed length, or a packet type
/// this transport does not speak.
pub fn read(reader: &mut impl Read) -> Result<Option<Packet<'static>>> {
    let mut head = [0u8; 1];
    let first = reader
        .read(&mut head)
        .map_err(|e| classify("reading the fixed header", &e))?;
    if first == 0 {
        return Ok(None);
    }
    let remaining = remaining_length(reader)?;
    // The protocol allows 256 MiB; what the peer says is held to what Xmip
    // reads in one body before a byte of it is allocated.
    ceiling::within(remaining, MAX_BODY, "Xmip reads in one body")?;
    // Held as it arrives, never to the length claimed before it.
    let body = net::read::exact(reader, remaining, "the packet body")?;
    let [kind] = head;
    decode(kind, &body).map(Some)
}

/// The remaining length: seven bits a byte, low first, in four bytes at
/// most.
fn remaining_length(reader: &mut impl Read) -> Result<usize> {
    let mut remaining = 0usize;
    for shift in [0, 7, 14, 21] {
        let mut byte = [0u8; 1];
        reader
            .read_exact(&mut byte)
            .map_err(|e| classify("reading the remaining length", &e))?;
        let [value] = byte;
        remaining |= usize::from(value & 0x7f) << shift;
        if value & 0x80 == 0 {
            return Ok(remaining);
        }
    }
    Err(protocol_error("a remaining length over four bytes"))
}

fn decode(head: u8, body: &[u8]) -> Result<Packet<'static>> {
    let mut cursor = Cursor::new(body);
    match head >> 4 {
        1 => {
            let name = cursor.string()?;
            let level = cursor.byte()?;
            if name != "MQTT" || level != 4 {
                return Err(protocol_error("a CONNECT that is not MQTT 3.1.1"));
            }
            let flags = cursor.byte()?;
            if flags & 0xc0 == 0x40 {
                return Err(protocol_error(
                    "a CONNECT with a password and no user name (MQTT 3.1.1 section 3.1.2.9)",
                ));
            }
            let keep_alive = cursor.u16_be()?;
            let client_id = cursor.string()?;
            if flags & 0x04 != 0 {
                cursor.string()?;
                cursor.binary()?;
            }
            let username = if flags & 0x80 != 0 {
                Some(cursor.string()?)
            } else {
                None
            };
            let password = if flags & 0x40 != 0 {
                Some(Zeroizing::new(cursor.binary()?.to_vec()))
            } else {
                None
            };
            Ok(Packet::Connect {
                client_id,
                clean_session: flags & 0x02 != 0,
                username,
                password,
                keep_alive,
            })
        }
        2 => Ok(Packet::ConnAck {
            session_present: cursor.byte()? & 1 == 1,
            code: cursor.byte()?,
        }),
        3 => {
            let qos = (head >> 1) & 0x03;
            let topic = cursor.string()?;
            let id = if qos > 0 {
                Some(cursor.u16_be()?)
            } else {
                None
            };
            Ok(Packet::Publish(Publish {
                topic: Cow::Owned(topic),
                qos,
                retain: head & 1 == 1,
                id,
                payload: Cow::Owned(cursor.take_rest().to_vec()),
            }))
        }
        4 => Ok(Packet::PubAck(cursor.u16_be()?)),
        8 => {
            let id = cursor.u16_be()?;
            let mut filters = Vec::new();
            while !cursor.is_empty() {
                let filter = cursor.string()?;
                filters.push((filter, cursor.byte()?));
            }
            Ok(Packet::Subscribe { id, filters })
        }
        9 => Ok(Packet::SubAck {
            id: cursor.u16_be()?,
            codes: cursor.take_rest().to_vec(),
        }),
        12 => Ok(Packet::PingReq),
        13 => Ok(Packet::PingResp),
        14 => Ok(Packet::Disconnect),
        other => Err(protocol_error(format!(
            "a control packet of type {other} this transport does not speak"
        ))),
    }
}

/// MQTT's own fields, read off codec's cursor: binary data and the UTF-8
/// string, each behind a two-byte big-endian length.
pub trait Mqtt<'a> {
    /// The next binary data.
    ///
    /// # Errors
    /// The length or the data runs past the packet.
    fn binary(&mut self) -> Result<&'a [u8]>;

    /// The next UTF-8 string.
    ///
    /// # Errors
    /// The string runs past the packet, or is not UTF-8.
    fn string(&mut self) -> Result<String>;
}

impl<'a> Mqtt<'a> for Cursor<'a> {
    fn binary(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(self.u16_be()?);
        Ok(self.take(length)?)
    }

    fn string(&mut self) -> Result<String> {
        str::from_utf8(self.binary()?)
            .map(str::to_owned)
            .map_err(|e| protocol_error(format!("a string that is not UTF-8: {e}")))
    }
}

/// MQTT's own fields, written beside codec's writer.
pub trait MqttWrite {
    /// `data` behind its two-byte length.
    ///
    /// # Errors
    /// Data over 65535 bytes.
    fn binary(&mut self, data: &[u8]) -> Result<&mut Self>;

    /// `text` as a UTF-8 string behind its two-byte length.
    ///
    /// # Errors
    /// A string over 65535 bytes.
    fn string(&mut self, text: &str) -> Result<&mut Self>;
}

impl MqttWrite for Vec<u8> {
    fn binary(&mut self, data: &[u8]) -> Result<&mut Self> {
        let length: u16 = fitting(data.len(), "a string over 65535 bytes")?;
        Ok(self.u16_be(length).bytes(data))
    }

    fn string(&mut self, text: &str) -> Result<&mut Self> {
        self.binary(text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn round_trip(packet: &Packet<'_>) {
        let bytes = encode(packet).expect("encode");
        let back = read(&mut bytes.as_slice()).expect("read").expect("one");
        assert_eq!(&back, packet);
    }

    #[test]
    fn every_packet_round_trips() {
        round_trip(&Packet::Connect {
            client_id: "xmip".into(),
            clean_session: false,
            username: Some("u".into()),
            password: Some(Zeroizing::new(b"p".to_vec())),
            keep_alive: 30,
        });
        round_trip(&Packet::Connect {
            client_id: String::new(),
            clean_session: true,
            username: None,
            password: None,
            keep_alive: 0,
        });
        round_trip(&Packet::ConnAck {
            session_present: true,
            code: 0,
        });
        round_trip(&Packet::Publish(Publish {
            topic: "a/b".into(),
            qos: 1,
            retain: true,
            id: Some(7),
            payload: vec![1, 2, 3].into(),
        }));
        round_trip(&Packet::Publish(Publish {
            topic: "a".into(),
            qos: 0,
            retain: false,
            id: None,
            payload: Cow::Borrowed(&[]),
        }));
        round_trip(&Packet::PubAck(9));
        round_trip(&Packet::Subscribe {
            id: 3,
            filters: vec![("a/#".into(), 1), ("b".into(), 0)],
        });
        round_trip(&Packet::SubAck {
            id: 3,
            codes: vec![1, 0],
        });
        round_trip(&Packet::PingReq);
        round_trip(&Packet::PingResp);
        round_trip(&Packet::Disconnect);
    }

    #[test]
    fn a_long_body_takes_a_long_remaining_length() {
        let publish = Packet::Publish(Publish {
            topic: "t".into(),
            qos: 0,
            retain: false,
            id: None,
            payload: vec![0x2a; 70_000].into(),
        });
        let bytes = encode(&publish).expect("encode");
        assert_eq!(bytes[1] & 0x80, 0x80, "continues");
        assert_eq!(bytes.len(), 1 + 3 + 3 + 70_000);
        round_trip(&publish);
    }

    #[test]
    fn malformed_packets_are_refused() {
        assert_matches!(read(&mut &[][..]), Ok(None));
        assert_matches!(read(&mut &[0x30, 0x05, 0x00][..]), Err(_), "mid-packet");
        assert_matches!(
            read(&mut &[0x30, 0x80, 0x80, 0x80, 0x80, 0x01][..]),
            Err(_),
            "five length bytes"
        );
        assert_matches!(read(&mut &[0x50, 0x00][..]), Err(_), "PUBREC");
        let error = read(&mut &[0x30, 0x02, 0x00, 0x05][..]).expect_err("past");
        assert!(error.message.contains("runs past"), "{}", error.message);
        assert!(!error.retryable);
        assert_matches!(
            read(&mut &[0x10, 0x08, 0x00, 0x04, b'M', b'Q', b'T', b'T', 3, 0][..]),
            Err(_),
            "3.1"
        );
    }

    #[test]
    fn a_remaining_length_over_the_body_ceiling_is_refused_before_allocating() {
        // Five bytes said 268 435 455 and were answered with a vector that
        // size before the read found nothing behind them.
        let hostile = [0x30, 0xff, 0xff, 0xff, 0x7f];
        let error = read(&mut &hostile[..]).expect_err("over");
        assert_eq!(
            error.message,
            format!("268435455 bytes is over the {MAX_BODY} Xmip reads in one body")
        );
        assert!(!error.retryable);
    }
}

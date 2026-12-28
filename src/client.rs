//! The client's side of one connection to a broker.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::BufReader;
use std::net::Shutdown;
use std::time::Duration;

use transport::connected::{self, ClientSettings, Reading, Writing};
use transport::error::{Result, protocol_error};
use transport::pool::{Pooled, alive};
use transport::subscription::Subscribed;
use transport::{Login, Zeroizing};

use crate::packet::{Packet, Publish, read, write};

/// What a Location presents when it connects: its client identifier, and
/// the login where the broker asks for one, its password the Location's
/// secret. An empty password is sent as none, which MQTT 3.1.1 allows
/// beside a user name.
#[derive(Clone, Debug, Default)]
pub struct Presented {
    pub client_id: String,
    pub login: Option<Login>,
}

/// One connected client: publishes, subscribes, takes what the broker sends.
/// Kept between publishes while the broker keeps it open: CONNECT says no
/// keep-alive, so an idle client is never timed out.
#[derive(Debug)]
pub struct Client {
    reader: BufReader<Reading>,
    writer: Writing,
    next_id: u16,
    /// What the broker delivered before it answered SUBSCRIBE: a kept
    /// session's, sent again as this client reconnects (3.1.1, 3.8.4).
    ahead: VecDeque<Publish<'static>>,
}

impl Client {
    /// Connect to `broker` on a clean session and complete the CONNECT
    /// handshake.
    ///
    /// # Errors
    /// Where the broker refused the connection or could not be reached.
    pub fn connect(broker: &str, presented: &Presented, timeout: Option<Duration>) -> Result<Self> {
        Self::secured(broker, presented, timeout, None)
    }

    /// Connect to `broker` keeping the session the client id names, where
    /// it names one: the broker sends again, with DUP, every `QoS` 1
    /// delivery this client had not acknowledged when it reconnects. An
    /// empty client id can only have a clean session (MQTT 3.1.1, 3.1.3.1).
    ///
    /// # Errors
    /// Where the broker refused the connection or could not be reached.
    pub fn connect_keeping_session(
        broker: &str,
        presented: &Presented,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::open(
            broker,
            presented,
            (timeout, None),
            presented.client_id.is_empty(),
        )
    }

    /// [`Client::connect`], in TLS as `guard` says where there is one: the
    /// login is said once the broker's certificate is checked.
    ///
    /// # Errors
    /// As [`Client::connect`], and where TLS could not be agreed.
    pub fn secured(
        broker: &str,
        presented: &Presented,
        timeout: Option<Duration>,
        guard: Option<&ClientSettings>,
    ) -> Result<Self> {
        Self::open(broker, presented, (timeout, guard), true)
    }

    pub(crate) fn open(
        broker: &str,
        presented: &Presented,
        (timeout, guard): (Option<Duration>, Option<&ClientSettings>),
        clean_session: bool,
    ) -> Result<Self> {
        let (reader, writer) = connected::connect(broker, timeout, guard)?;
        let mut client = Self {
            reader,
            writer,
            next_id: 0,
            ahead: VecDeque::new(),
        };
        let login = presented.login.as_ref();
        write(
            &mut client.writer,
            &Packet::Connect {
                client_id: presented.client_id.clone(),
                clean_session,
                username: login.map(|login| login.user.clone()),
                password: login
                    .filter(|login| !login.password.is_empty())
                    .map(|login| Zeroizing::new(login.password.as_bytes().to_vec())),
                keep_alive: 0,
            },
        )?;
        match read(&mut client.reader)? {
            Some(Packet::ConnAck { code: 0, .. }) => Ok(client),
            Some(Packet::ConnAck { code, .. }) => Err(protocol_error(format!(
                "the broker refused the connection with code {code}"
            ))),
            _ => Err(protocol_error("the broker did not answer CONNECT")),
        }
    }

    /// Publish `payload` on `topic` at `qos`, waiting for the PUBACK at `QoS` 1.
    ///
    /// # Errors
    /// Where the broker went away, or acknowledged another packet.
    pub fn publish(&mut self, topic: &str, payload: &[u8], qos: u8) -> Result<()> {
        let id = (qos > 0).then(|| self.take_id());
        write(
            &mut self.writer,
            &Packet::Publish(Publish {
                topic: Cow::Borrowed(topic),
                qos,
                retain: false,
                id,
                payload: Cow::Borrowed(payload),
            }),
        )?;
        if let Some(id) = id {
            match self.read_while_serving()? {
                Some(Packet::PubAck(acked)) if acked == id => {}
                Some(Packet::PubAck(_)) => {
                    return Err(protocol_error("a PUBACK for another packet"));
                }
                _ => return Err(protocol_error("the broker did not acknowledge")),
            }
        }
        Ok(())
    }

    /// Subscribe to `filter` at `qos`, waiting for the SUBACK.
    /// What the broker delivers before it is kept for
    /// [`Client::next_publish`].
    ///
    /// # Errors
    /// Where the broker refused the subscription or went away.
    pub fn subscribe(&mut self, filter: &str, qos: u8) -> Result<()> {
        let id = self.take_id();
        write(
            &mut self.writer,
            &Packet::Subscribe {
                id,
                filters: vec![(filter.to_string(), qos)],
            },
        )?;
        loop {
            match self.read_while_serving()? {
                Some(Packet::Publish(early)) => self.ahead.push_back(early),
                Some(Packet::SubAck { id: acked, codes }) if acked == id => {
                    if codes.first().is_some_and(|c| *c == 0x80) {
                        return Err(protocol_error(format!("the broker refused {filter}")));
                    }
                    return Ok(());
                }
                _ => return Err(protocol_error("the broker did not answer SUBSCRIBE")),
            }
        }
    }

    /// The next message the broker delivers, or `None` when it
    /// disconnected. Not acknowledged: a `QoS` 1 delivery waits for
    /// [`Client::puback`].
    ///
    /// # Errors
    /// Where the connection broke, or nothing arrived before the timeout.
    pub fn next_publish(&mut self) -> Result<Option<Publish<'static>>> {
        if let Some(early) = self.ahead.pop_front() {
            return Ok(Some(early));
        }
        match self.read_while_serving()? {
            Some(Packet::Publish(publish)) => Ok(Some(publish)),
            _ => Ok(None),
        }
    }

    /// PUBACK the `QoS` 1 delivery under packet identifier `id`: the broker
    /// is done with it.
    ///
    /// # Errors
    /// Where the broker went away.
    pub fn puback(&mut self, id: u16) -> Result<()> {
        write(&mut self.writer, &Packet::PubAck(id))
    }

    /// Close the connection without DISCONNECT, so the broker keeps what
    /// this client had not acknowledged for when it reconnects; the client
    /// is no longer [`Pooled::usable`].
    pub fn let_go(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a connection the broker already closed is let go all the same"
        )]
        let _ = self.writer.socket().shutdown(Shutdown::Both);
    }

    /// Read the next packet that is not a ping, answering the pings.
    fn read_while_serving(&mut self) -> Result<Option<Packet<'static>>> {
        loop {
            match read(&mut self.reader)? {
                Some(Packet::PingReq) => write(&mut self.writer, &Packet::PingResp)?,
                Some(Packet::PingResp) => {}
                Some(Packet::Disconnect) | None => return Ok(None),
                other => return Ok(other),
            }
        }
    }

    fn take_id(&mut self) -> u16 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }
}

impl Pooled for Client {
    /// While the broker has not closed the connection.
    fn usable(&mut self) -> bool {
        alive(self.writer.socket())
    }
}

impl Subscribed for Client {
    fn more(&mut self) -> bool {
        !self.ahead.is_empty() || connected::come(&mut self.reader)
    }

    fn reads(&self) -> Result<net::reads::Reads> {
        connected::reads(&self.reader)
    }
}

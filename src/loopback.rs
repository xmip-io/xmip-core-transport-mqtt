//! Both ends of the `mqtt` technology on one machine: its loopback, the far
//! end that takes one publish, and the near end that makes it.

use std::net::TcpListener;

use transport::error::{Result, protocol_error};
use transport::listening::{Accepting, Listening};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Taken, Transport};

use crate::MqttTransport;

impl MqttTransport {
    /// Both ends on this machine: an ephemeral local port, the loopback
    /// timeout, one topic called `probe`.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0", "probe").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Accepting for MqttTransport {
    fn take_one(self, listener: &TcpListener) -> Result<Taken> {
        let mut session = self.accept_one(listener)?;
        session
            .next_publish()?
            .ok_or_else(|| protocol_error("the client disconnected without publishing"))
    }
}

impl Loopback for MqttTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "the broker delivers it and names no sender; the peer is the broker",
        )
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Listening::new(self.clone(), self.bind()?)))
    }

    /// A fresh client to `address`, publishing at this transport's `QoS` on
    /// its topic, and the publish acknowledged before it returns.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self {
            broker: address.to_string(),
            ..self.clone()
        }
        .send(&format!("mqtt://{address}/{}", self.topic), payload)
    }
}

//! The `mqtt` technology built from what a Location declares.

use transport::configured::client_tls;
use transport::error::{Result, TransportError};
use transport::{Configured, Login, NodeStart, destination};
use xcore::settings::{Read, Settings};

use crate::{MqttTransport, client_id, declaration};

impl Configured for MqttTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The topic setting: the address names only the broker.
    fn own_target(_address: &str) -> &str {
        destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// The node whose subscription presents one identifier across its starts.
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.node = Some(node.clone());
        Ok(self)
    }

    /// The Location its subscription's identifier and group are made of.
    fn at_location(mut self, location: &str) -> Self {
        self.location = location.to_string();
        self
    }

    /// The password is not a setting: it is the secret the Location names,
    /// never its table; the login is built without it.
    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address, settings.text("topic"));
        if let Some(qos) = settings.optional_integer("qos") {
            // The declaration holds it at 0 or 1.
            transport = transport.at_qos(u8::try_from(qos).unwrap_or(1));
        }
        transport.shared = settings.optional_boolean("shared").unwrap_or(false);
        if transport.shared && transport.topic.starts_with(client_id::SHARE) {
            return Err(TransportError::permanent(
                "\"shared\" makes the topic a shared subscription, and the topic names one \
                 already: leave one of the two out",
            ));
        }
        transport.client_id = settings.optional_text("client_id").map(str::to_string);
        transport.login = settings
            .optional_text("username")
            .map(|user| Login::new(user, ""));
        transport.guard = client_tls(settings);
        Ok(transport)
    }

    /// CONNECT presents a user name and its password.
    const FRAMES: &'static [transport::Frame] = &[transport::Frame::Login];

    /// The password the identity presents, beside the user name a Party's
    /// identity names, else the Location's `username`, read at each
    /// connection. MQTT 3.1.1 sends no password without a user name
    /// (section 3.1.2.9), so the Location's own secret named without one is
    /// refused.
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        self.login = transport::presenting::login_for(self.login.take(), &presenting, "username")?;
        self.presenting = Some(presenting);
        Ok(self)
    }
}

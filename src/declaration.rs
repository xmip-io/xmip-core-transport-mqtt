//! This technology's declaration: the transport guide's "The declaration",
//! `module/core/capability/transport/doc/adding-a-transport.md`.

use xcore::settings::{Applies, Fixed, Kind, Presence, Setting, Settings};

/// Every setting a Location takes beyond its address, the broker,
/// `host:1883`, both sides connect to. The password is the secret the
/// Location names, never a setting.
pub const SETTINGS: &Settings = &Settings {
    technology: env!("CARGO_PKG_NAME"),
    settings: &[
        Setting {
            name: "topic",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "What a Receive Location subscribes to, or a Send Location publishes to.",
            applies: Applies::Both,
        },
        Setting {
            name: "qos",
            kind: Kind::Integer {
                minimum: 0,
                maximum: 1,
            },
            presence: Presence::Optional,
            meaning: "The quality of service published and subscribed at; 1 when left out.",
            applies: Applies::Both,
        },
        Setting {
            name: "shared",
            kind: Kind::Boolean,
            presence: Presence::Default(Fixed::Boolean(false)),
            meaning: "Share one subscription between every node running this Location, so each \
                      message goes to one of them, on a broker that offers shared \
                      subscriptions; a broker sends no retained message to one. Every node \
                      receives every message when left out.",
            applies: Applies::Receive,
        },
        Setting {
            name: "client_id",
            kind: Kind::Text,
            presence: Presence::Optional,
            meaning: "The client identifier this Location presents, on one node alone; \
                      derived for each connection when left out.",
            applies: Applies::Both,
        },
        Setting {
            name: "username",
            kind: Kind::Text,
            presence: Presence::Optional,
            meaning: "The user name presented when connecting, its password the Location's \
                      secret.",
            applies: Applies::Both,
        },
        transport::TLS,
        transport::TLS_NAME,
        transport::configured::timeout(
            Applies::Both,
            None,
            "How long a peer that stops mid-packet is waited on, and how long a \
             receive waits for a first message; unbounded when left out.",
        ),
    ],
};

/// This technology's schemes, as [`transport::Configured::SCHEMES`] defines
/// them.
pub const SCHEMES: &[&str] = &["mqtt"];

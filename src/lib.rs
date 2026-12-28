#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that arrive as MQTT application messages. One PUBLISH is one
//! Stream, the topic kept beside it.
//!
//! MQTT is the sensor's protocol: a broker in the middle, clients that publish
//! and subscribe by topic, over TCP on port 1883. A Receive Location connects
//! to the broker, subscribes to a filter and takes what the broker delivers;
//! a Send Location connects and publishes. [`Session`] is one client's
//! worth of broker, the far end a test stands up (ADR-0051); no Location
//! accepts clients through it.
//!
//! A `QoS` 1 delivery is acknowledged after the runtime's receive cycle:
//! PUBACK when it accepted it, and when it refused it too — MQTT 3.1.1 has
//! no rejection, so a refused delivery is consumed and not sent again;
//! when the cycle failed, no PUBACK, and the subscription's connection is
//! let go, so the broker sends it again, with DUP, when the next receive
//! reconnects to the session the client id keeps. A `QoS` 0 delivery is
//! at-most-once: the protocol has no acknowledgement for it, and the
//! broker keeps nothing to send again.
//!
//! A Receive Location's subscription and a Send Location's publisher never
//! present the same client identifier, nor do two nodes, two Locations or two
//! connections:
//! each is derived ([`client_id`]), or is the `client_id` the Location sets.
//!
//! What is here is MQTT 3.1.1 at `QoS` 0 and 1. `QoS` 2 is a Journey's
//! exactly-once wearing a packet's clothes (ADR-0013 4c) and is not spoken.
//! The connection is in Xmip's TLS where the Location asks
//! (`transport::connected`; ADR-0033).
//!
//! The origin URI carries what the packet knew:
//! `mqtt://broker/topic?qos=1`.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "default")]
pub mod client_id;
#[cfg(feature = "default")]
mod configured;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
pub mod packet;
#[cfg(feature = "default")]
pub mod session;

#[cfg(feature = "default")]
use std::borrow::Cow;
#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::{Client, Presented};
#[cfg(feature = "default")]
use client_id::Side;
#[cfg(feature = "default")]
use net::Target;
#[cfg(feature = "default")]
pub use packet::{Packet, Publish};
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::connected::ClientSettings;
#[cfg(feature = "default")]
use transport::error::Result;
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Directions, Login, Pool, Transport, Verdict};
#[cfg(feature = "default")]
use transport::{Configured, NodeStart, destination, socket};
#[cfg(feature = "default")]
use xcore::lock::Locked;

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct MqttTransport {
    broker: String,
    topic: String,
    qos: u8,
    /// The client identifier the configuration names, where it names one;
    /// else each connection's is derived ([`client_id`]).
    client_id: Option<String>,
    /// Held by a send while a `client_id` is set: one connection presents
    /// it, so sends take turns on it.
    turn: Arc<Mutex<()>>,
    /// The start of the node this serves, once the runtime said which.
    node: Option<NodeStart>,
    /// The Location this serves, once the runtime said which.
    location: String,
    /// Whether the nodes running the Location share one subscription.
    shared: bool,
    login: Option<Login>,
    /// The identity its Location presents — its own secret or a Party's
    /// `password` identity — whose password the login presents, read at
    /// each connection (ADR-0019, amendments 2026-10-29 and 2026-12-03).
    presenting: Option<transport::Presenting>,
    timeout: Option<Duration>,
    /// Xmip's TLS to the server, where the Location asks for it.
    guard: Option<ClientSettings>,
    /// The clients a send publishes on, connected once per broker and kept.
    clients: Pool<Client>,
    /// The client a receive takes from, connected and subscribed on the
    /// first receive and kept subscribed.
    subscriptions: Pool<Client>,
}

#[cfg(feature = "default")]
impl MqttTransport {
    /// Speak to the broker at `broker` about `topic`.
    #[must_use]
    pub fn new(broker: impl Into<String>, topic: impl Into<String>) -> Self {
        Self {
            broker: broker.into(),
            topic: topic.into(),
            qos: 1,
            client_id: None,
            turn: Arc::default(),
            node: None,
            location: String::new(),
            shared: false,
            login: None,
            presenting: None,
            timeout: None,
            guard: None,
            clients: Pool::new(),
            subscriptions: Pool::new(),
        }
    }

    /// Publish and subscribe at `qos`, 0 or 1.
    #[must_use]
    const fn at_qos(mut self, qos: u8) -> Self {
        self.qos = if qos > 1 { 1 } else { qos };
        self
    }

    /// What a receive subscribes to: the topic, or the group's shared
    /// subscription to it.
    fn filter(&self) -> Cow<'_, str> {
        if self.shared {
            Cow::Owned(client_id::shared(&self.location, &self.topic))
        } else {
            Cow::Borrowed(&self.topic)
        }
    }

    /// What a client on `side` presents when connecting: the configured
    /// client identifier, or the one derived for that side ([`client_id`]), and the login,
    /// its password the Location's secret read now.
    ///
    /// # Errors
    /// Where the Location's secret is not set, is no password, or could
    /// not be read.
    fn presented(&self, side: Side, broker: &str) -> Result<Presented> {
        Ok(Presented {
            client_id: self.client_id.clone().unwrap_or_else(|| match side {
                Side::Receive => {
                    client_id::receiving(self.node.as_ref(), &self.location, broker, &self.filter())
                }
                Side::Send => client_id::sending(self.node.as_ref(), broker),
            }),
            login: self
                .login
                .as_ref()
                .map(|login| {
                    transport::presenting::logged_in(
                        login,
                        self.presenting.as_ref(),
                        &transport::presenting::channel_to(broker, self.guard.is_some()),
                        "mqtt",
                    )
                })
                .transpose()?,
        })
    }

    /// Connect to the broker as a Send Location's client.
    ///
    /// # Errors
    /// Where the Location's secret could not be presented, or the broker
    /// refused or could not be reached.
    pub fn connect(&self) -> Result<Client> {
        self.connect_to(&self.broker)
    }

    fn connect_to(&self, broker: &str) -> Result<Client> {
        let presented = self.presented(Side::Send, broker)?;
        Client::secured(broker, &presented, self.timeout, self.guard.as_ref())
    }

    /// Bind as the far end clients connect to, and report the address.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.broker)
    }

    /// Accept one client on an already-bound listener.
    ///
    /// # Errors
    /// Where the connection could not be accepted or the handshake failed.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Session> {
        Session::accept(listener, self.timeout)
    }
}

#[cfg(feature = "default")]
impl Transport for MqttTransport {
    fn name(&self) -> &'static str {
        "mqtt"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered(
            "the acknowledgement goes on the session the receive reads from",
        )
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits(
            "what has come is handed on at once; where nothing has, the first is waited for",
        )
    }

    /// Take what the broker delivered, or the first message that comes where
    /// it delivered none, on the subscription the first receive made, on the
    /// session its client id keeps, and kept: what the broker delivered
    /// between two receives waits in the socket. Nothing is acknowledged
    /// here: a `QoS` 1 delivery's [`answering`] PUBACKs it after the cycle
    /// accepted or refused it, and lets the subscription go when the cycle
    /// failed, for the broker to send it again on the next connection. **A `QoS` 0
    /// delivery is at-most-once**: the protocol does not acknowledge it.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        let publishes = self.subscriptions.delivered(
            self.broker.as_str(),
            || {
                let presented = self.presented(Side::Receive, &self.broker)?;
                let mut client = Client::open(
                    &self.broker,
                    &presented,
                    (self.timeout, self.guard.as_ref()),
                    presented.client_id.is_empty(),
                )?;
                client.subscribe(&self.filter(), self.qos)?;
                Ok(client)
            },
            most,
            Client::next_publish,
        )?;
        Ok(publishes
            .into_iter()
            .map(|publish| {
                let origin = format!(
                    "mqtt://{}/{}?qos={}",
                    self.broker, publish.topic, publish.qos
                );
                let acknowledgement = match publish.id {
                    Some(id) => answering(&self.subscriptions, &self.broker, id),
                    None => Acknowledgement::at_most_once(
                        "MQTT QoS 0 is never acknowledged: the broker sends it once and \
                         keeps nothing to send again",
                    ),
                };
                Arrived::whole(origin, publish.payload.into_owned(), acknowledgement).detected()
            })
            .collect())
    }

    fn stop_waiting(&self) {
        self.subscriptions.stop_waiting();
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered(
            "one PUBLISH packet carries the whole body, its remaining length counted first",
        )
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("one PUBLISH packet carries the whole body")
    }

    /// Publish on the client kept for the broker, connected on the first
    /// send to it: to the broker and topic the target names —
    /// `mqtt://host:1883/a/b` — or a topic alone on this transport's broker,
    /// or empty and this transport's topic (`destination::on_server`).
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        let named = Target::under(Self::SCHEMES, target);
        let (broker, topic) = destination::on_server(target, named, (&self.broker, &self.topic));
        // Two connections presenting one configured identifier would let go
        // of each other's, so its sends take turns on the one it keeps.
        let _turn = self.client_id.is_some().then(|| self.turn.locked());
        self.clients.exchange(
            broker,
            || self.connect_to(broker),
            |client| client.publish(topic, bytes, self.qos),
        )
    }
}

/// The acknowledgement of the `QoS` 1 delivery under packet identifier
/// `id` on the subscription `subscriptions` keeps for `broker`: PUBACK on
/// [`Verdict::Accepted`], one packet written and nothing waited for. PUBACK
/// on [`Verdict::Refused`] too: MQTT 3.1.1 has no rejection (section 3.4),
/// so a refused delivery is consumed rather than sent again — the runtime
/// audited the refusal, and keeps the Stream. On [`Verdict::Failed`]
/// nothing is sent and the subscription's connection is let go: a broker
/// sends an unacknowledged delivery again only when the client reconnects
/// to its kept session, which the next receive does. A packet identifier
/// names a delivery on one connection only, so the answer goes on the kept
/// subscription or not at all.
#[cfg(feature = "default")]
fn answering(subscriptions: &Pool<Client>, broker: &str, id: u16) -> Acknowledgement {
    let subscriptions = subscriptions.clone();
    let broker = broker.to_string();
    Acknowledgement::deferred(move |verdict| {
        subscriptions.kept(
            broker.as_str(),
            "the subscription that received the delivery is closed; \
             the broker sends it again on the kept session",
            |client| match verdict {
                Verdict::Accepted | Verdict::Refused(_) => client.puback(id),
                Verdict::Failed => {
                    client.let_go();
                    Ok(())
                }
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use transport::error::TransportError;
    use transport::loopback::Loopback;
    use transport::payload::{edge_payloads, sized_payloads};
    use xcore::settings::Applies;

    #[test]
    fn mqtt_declares_its_settings_and_reads_through_them() {
        use xcore::settings::{Given, given};
        MqttTransport::SETTINGS.assert_sound();
        let given = [
            given("topic", "plant/+/temperature"),
            ("qos".to_string(), Given::Integer(0)),
            given("client_id", "line-4"),
            given("timeout", "5s"),
        ];
        let built = MqttTransport::open("broker:1883", Applies::Receive, &given).expect("built");
        assert_eq!(built.broker, "broker:1883");
        assert_eq!(built.topic, "plant/+/temperature");
        assert_eq!(built.qos, 0);
        assert_eq!(
            built
                .presented(Side::Receive, "broker:1883")
                .expect("presented")
                .client_id,
            "line-4"
        );
        assert_eq!(built.timeout, Some(secs(5)));
        let Err(refused) = MqttTransport::open("broker:1883", Applies::Send, &given[1..]) else {
            panic!("topic is required");
        };
        assert!(refused.message.contains("\"topic\""), "{refused}");
        let derived =
            MqttTransport::open("broker:1883", Applies::Send, &given[..1]).expect("built");
        let presented = || {
            derived
                .presented(Side::Send, "broker:1883")
                .expect("presented")
        };
        assert_ne!(
            presented().client_id,
            presented().client_id,
            "a connection each"
        );
    }

    #[test]
    fn a_client_publishes_to_a_session_and_is_acknowledged() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let near = MqttTransport::new(address.clone(), "probe").timing_out_after(secs(2));
            near.send("sensor/1", b"21.5")?;
            near.send(&format!("mqtt://{address}/sensor/2"), b"")
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        assert!(session.client_id().starts_with("xmips"), "derived for it");
        let first = session.next_publish().expect("first").expect("one");
        assert_eq!(first.bytes, b"21.5");
        assert!(first.origin_uri.ends_with("/sensor/1?qos=1"));
        // The same broker, so the same client: connected once.
        let second = session.next_publish().expect("second").expect("one");
        assert!(second.origin_uri.ends_with("/sensor/2?qos=1"));
        assert_eq!(second.bytes, [] as [u8; 0]);
        sender.join().expect("thread").expect("sending");
    }

    #[test]
    fn sends_side_by_side_under_a_configured_identifier_share_one_connection() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let mut near = MqttTransport::new(address, "probe").timing_out_after(secs(5));
        near.client_id = Some("line-4".to_string());
        let senders = [near.clone(), near.clone()]
            .map(|near| std::thread::spawn(move || near.send("sensor/1", b"21.5")));
        let mut session = far_end.accept_one(&listener).expect("accepting");
        assert_eq!(session.client_id(), "line-4");
        for _ in &senders {
            session.next_publish().expect("publish").expect("one");
        }
        for sender in senders {
            sender.join().expect("thread").expect("sent");
        }
        assert_eq!(near.clients.opened(), 1);
    }

    #[test]
    fn a_send_location_publishes_to_its_topic_and_a_target_naming_another_wins() {
        use xcore::settings::given;
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let location = format!("mqtt://{address}");
        let sender = std::thread::spawn(move || {
            let given = [given("topic", "plant/4"), given("timeout", "2s")];
            let near = MqttTransport::open(&location, Applies::Send, &given)?;
            near.send(MqttTransport::own_target(&location), b"own")?;
            near.send("plant/5", b"other")
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let own = session.next_publish().expect("own").expect("one");
        assert!(
            own.origin_uri.ends_with("/plant/4?qos=1"),
            "{}",
            own.origin_uri
        );
        let other = session.next_publish().expect("other").expect("one");
        assert!(
            other.origin_uri.ends_with("/plant/5?qos=1"),
            "{}",
            other.origin_uri
        );
        sender.join().expect("thread").expect("sending");
    }

    #[test]
    fn a_thousand_publishes_connect_once_and_a_client_the_broker_closed_is_replaced() {
        const SENDS: usize = 1000;
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = MqttTransport::new(address, "probe").timing_out_after(secs(5));
        let sending = near.clone();
        let sender = std::thread::spawn(move || {
            for n in 0..SENDS {
                sending.send("sensor/1", n.to_string().as_bytes())?;
            }
            sending.send("sensor/1", b"after the close")
        });
        // One CONNECT for every publish: one session accepted.
        let mut session = far_end.accept_one(&listener).expect("accepting");
        for n in 0..SENDS {
            let arrived = session.next_publish().expect("publish").expect("one");
            assert_eq!(arrived.bytes, n.to_string().as_bytes());
        }
        drop(session);
        let mut again = far_end.accept_one(&listener).expect("a new client");
        let last = again.next_publish().expect("publish").expect("one");
        assert_eq!(last.bytes, b"after the close");
        sender.join().expect("thread").expect("sending");
        assert_eq!(near.clients.opened(), 2);
    }

    #[test]
    fn a_session_delivers_to_a_subscribed_client() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = MqttTransport::new(address, "sensor/#")
                .at_qos(0)
                .timing_out_after(secs(2));
            let mut arrived = near.receive()?;
            while arrived.len() < 2 {
                arrived.extend(near.receive()?);
            }
            Ok::<_, TransportError>(arrived)
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        assert_eq!(
            session.next_event().expect("subscribed"),
            Some(Event::Subscribed(vec!["sensor/#".to_string()]))
        );
        assert_eq!(session.subscribed(), ["sensor/#"]);
        session.deliver("sensor/1", b"first").expect("first");
        session.deliver("sensor/2", b"second").expect("second");
        drop(session);
        let arrived = receiver.join().expect("thread").expect("receiving");
        assert_eq!(arrived.len(), 2);
        assert!(!arrived[0].defers(), "QoS 0 is at-most-once");
        assert!(arrived[1].origin_uri.ends_with("/sensor/2?qos=0"));
        let first = arrived.into_iter().next().expect("first");
        assert_eq!(first.taken().expect("taken").bytes, b"first");
    }

    #[test]
    fn a_lone_delivery_is_handed_on_and_a_stop_ends_the_wait_for_the_next() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        // No timeout: a receive that waits waits for good.
        let near = MqttTransport::new(address, "sensor/#");
        let receiving = near.clone();
        let (taken, told) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            taken.send(receiving.receive()?.len()).expect("told");
            receiving.receive().map(|arrived| arrived.len())
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        session.next_event().expect("event").expect("subscribed");
        session.deliver("sensor/1", b"lone").expect("delivered");
        assert_eq!(told.recv().expect("handed on"), 1);
        near.stop_waiting();
        assert_eq!(receiver.join().expect("thread").expect("ended"), 0);
    }

    #[test]
    fn five_receives_subscribe_once_and_a_subscription_the_broker_closed_is_replaced() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = MqttTransport::new(address, "sensor/#")
            .at_qos(0)
            .timing_out_after(Duration::from_millis(100));
        let receiving = near.clone();
        let (taken, told) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let mut arrived = Vec::new();
            while arrived.len() < 6 {
                let now = receiving.receive()?;
                if !now.is_empty() {
                    taken.send(()).expect("told");
                }
                for one in now {
                    arrived.push(one.taken()?.bytes);
                }
            }
            Ok::<_, TransportError>(arrived)
        });
        let subscribed = |session: &mut Session| {
            let event = session.next_event().expect("subscribed");
            assert_matches!(event, Some(Event::Subscribed(_)), "{event:?}");
        };
        // One SUBSCRIBE for every receive: one session accepted.
        let mut session = far_end.accept_one(&listener).expect("accepting");
        subscribed(&mut session);
        for round in 0..5u8 {
            session.deliver("sensor/1", &[round]).expect("delivered");
            told.recv().expect("taken");
        }
        drop(session);
        let mut again = far_end.accept_one(&listener).expect("a new client");
        subscribed(&mut again);
        again.deliver("sensor/1", &[5]).expect("delivered");
        let arrived = receiver.join().expect("thread").expect("receiving");
        assert_eq!(arrived, (0..6u8).map(|n| vec![n]).collect::<Vec<_>>());
        assert_eq!(near.subscriptions.opened(), 2);
    }

    #[test]
    fn a_qos_1_delivery_is_pubacked_when_accepted_or_refused_and_sent_again_when_failed() {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let subscriber = client_id::receiving(None, "", &address, "sensor/#");
        let near = MqttTransport::new(address, "sensor/#").timing_out_after(secs(5));
        let receiving = near.clone();
        let receiver = std::thread::spawn(move || {
            let next = || transport::arrived::next_arrival(receiving.receive_up_to(1)?, "came");
            let one = next()?;
            assert!(one.defers(), "QoS 1 waits for the cycle");
            let one = one.taken()?;
            next()?.refused(transport::Refusal::Unacceptable)?;
            next()?.failed()?;
            // The next receive reconnects to the kept session.
            Ok::<_, TransportError>((one, next()?.taken()?))
        });
        let mut session = far_end.accept_one(&listener).expect("accepting");
        assert_eq!(session.client_id(), subscriber, "the receive side's own");
        assert_matches!(
            session.next_event().expect("subscribed"),
            Some(Event::Subscribed(_))
        );
        for (topic, body, id) in [
            ("sensor/1", &b"one"[..], 1),
            ("sensor/2", b"two", 2),
            ("sensor/3", b"three", 3),
        ] {
            session
                .deliver_at_least_once(topic, body, id)
                .expect("delivered");
        }
        // The accepted and the refused one PUBACKed, consumed; the failed
        // one not, and the connection let go.
        for id in [1, 2] {
            assert_eq!(
                session.next_event().expect("puback"),
                Some(Event::PubAcked(id))
            );
        }
        assert_eq!(session.next_event().expect("let go"), None);
        let mut again = far_end.accept_one(&listener).expect("reconnected");
        assert_eq!(again.client_id(), subscriber, "the same session again");
        assert_matches!(
            again.next_event().expect("subscribed"),
            Some(Event::Subscribed(_))
        );
        again
            .deliver_at_least_once("sensor/3", b"three", 3)
            .expect("again");
        assert_eq!(
            again.next_event().expect("puback"),
            Some(Event::PubAcked(3))
        );
        let (one, three) = receiver.join().expect("thread").expect("receiving");
        assert_eq!(
            (one.bytes.as_slice(), three.bytes.as_slice()),
            (&b"one"[..], &b"three"[..])
        );
        assert!(three.origin_uri.ends_with("/sensor/3?qos=1"));
        assert_eq!(near.subscriptions.opened(), 2);
    }

    #[test]
    fn a_receive_keeps_the_session_its_client_id_names() {
        let named = MqttTransport::new("127.0.0.1:0", "probe")
            .presented(Side::Receive, "127.0.0.1:0")
            .expect("presented");
        for (presented, clean) in [(named, false), (Presented::default(), true)] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("address").to_string();
            let connected = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                packet::read(&mut stream).expect("read").expect("CONNECT")
            });
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the far end closes without CONNACK: only the CONNECT it read is checked"
            )]
            let _ = Client::connect_keeping_session(&address, &presented, Some(secs(1)));
            let Packet::Connect { clean_session, .. } = connected.join().expect("thread") else {
                panic!("not a CONNECT");
            };
            assert_eq!(clean_session, clean, "{:?}", presented.client_id);
        }
    }

    #[test]
    fn a_broker_that_refuses_is_a_permanent_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            packet::read(&mut stream).expect("a CONNECT");
            let refusal = Packet::ConnAck {
                session_present: false,
                code: 5,
            };
            packet::write(&mut stream, &refusal).expect("write");
        });
        let error = MqttTransport::new(address, "t")
            .timing_out_after(secs(2))
            .connect()
            .expect_err("refused");
        assert!(!error.retryable);
        assert!(error.message.contains("code 5"));
        assert!(MqttTransport::new("127.0.0.1:0", "t").claims().is_none());
    }

    #[test]
    fn the_loopback_round_returns_the_payload_and_its_origin() {
        let loopback = MqttTransport::loopback();
        let arrived = loopback.round(b"published").expect("round");
        assert_eq!(arrived.bytes, b"published");
        assert!(arrived.origin_uri.starts_with("mqtt://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("/probe?qos=1"));
        assert_matches!(loopback.ceiling(), None);
        assert_matches!(loopback.refuses(b"anything"), None);
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let loopback = MqttTransport::loopback();
        for (name, payload) in [edge_payloads(), sized_payloads()].concat() {
            let arrived = loopback.round(&payload).expect(name);
            assert!(arrived.bytes == payload, "{name} came back changed");
        }
    }

    #[test]
    fn the_password_is_the_locations_secret_read_at_each_connection() {
        use transport::secured::Kept;
        use xcore::SecretKind;
        let kept = Arc::new(Kept::default());
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = located(&address, Applies::Send, Some("party"))
            .presenting(kept.presenting("example.mqtt"))
            .expect("kept");
        let refused = near.send("sensor/1", b"none").expect_err("not set");
        assert!(
            refused.message.contains("'example.mqtt' is not set"),
            "{refused}"
        );
        assert!(
            refused.retryable,
            "asked again at the next connection: {refused}"
        );
        listener.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            listener.accept().err().map(|error| error.kind()),
            Some(std::io::ErrorKind::WouldBlock),
            "refused before connecting"
        );
        listener.set_nonblocking(false).expect("blocking");

        let first = Kept::drawn();
        kept.set("example.mqtt", SecretKind::Password, &first);
        // Each session closed after the publishes it takes.
        let far_end = std::thread::spawn(move || {
            [2, 1].map(|publishes| {
                let mut session = far_end.accept_one(&listener).expect("accepting");
                let login = session.login().cloned();
                let taken = (0..publishes)
                    .map(|_| session.next_publish().expect("publish").expect("one").bytes)
                    .collect::<Vec<_>>();
                (login, taken)
            })
        });
        near.send("sensor/1", b"one").expect("set now");
        // A kept connection does not read it again for each Message.
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----";
        kept.set("example.mqtt", SecretKind::Key, key);
        near.send("sensor/1", b"two")
            .expect("on the kept connection");
        // The far end closed it: the next connection reads it again.
        let wrong = near.send("sensor/1", b"three").expect_err("a key");
        assert!(
            wrong
                .message
                .contains("is a key, and mqtt presents a password"),
            "{wrong}"
        );
        let second = Kept::drawn();
        assert_ne!(first, second);
        kept.set("example.mqtt", SecretKind::Password, &second);
        near.send("sensor/1", b"four").expect("replaced");
        assert_eq!(
            far_end.join().expect("thread"),
            [
                (
                    Some(Login::new("party", first)),
                    vec![b"one".to_vec(), b"two".to_vec()]
                ),
                (Some(Login::new("party", second)), vec![b"four".to_vec()]),
            ]
        );
        assert_eq!(near.clients.opened(), 2);
    }

    #[test]
    fn a_receive_presents_the_secret_and_without_one_the_user_name_goes_alone() {
        use transport::secured::Kept;
        let kept = Arc::new(Kept::default());
        let drawn = Kept::drawn();
        kept.set("example.mqtt", xcore::SecretKind::Password, &drawn);
        let subscribed = Some(Event::Subscribed(vec!["probe".to_string()]));
        let receiving = presents(|address| {
            located(address, Applies::Receive, Some("party"))
                .presenting(kept.presenting("example.mqtt"))
                .expect("kept")
                .receive()
        });
        assert_eq!(
            receiving,
            (Some(Login::new("party", drawn.clone())), subscribed.clone())
        );
        // A Party's identity names the user name itself, so the Location
        // names none, and its secret is never said of it.
        let party = kept.party(
            "party-x",
            &[(transport::Frame::Login, "party-x-device", "example.mqtt")],
        );
        assert!(!format!("{party:?}").contains(&drawn), "never its secret");
        let by_party = presents(|address| {
            located(address, Applies::Receive, None)
                .presenting(party.clone())
                .expect("the Party names its user")
                .receive()
        });
        assert_eq!(by_party.0, Some(Login::new("party-x-device", drawn)));
        let alone = presents(|address| located(address, Applies::Send, Some("party")).connect());
        assert_eq!(alone.0, Some(Login::new("party", "")));
        let nobody = presents(|address| located(address, Applies::Receive, None).receive());
        assert_eq!(nobody, (None, subscribed));
    }

    /// Two nodes running one Location that shares its subscription, and
    /// another Location beside them: what each subscribes to and presents.
    #[test]
    fn nodes_running_one_shared_location_are_one_group_and_each_a_client_of_its_own() {
        use xcore::settings::{Given, given};
        let shared = ("shared".to_string(), Given::Boolean(true));
        let asked = |node: &str, location: &str| {
            let built = MqttTransport::open(
                "broker:1883",
                Applies::Receive,
                &[given("topic", "probe"), shared.clone()],
            )
            .and_then(|built| built.on_node(&NodeStart::next(transport::NodeLocation::new(node))))
            .expect("built")
            .at_location(location);
            let presented = built.presented(Side::Receive, "broker:1883");
            let client = presented.expect("nothing to read").client_id;
            (built.filter().into_owned(), client)
        };
        let (one, two, other) = (asked("n1", "A"), asked("n2", "A"), asked("n1", "B"));
        assert!(one.0.starts_with("$share/") && one.0.ends_with("/probe"));
        assert_eq!(one.0, two.0, "one group");
        assert_ne!(one.1, two.1, "each node its own connection");
        assert_ne!(
            one.0, other.0,
            "another Location receives every message too"
        );
        assert_ne!(one.1, other.1);
        let twice = [given("topic", "$share/g/probe"), shared];
        let refused =
            MqttTransport::open("broker:1883", Applies::Receive, &twice).expect_err("shared twice");
        assert!(refused.message.contains("shared subscription"), "{refused}");
        let (_, subscribed) = presents(|address| {
            let settings = [
                given("topic", "probe"),
                given("timeout", "2s"),
                twice[1].clone(),
            ];
            MqttTransport::open(address, Applies::Receive, &settings)
                .expect("built")
                .at_location("A")
                .receive()
        });
        assert_eq!(subscribed, Some(Event::Subscribed(vec![one.0])));
    }

    #[test]
    fn a_session_refuses_a_password_it_cannot_keep() {
        for (username, password) in [
            (None, Some(transport::Zeroizing::new(b"alone".to_vec()))),
            (
                Some("party".to_string()),
                Some(transport::Zeroizing::new(vec![0xff, 0xfe])),
            ),
        ] {
            let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(2));
            let (listener, address) = far_end.bind().expect("binding");
            let connecting = std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(address).expect("connect");
                let connect = Packet::Connect {
                    client_id: "device".to_string(),
                    clean_session: true,
                    username,
                    password,
                    keep_alive: 0,
                };
                packet::write(&mut stream, &connect).expect("write");
                stream
            });
            let Err(refused) = far_end.accept_one(&listener) else {
                panic!("accepted a password it cannot keep");
            };
            assert!(!refused.retryable, "{refused}");
            assert!(refused.message.contains("password"), "{refused}");
            drop(connecting.join().expect("thread"));
        }
    }

    #[test]
    fn a_secret_named_without_a_user_name_is_refused() {
        let kept = Arc::new(transport::secured::Kept::default());
        let refused = located("broker:1883", Applies::Send, None)
            .presenting(kept.presenting("example.mqtt"))
            .expect_err("no user name");
        assert!(!refused.retryable, "{refused}");
        assert!(
            refused.message.contains("'example.mqtt'") && refused.message.contains("\"username\""),
            "{refused}"
        );
    }

    /// A Location of `address` on `side`, its topic `probe`, logging in as
    /// `username` where one is given.
    fn located(address: &str, side: Applies, username: Option<&str>) -> MqttTransport {
        use xcore::settings::given;
        let mut settings = vec![given("topic", "probe"), given("timeout", "2s")];
        if let Some(user) = username {
            settings.push(given("username", user));
        }
        MqttTransport::open(address, side, &settings).expect("built")
    }

    /// The login the client `connecting` makes to a far end at the address
    /// it is given presents, as the far end's session keeps it, and what
    /// the client did next; the session is closed after that. What
    /// `connecting` returns is not looked at: the far end's record is the
    /// answer.
    fn presents<T>(connecting: impl FnOnce(&str) -> T) -> (Option<Login>, Option<Event>) {
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let serving = std::thread::spawn(move || {
            let mut session = far_end.accept_one(&listener).expect("accepting");
            let login = session.login().cloned();
            (login, session.next_event().ok().flatten())
        });
        drop(connecting(&address));
        serving.join().expect("thread")
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn a_connection_is_made_in_tls_where_the_location_asks() {
        use xcore::settings::{Given, given};
        let far_end = MqttTransport::new("127.0.0.1:0", "probe").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let (guarded, trust) = transport::connected::behind_tls(&address, 0).expect("in TLS");
        let settings = [
            given("topic", "probe"),
            ("tls".to_string(), Given::Boolean(true)),
            given("timeout", "2s"),
        ];
        let mut near = MqttTransport::open(&guarded, Applies::Send, &settings).expect("built");
        assert!(near.guard.is_some(), "tls is read");
        near.guard = Some(trust);
        let sender = std::thread::spawn(move || near.send("probe", b"sealed"));
        let mut session = far_end.accept_one(&listener).expect("accepting");
        let sent = session.next_publish().expect("published").expect("one");
        assert_eq!(sent.bytes, b"sealed");
        sender.join().expect("thread").expect("sent");
    }
}

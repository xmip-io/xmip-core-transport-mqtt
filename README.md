# xmip-core-transport-mqtt

MQTT transport: the sensor's protocol, a broker in the middle and clients that publish and subscribe by topic, over TCP (Transmission Control Protocol) on port 1883. One PUBLISH is one Stream, the topic beside it: `mqtt://broker/topic?qos=1`. A Receive Location subscribes through a broker and takes what it delivers; a Send Location publishes. `Session`, one client's worth of broker, is the far end the tests and the System Tests stand up; no Location accepts clients itself, so a device publishes to Xmip through a broker. MQTT 3.1.1 at QoS (quality of service) 0 and 1: QoS 2 is a Journey's exactly-once wearing a packet's clothes (ADR-0013 4c) and is not spoken. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Publishing and subscribing

A Send Location publishes to the topic its `topic` setting names, on the
broker its address names: it sends to the empty target
(`Configured::own_target`, `transport::destination::OWN`), which
`transport::destination::on_server` reads as that topic. A target naming
another still wins, `plant/5` or `mqtt://host:1883/plant/5` (ADR-0064,
amendment 2026-11-10). It publishes on a client connected once per broker and
kept (`transport::Pool`), its CONNECT asking for no keep-alive; a client the
broker closed is replaced and the publish goes again.

A Receive Location subscribes once: its first receive connects and
subscribes, and the subscription stays attached between receives, so what the
broker delivers meanwhile waits in the socket for the next. In a receive,
what has come is handed on at once, and a receive waits only where nothing
has: for the timeout where one is set, and until the node stops where none is
(`transport::Pool::delivered`). A subscription the broker closed is replaced.

A packet's remaining length may say up to 256 MiB; what a peer says is held to
the 64 MiB Xmip reads in one body (`net::MAX_BODY`, through
`net::ceiling::within`) before any of it is allocated.

## The client identifier

A broker lets go of the connection that holds a client identifier when another
presents it, and finds a kept session by it, so each connection presents its
own. Where the `client_id` setting is left out, the identifier is derived
(`client_id.rs`): `xmip`, then `r` for a Receive Location's subscription or `s`
for a Send Location's publisher, then nine bytes of a SHA-256 (Secure Hash
Algorithm, 256 bits) in lower-case hex. That is 23 characters of `[0-9a-z]`,
the most MQTT 3.1.1 obliges a broker to accept (section 3.1.3.1).

- **A subscription's** is of the node, the Receive Location, the broker address
  and what it subscribes to: the same each time the node starts, so it finds its
  kept session, and another on every other node and for every other Location, two
  on one topic among them. A Location given another name or topic has a new
  session, and the broker keeps the old one until its own expiry.
- **A publisher's** is new for each connection it makes; it keeps no session.

**A Receive Location on several nodes** has a session on each, and the broker
delivers every message to every session subscribed to its topic. That is MQTT's
own meaning of a subscription, and what a Location does until it says otherwise.
With `shared = true` the nodes share one subscription, `$share/<group>/<topic>`,
the group derived from the Location as the cluster knows it, and the broker
delivers each message to one of them: the claim is made at the endpoint, by the
broker (ADR-0024). It is asked for and not assumed, because it changes what the
broker sends:

- the broker must offer shared subscriptions, which MQTT 5 brings and most brokers
  offer to a 3.1.1 client too; one that does not may take the filter for an
  ordinary topic and deliver nothing, and says nothing of it;
- a broker sends no retained message to a shared subscription.

A `topic` that names a shared subscription itself, `$share/<group>/<topic>`, is
taken as it is, for a group shared with clients that are not Xmip; `shared` beside
it is refused. With a `client_id` set, set another as `shared` is turned on: the
session the old one keeps holds the plain subscription still.

A Location that sets `client_id` presents that, on the side it is configured
for: its sends take turns on one connection, and it is for a Location on one
node, since two nodes would let go of each other's.

## Acknowledgement

A QoS 1 delivery is acknowledged after the runtime's whole receive cycle, not
as it arrives:

- **Accepted**: PUBACK on the subscription that received it, one packet
  written, nothing waited for.
- **Refused**: PUBACK too. MQTT 3.1.1 has no rejection, so a refused delivery
  is consumed and not sent again; the runtime audited the refusal and keeps
  the Stream.
- **Failed**: no PUBACK, since MQTT 3.1.1 has no negative acknowledgement.
  The subscription's connection is let go without DISCONNECT, because a
  broker sends an unacknowledged delivery again, with DUP, only when the
  client reconnects to its kept session; the next receive does. So the
  receive subscription connects with clean session off where it has a client
  identifier (`Client::connect_keeping_session`); an empty one can only have
  a clean session, and a failed delivery is then lost with it.

**A QoS 0 delivery is at-most-once**: the protocol has no acknowledgement for
it, and the broker keeps nothing to send again, so a crash before it is
durable loses it. `Session` reports a PUBACK as `Event::PubAcked` and delivers
at QoS 1 with `Session::deliver_at_least_once`.

## Security

- **The wire.** Where `tls` is on, the connection Xmip makes is in Xmip's own TLS (Transport Layer Security, `xmip-core-library-tls`) from its first byte, the server's certificate checked against the system's trust store for `tls_name`, or the address's host, before the login is said. It is in the clear when `tls` is left out, and so is a loopback's far end, `Session`.
- **What it presents.** A user name and its password in CONNECT
  (`Configured::FRAMES`, a login): the Location's own `secret` beside its
  `username`, or a Party's `password` identity, whose value is the user name
  (ADR-0019 clause 3). It goes out through `transport::presenting::logged_in`,
  read each time a client connects, never for each publish on a kept one.
  MQTT 3.1.1 sends no password without a user name (section 3.1.2.9), so a
  Location that names its own secret and no `username` is refused as the node
  starts. A Party's identity goes out only in a build that links
  [xmip-core-authenticate-password](https://github.com/xmip-io/xmip-core-authenticate-password)'s
  presenter, which the root's `transport-mqtt` feature does (ADR-0019,
  amendment 2026-12-05).
- **The far end.** `Session::login` is the login a client's CONNECT carried,
  password included, for what authenticates it; the session itself checks
  nothing. A CONNECT with a password and no user name, or a password that is
  not UTF-8 text, is refused.
- **Not spoken yet.** A client's certificate presented to the broker (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `mqtt`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The password is never a setting: it is the secret the Location names.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `topic` | both | required | the topic subscribed to or published to |
| `qos` | both | optional | the quality of service, 0 or 1; 1 when unset |
| `shared` | receive | off | share one subscription between the nodes running the Location, so each message goes to one of them |
| `client_id` | both | optional | the client identifier presented; derived for each connection when unset, which is what a Location on several nodes needs |
| `username` | both | optional | the user name presented with the Location's secret |
| `tls` | both | off | connect in Xmip's TLS, the server's certificate checked against the system's trust store before anything is presented |
| `tls_name` | both | optional | the name the server's certificate is checked for; the address's host when left out |
| `timeout` | both | optional | the wait on a peer stopped mid-packet, and for a first message; unbounded when unset |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

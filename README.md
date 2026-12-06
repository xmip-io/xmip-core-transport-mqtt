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
broker delivers meanwhile waits in the socket for the next. Each receive takes
what came until the broker is quiet for the timeout
(`transport::pool::delivered`). A subscription the broker closed is replaced.

A packet's remaining length may say up to 256 MiB; what a peer says is held to
the 64 MiB Xmip reads in one body (`net::MAX_BODY`, through
`net::ceiling::within`) before any of it is allocated.

## The client identifier

A Receive Location's subscription and a Send Location's publisher never
present the same client identifier: a broker lets go of a connection when
another presents its identifier, and finds a kept session by it. Where the
`client_id` setting is left out, the identifier is derived from the
Location's configuration (`client_id::derived`): `xmip`, then `r` for a
Receive Location or `s` for a Send Location, then the first nine bytes of the
SHA-256 (Secure Hash Algorithm, 256 bits) of the broker address and the topic as configured, joined by a line
feed, in lower-case hex. That is 23 characters of `[0-9a-z]`, the most MQTT
3.1.1 obliges a broker to accept (section 3.1.3.1). The same configuration
presents the same identifier on every start, so a receive finds its kept
session again; nothing is read from a Location's name. A Location that sets
`client_id` presents that, on the side it is configured for.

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

- **The wire.** Clear on receive and on send: the crate links no TLS
  (Transport Layer Security).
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
- **Not spoken yet.** TLS, which ADR-0033 makes `xmip-core-library-tls`'s,
  on either side: a broker that demands it refuses Xmip, and one that does
  not reads the password off the wire (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `mqtt`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The password is never a setting: it is the secret the Location names.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `topic` | both | required | the topic subscribed to or published to |
| `qos` | both | optional | the quality of service, 0 or 1; 1 when unset |
| `client_id` | both | optional | the client identifier presented; derived when unset |
| `username` | both | optional | the user name presented with the Location's secret |
| `timeout` | both | optional | the wait on a peer stopped mid-packet, and a quiet broker |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

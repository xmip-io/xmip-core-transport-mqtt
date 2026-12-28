//! The client identifier a connection presents where its Location's
//! configuration names none.
//!
//! A broker knows a client by its identifier: it lets go of the connection
//! that holds one when another presents it (MQTT 3.1.1, section 3.1.4), and
//! finds a Receive Location's kept session by it. So each connection
//! presents its own:
//!
//! - **A Receive Location's subscription** presents one identifier a node:
//!   the same each time the node starts, so it finds its session again, and
//!   another on every other node and for every other Location, so neither
//!   nodes running one Location nor two Locations on one topic ever let go
//!   of each other's connection ([`receiving`]).
//! - **A Send Location's publisher** presents a new one each time it
//!   connects: it keeps no session, and sends side by side each have a
//!   connection of their own ([`sending`]).
//!
//! **The derivation.** `xmip`, then `r` for a subscription or `s` for a
//! publisher, then the first nine bytes of the SHA-256 of what it is told
//! apart by, in lower-case hex: 23 characters of `[0-9a-z]`, the most a
//! broker is obliged to accept (section 3.1.3.1). Nothing is read from the
//! node or the Location: each goes in whole. A Location that sets `client_id`
//! presents that instead, on the side it is configured for.
//!
//! **A shared subscription** is made under a group of the same derivation,
//! of the Location and its topic and never the node ([`shared`]): every node
//! of the cluster running the Location is in the one group, and no other
//! Location or cluster is.

use std::sync::atomic::{AtomicU64, Ordering};

use codec::digest::Sha256;
use transport::NodeStart;

/// Which side of a Location a client serves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    /// A Receive Location's subscription.
    Receive,
    /// A Send Location's publisher.
    Send,
}

/// What a shared subscription's filter begins with (MQTT 5, section 4.8.2).
pub const SHARE: &str = "$share/";

/// How many bytes of the digest the identifier carries: nine, eighteen hex
/// digits, so that with `xmip` and the side it is 23 characters.
const DIGEST_BYTES: usize = 9;

/// The identifier the subscription of the Receive Location `serving` to
/// `filter` at `broker` presents on `node`.
#[must_use]
pub fn receiving(node: Option<&NodeStart>, serving: &str, broker: &str, filter: &str) -> String {
    identifier('r', &[location(node), serving, broker, filter])
}

/// The filter by which every node running the Receive Location `serving`
/// shares one subscription to `topic`, each message going to one of them
/// (MQTT 5, section 4.8.2): `$share/<group>/<topic>`.
#[must_use]
pub fn shared(serving: &str, topic: &str) -> String {
    format!("{SHARE}{}/{topic}", identifier('g', &[serving, topic]))
}

/// An identifier no other connection presents, for a publisher `node`
/// connects to `broker`.
#[must_use]
pub fn sending(node: Option<&NodeStart>, broker: &str) -> String {
    static CONNECTIONS: AtomicU64 = AtomicU64::new(0);
    let start = node.map_or(0, NodeStart::start);
    let connection = CONNECTIONS.fetch_add(1, Ordering::Relaxed);
    let which = format!("{start} {} {connection}", std::process::id());
    identifier('s', &[location(node), broker, &which])
}

fn location(node: Option<&NodeStart>) -> &str {
    node.map_or("", |node| node.location().as_str())
}

/// `side` and the digest of `parts`, each on a line of its own.
fn identifier(side: char, parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
        hash.update(b"\n");
    }
    let digest = hash.finish();
    format!("xmip{side}{}", codec::hex::encode(&digest[..DIGEST_BYTES]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use transport::NodeLocation;

    fn node(name: &str) -> NodeStart {
        NodeStart::next(NodeLocation::new(format!("xmip:///plant/node/{name}")))
    }

    #[test]
    fn a_subscription_presents_one_identifier_a_node_whichever_start_it_is() {
        let at = |node: &NodeStart, broker, topic| receiving(Some(node), "Orders", broker, topic);
        let first = at(&node("one"), "broker:1883", "C1");
        assert_eq!(
            first,
            at(&node("one"), "broker:1883", "C1"),
            "its next start"
        );
        assert_ne!(first, at(&node("two"), "broker:1883", "C1"), "another node");
        assert_ne!(first, at(&node("one"), "broker:1883", "C2"));
        assert_ne!(first, at(&node("one"), "broker:1884", "C1"));
        let beside = receiving(Some(&node("one")), "Audit", "broker:1883", "C1");
        assert_ne!(first, beside, "another Location of the node on the topic");
    }

    #[test]
    fn a_shared_subscription_is_one_group_a_location_whichever_node_it_is_on() {
        let filter = shared("xmip:///plant/ReceiveLocation/Orders", "line/+/state");
        let [share, group, topic] = filter.splitn(3, '/').collect::<Vec<_>>()[..] else {
            panic!("{filter}");
        };
        assert_eq!((share, topic), ("$share", "line/+/state"));
        assert!(group.bytes().all(|b| b.is_ascii_alphanumeric()), "{group}");
        for other in [
            "xmip:///plant/ReceiveLocation/Audit",
            "xmip:///b/ReceiveLocation/Orders",
        ] {
            assert_ne!(shared(other, "line/+/state"), filter, "{other}");
        }
    }

    #[test]
    fn every_publisher_presents_its_own_and_each_fits_any_broker() {
        let node = node("one");
        let publisher = sending(Some(&node), "broker:1883");
        assert_ne!(publisher, sending(Some(&node), "broker:1883"));
        let subscriber = receiving(Some(&node), "Orders", "broker:1883", "C1");
        assert!(subscriber.starts_with("xmipr") && publisher.starts_with("xmips"));
        for id in [subscriber, publisher] {
            assert_eq!(id.len(), 23, "{id}");
            let plain = |b: u8| b.is_ascii_digit() || b.is_ascii_lowercase();
            assert!(id.bytes().all(plain), "{id}");
        }
    }
}

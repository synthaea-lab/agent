//! Socket records: connect, bind, listen, accept, and UDP in both directions.

use schema::{
    ConnectEvent, ContainerContext, DnsQueryEvent, Event, SocketAcceptEvent, SocketBindEvent,
    SocketCreateEvent, SocketListenEvent, UdpRecvEvent, UdpSendEvent,
};
use sensor_linux_wire as wire;

use super::meta;
use crate::dns_udp;

/// Maps a `wire::ConnectEvent` to `Event::Connect`. The destination is read as IPv6 or IPv4 according to `is_ipv6`.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn connect(
    event: &wire::ConnectEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let daddr = if event.is_ipv6 {
        std::net::IpAddr::V6(event.daddr_v6.into())
    } else {
        std::net::IpAddr::V4(event.daddr_v4.into())
    };
    Event::Connect(ConnectEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        daddr,
        dport: event.dport,
    })
}

/// Maps a `wire::SocketBindEvent` to `Event::SocketBind`. The local address is read as IPv6 or IPv4 according to `is_ipv6`.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn socket_bind(
    event: &wire::SocketBindEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let laddr = if event.is_ipv6 {
        std::net::IpAddr::V6(event.laddr_v6.into())
    } else {
        std::net::IpAddr::V4(event.laddr_v4.into())
    };
    Event::SocketBind(SocketBindEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        local_addr: laddr,
        local_port: event.lport,
    })
}

/// Maps a `wire::UdpSendEvent` to `Event::UdpSend`. `size` is the datagram length; the destination follows `is_ipv6`.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn udp_send(
    event: &wire::UdpSendEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let daddr = if event.is_ipv6 {
        std::net::IpAddr::V6(event.daddr_v6.into())
    } else {
        std::net::IpAddr::V4(event.daddr_v4.into())
    };
    Event::UdpSend(UdpSendEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        daddr,
        dport: event.dport,
        size: event.size,
    })
}

/// A DNS query sent over a socket to port 53 (#458 part 3), as the platform-neutral
/// [`DnsQueryEvent`] the `getaddrinfo` uprobe also produces. `None` when the bytes are not a DNS
/// query: a descriptor number reused after its socket closed, or any other stream the kernel side
/// could not tell from one (see [`crate::dns_udp`]).
///
/// Queries only. The response is not captured, so `result` is `None`, `results` is empty and
/// `status` is `0`: that says "nothing failed that we saw", not "the lookup succeeded". The same
/// private-TLD redaction as the uprobe path applies, to the name as the process wrote it.
#[must_use]
pub fn dns_udp_query(
    event: &wire::DnsUdpQueryEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Option<Event> {
    let captured = usize::from(event.payload_len).min(wire::MAX_DNS_UDP_PAYLOAD);
    let question = dns_udp::parse_query(&event.payload[..captured])?;
    Some(Event::DnsQuery(DnsQueryEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        query: dns_udp::redact_private_tld(question.name),
        qtype: u32::from(question.qtype),
        result: None,
        results: Vec::new(),
        results_truncated: false,
        status: 0,
    }))
}

/// Maps a `wire::UdpRecvEvent` to `Event::UdpRecv`. `peer_addr`/`peer_port` are the sender's; `size` is the datagram length.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn udp_recv(
    event: &wire::UdpRecvEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let peer_addr = if event.is_ipv6 {
        std::net::IpAddr::V6(event.peer_addr_v6.into())
    } else {
        std::net::IpAddr::V4(event.peer_addr_v4.into())
    };
    Event::UdpRecv(UdpRecvEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        peer_addr,
        peer_port: event.peer_port,
        size: event.size,
    })
}

/// Maps a `wire::SocketListenEvent` to `Event::SocketListen`. `local_addr`/`local_port` are `None` when the probe could not correlate a prior `bind` (`addr_resolved` false).
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn socket_listen(
    event: &wire::SocketListenEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let (local_addr, local_port) = if event.addr_resolved {
        let addr = if event.is_ipv6 {
            std::net::IpAddr::V6(event.laddr_v6.into())
        } else {
            std::net::IpAddr::V4(event.laddr_v4.into())
        };
        (Some(addr), Some(event.lport))
    } else {
        (None, None)
    };
    Event::SocketListen(SocketListenEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        local_addr,
        local_port,
        backlog: event.backlog,
    })
}

/// Maps a `wire::SocketAcceptEvent` to `Event::SocketAccept`. Carries the listening and accepted fds and the peer address; emitted only on success.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn socket_accept(
    event: &wire::SocketAcceptEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let peer_addr = if event.is_ipv6 {
        std::net::IpAddr::V6(event.peer_addr_v6.into())
    } else {
        std::net::IpAddr::V4(event.peer_addr_v4.into())
    };
    Event::SocketAccept(SocketAcceptEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        listen_fd: event.listen_fd,
        accepted_fd: event.accepted_fd,
        peer_addr,
        peer_port: event.peer_port,
    })
}

/// Maps a `wire::SocketCreateEvent` to `Event::SocketCreate`. `domain`, `socket_type` and `protocol` are the raw `socket(2)` arguments; `fd` is the one returned.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn socket_create(
    event: &wire::SocketCreateEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::SocketCreate(SocketCreateEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        domain: event.domain,
        socket_type: event.socket_type,
        protocol: event.protocol,
        fd: event.fd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::test_support::wire_meta;

    #[test]
    fn connect_maps_both_families() {
        let v4 = wire::ConnectEvent {
            meta: wire_meta(b"nc"),
            daddr_v4: [127, 0, 0, 11],
            daddr_v6: [0; 16],
            dport: 4444,
            is_ipv6: false,
        };
        let Event::Connect(e) = connect(&v4, 0, None) else {
            panic!("wrong variant")
        };
        // Byte order preserved (the 2026-08-13 reversal bug stays fixed).
        assert_eq!(e.daddr.to_string(), "127.0.0.11");
        assert_eq!(e.dport, 4444);

        let mut d6 = [0u8; 16];
        d6[0] = 0x20;
        d6[1] = 0x01;
        d6[15] = 0x01;
        let v6 = wire::ConnectEvent {
            meta: wire_meta(b"nc"),
            daddr_v4: [0; 4],
            daddr_v6: d6,
            dport: 8443,
            is_ipv6: true,
        };
        let Event::Connect(e) = connect(&v6, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.daddr.to_string(), "2001::1");
    }

    #[test]
    fn socket_bind_maps_both_families() {
        let v4 = wire::SocketBindEvent {
            meta: wire_meta(b"nc"),
            laddr_v4: [0, 0, 0, 0],
            laddr_v6: [0; 16],
            lport: 4444,
            is_ipv6: false,
        };
        let Event::SocketBind(e) = socket_bind(&v4, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.local_addr.to_string(), "0.0.0.0");
        assert_eq!(e.local_port, 4444);

        let mut l6 = [0u8; 16];
        l6[15] = 0x01;
        let v6 = wire::SocketBindEvent {
            meta: wire_meta(b"nc"),
            laddr_v4: [0; 4],
            laddr_v6: l6,
            lport: 8443,
            is_ipv6: true,
        };
        let Event::SocketBind(e) = socket_bind(&v6, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.local_addr.to_string(), "::1");
    }

    #[test]
    fn udp_send_carries_size_and_maps_both_families() {
        let v4 = wire::UdpSendEvent {
            meta: wire_meta(b"dig"),
            daddr_v4: [8, 8, 8, 8],
            daddr_v6: [0; 16],
            dport: 53,
            is_ipv6: false,
            size: 42,
        };
        let Event::UdpSend(e) = udp_send(&v4, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.daddr.to_string(), "8.8.8.8");
        assert_eq!(e.dport, 53);
        assert_eq!(e.size, 42);

        let mut d6 = [0u8; 16];
        d6[15] = 0x01;
        let v6 = wire::UdpSendEvent {
            meta: wire_meta(b"dig"),
            daddr_v4: [0; 4],
            daddr_v6: d6,
            dport: 53,
            is_ipv6: true,
            size: 512,
        };
        let Event::UdpSend(e) = udp_send(&v6, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.daddr.to_string(), "::1");
        assert_eq!(e.size, 512);
    }

    #[test]
    fn udp_recv_reports_the_sender_and_received_size_for_both_families() {
        let v4 = wire::UdpRecvEvent {
            meta: wire_meta(b"dnsd"),
            peer_addr_v4: [203, 0, 113, 42],
            peer_addr_v6: [0; 16],
            peer_port: 53,
            is_ipv6: false,
            size: 31,
        };
        let Event::UdpRecv(e) = udp_recv(&v4, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.peer_addr.to_string(), "203.0.113.42");
        assert_eq!(e.peer_port, 53);
        assert_eq!(e.size, 31);

        let mut p6 = [0u8; 16];
        p6[15] = 0x01;
        let v6 = wire::UdpRecvEvent {
            meta: wire_meta(b"dnsd"),
            peer_addr_v4: [0; 4],
            peer_addr_v6: p6,
            peer_port: 5353,
            is_ipv6: true,
            size: 64,
        };
        let Event::UdpRecv(e) = udp_recv(&v6, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.peer_addr.to_string(), "::1");
        assert_eq!(e.peer_port, 5353);
    }

    #[test]
    fn socket_listen_resolved_carries_correlated_address() {
        let event = wire::SocketListenEvent {
            meta: wire_meta(b"nc"),
            laddr_v4: [0, 0, 0, 0],
            laddr_v6: [0; 16],
            lport: 4444,
            is_ipv6: false,
            addr_resolved: true,
            backlog: 1,
        };
        let Event::SocketListen(e) = socket_listen(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.local_addr.unwrap().to_string(), "0.0.0.0");
        assert_eq!(e.local_port, Some(4444));
        assert_eq!(e.backlog, 1);
    }

    #[test]
    fn socket_listen_unresolved_carries_no_address() {
        // Probe attached after bind(), or the kernel implicit-bound at listen()
        // time — this sensor never saw a matching bind() for this (pid, fd).
        let event = wire::SocketListenEvent {
            meta: wire_meta(b"nc"),
            laddr_v4: [9, 9, 9, 9], // garbage: must be ignored when unresolved
            laddr_v6: [0; 16],
            lport: 9999,
            is_ipv6: false,
            addr_resolved: false,
            backlog: 128,
        };
        let Event::SocketListen(e) = socket_listen(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.local_addr, None);
        assert_eq!(e.local_port, None);
        assert_eq!(e.backlog, 128);
    }

    #[test]
    fn socket_accept_carries_peer_not_local_address() {
        let event = wire::SocketAcceptEvent {
            meta: wire_meta(b"sshd"),
            listen_fd: 3,
            accepted_fd: 7,
            peer_addr_v4: [203, 0, 113, 42],
            peer_addr_v6: [0; 16],
            peer_port: 54321,
            is_ipv6: false,
        };
        let Event::SocketAccept(e) = socket_accept(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.listen_fd, 3);
        assert_eq!(e.accepted_fd, 7);
        assert_eq!(e.peer_addr.to_string(), "203.0.113.42");
        assert_eq!(e.peer_port, 54321);
    }

    #[test]
    fn socket_create_maps_domain_type_protocol_and_fd_one_to_one() {
        // AF_PACKET (17) / SOCK_RAW (3): the shape worth flagging, not an
        // AF_INET socket bind/connect would already show.
        let event = wire::SocketCreateEvent {
            meta: wire_meta(b"tcpdump"),
            domain: 17,
            socket_type: 3,
            protocol: 768,
            fd: 5,
        };
        let Event::SocketCreate(e) = socket_create(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.domain, 17);
        assert_eq!(e.socket_type, 3);
        assert_eq!(e.protocol, 768);
        assert_eq!(e.fd, 5);
    }

    /// A `DnsUdpQueryEvent` carrying `message` as its payload, from `dig` to 8.8.8.8.
    fn dns_udp_event(message: &[u8]) -> wire::DnsUdpQueryEvent {
        let mut payload = [0u8; wire::MAX_DNS_UDP_PAYLOAD];
        let kept = message.len().min(payload.len());
        payload[..kept].copy_from_slice(&message[..kept]);
        wire::DnsUdpQueryEvent {
            meta: wire_meta(b"dig"),
            daddr_v4: [8, 8, 8, 8],
            daddr_v6: [0; 16],
            dport: 53,
            payload_len: kept as u16,
            is_ipv6: false,
            payload,
        }
    }

    /// A standard recursive query for `name` (dotted), type `qtype`.
    fn dns_message(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend(label.bytes());
        }
        m.push(0);
        m.extend(qtype.to_be_bytes());
        m.extend([0, 1]);
        m
    }

    #[test]
    fn a_dns_udp_query_becomes_a_dns_query_event_with_no_answer() {
        let event = dns_udp_event(&dns_message("www.example.com", 28));
        let Some(Event::DnsQuery(e)) = dns_udp_query(&event, 0, None) else {
            panic!("a query must map to Event::DnsQuery")
        };
        assert_eq!(e.query, "www.example.com");
        assert_eq!(e.qtype, 28);
        // The response is not captured: no result, and a status that claims nothing.
        assert_eq!(e.result, None);
        assert!(e.results.is_empty());
        assert!(!e.results_truncated);
        assert_eq!(e.status, 0);
        assert_eq!(e.meta.comm, "dig");
    }

    #[test]
    fn a_dns_udp_query_for_a_private_name_is_redacted_like_the_uprobe_path() {
        let event = dns_udp_event(&dns_message("db01.prod.internal", 1));
        let Some(Event::DnsQuery(e)) = dns_udp_query(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.query, "[REDACTED].internal");
    }

    #[test]
    fn a_payload_that_is_not_a_dns_query_maps_to_nothing() {
        for junk in [
            b"#!/bin/sh\necho hello world, a script written to a reused descriptor\n".as_slice(),
            &[0u8; 40],
        ] {
            assert!(dns_udp_query(&dns_udp_event(junk), 0, None).is_none());
        }
    }

    #[test]
    fn the_captured_length_bounds_what_is_read() {
        // The message is complete in the buffer, but the kernel said fewer bytes were copied:
        // the rest is zero fill, not data, and a cut question is refused.
        let message = dns_message("www.example.com", 1);
        let mut event = dns_udp_event(&message);
        event.payload_len = 20;
        assert!(dns_udp_query(&event, 0, None).is_none());
        // A length past the buffer is clamped, not trusted.
        event.payload_len = u16::MAX;
        assert!(dns_udp_query(&event, 0, None).is_some());
    }
}

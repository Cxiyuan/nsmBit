//! Minimal userspace packet filter for the stage-1 CLI.
//!
//! Supported grammar (comma-separated conditions, all must match — logical AND):
//!
//! ```text
//! proto=tcp|udp|icmp
//! ip=ADDR          (source or destination)
//! src_ip=ADDR
//! dst_ip=ADDR
//! port=PORT        (TCP/UDP source or destination)
//! src_port=PORT
//! dst_port=PORT
//! ```
//!
//! `and`/`or`/`not` and parentheses are deliberately not supported. Filtering
//! happens entirely in userspace: non-matching packets are not written to the
//! pcapng file, while the original traffic is still passed to the host by the
//! XDP program. IP addresses may be IPv4 or IPv6; VLAN tags (up to two) are
//! skipped before the IP header is inspected, so tagged mirror traffic filters
//! correctly.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{json, Value};

use crate::error::{usage, ProbeError};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

impl Proto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "icmp" => Some(Self::Icmp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFilter {
    expression: String,
    pub proto: Option<Proto>,
    pub ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

impl PacketFilter {
    /// Parses and validates a filter expression. Any syntax error, unknown key,
    /// duplicate condition or out-of-range value is reported as a usage error
    /// (exit code 2) before capture starts.
    pub fn parse(expression: &str) -> Result<Self, ProbeError> {
        let trimmed = expression.trim();
        if trimmed.is_empty() {
            return Err(usage(
                "--filter must not be empty; omit --filter to capture every packet",
            ));
        }

        let mut filter = Self {
            expression: trimmed.to_string(),
            proto: None,
            ip: None,
            src_ip: None,
            dst_ip: None,
            port: None,
            src_port: None,
            dst_port: None,
        };
        let mut seen: Vec<&'static str> = Vec::new();

        for token in trimmed.split(',') {
            let token = token.trim();
            if token.is_empty() {
                return Err(usage(format!(
                    "--filter has an empty condition in {expression:?}"
                )));
            }
            let Some((raw_key, raw_value)) = token.split_once('=') else {
                return Err(usage(format!(
                    "--filter condition {token:?} must use key=value"
                )));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let value = raw_value.trim();
            if value.is_empty() {
                return Err(usage(format!("--filter condition {token:?} has no value")));
            }

            let canonical: &'static str = match key.as_str() {
                "proto" => "proto",
                "ip" => "ip",
                "src_ip" => "src_ip",
                "dst_ip" => "dst_ip",
                "port" => "port",
                "src_port" => "src_port",
                "dst_port" => "dst_port",
                other => {
                    return Err(usage(format!(
                        "unsupported --filter key {other:?}; supported keys: proto, ip, src_ip, \
                         dst_ip, port, src_port, dst_port"
                    )));
                }
            };
            if seen.contains(&canonical) {
                return Err(usage(format!(
                    "--filter sets {canonical} more than once in {expression:?}"
                )));
            }
            seen.push(canonical);

            match canonical {
                "proto" => {
                    let name = value.to_ascii_lowercase();
                    filter.proto = Some(Proto::from_name(&name).ok_or_else(|| {
                        usage(format!(
                            "--filter proto={value:?} is not supported; use tcp, udp or icmp"
                        ))
                    })?);
                }
                "ip" => filter.ip = Some(parse_ip("ip", value)?),
                "src_ip" => filter.src_ip = Some(parse_ip("src_ip", value)?),
                "dst_ip" => filter.dst_ip = Some(parse_ip("dst_ip", value)?),
                "port" => filter.port = Some(parse_port("port", value)?),
                "src_port" => filter.src_port = Some(parse_port("src_port", value)?),
                "dst_port" => filter.dst_port = Some(parse_port("dst_port", value)?),
                _ => unreachable!("canonical filter key is checked above"),
            }
        }

        Ok(filter)
    }

    pub fn is_empty(&self) -> bool {
        self.proto.is_none()
            && self.ip.is_none()
            && self.src_ip.is_none()
            && self.dst_ip.is_none()
            && self.port.is_none()
            && self.src_port.is_none()
            && self.dst_port.is_none()
    }

    /// Returns true when `frame` matches every configured condition.
    ///
    /// Frames that are not IPv4/IPv6 (for example ARP) never match a filter
    /// that requires an IP or protocol condition, but they are still captured
    /// when no filter is configured.
    pub fn matches(&self, frame: &[u8]) -> bool {
        if self.is_empty() {
            return true;
        }
        let Some(datagram) = inspect(frame) else {
            return false;
        };

        if let Some(proto) = self.proto {
            if datagram.proto != Some(proto) {
                return false;
            }
        }
        if let Some(ip) = self.ip {
            if datagram.src != ip && datagram.dst != ip {
                return false;
            }
        }
        if let Some(ip) = self.src_ip {
            if datagram.src != ip {
                return false;
            }
        }
        if let Some(ip) = self.dst_ip {
            if datagram.dst != ip {
                return false;
            }
        }
        if let Some(port) = self.port {
            let Some((from, to)) = datagram.ports else {
                return false;
            };
            if from != port && to != port {
                return false;
            }
        }
        if let Some(port) = self.src_port {
            if !port_matches(datagram.ports, Some(port), None) {
                return false;
            }
        }
        if let Some(port) = self.dst_port {
            if !port_matches(datagram.ports, None, Some(port)) {
                return false;
            }
        }
        true
    }

    /// Structured representation stored in `.meta.json`/`.stats.jsonl`.
    pub fn to_json(&self) -> Value {
        json!({
            "expression": self.expression,
            "proto": self.proto.map(Proto::as_str),
            "ip": self.ip.map(|value| value.to_string()),
            "src_ip": self.src_ip.map(|value| value.to_string()),
            "dst_ip": self.dst_ip.map(|value| value.to_string()),
            "port": self.port,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
        })
    }
}

impl fmt::Display for PacketFilter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.expression)
    }
}

fn parse_ip(key: &str, value: &str) -> Result<IpAddr, ProbeError> {
    value.parse::<IpAddr>().map_err(|_| {
        usage(format!(
            "--filter {key}={value:?} is not a valid IPv4 or IPv6 address"
        ))
    })
}

fn parse_port(key: &str, value: &str) -> Result<u16, ProbeError> {
    value.parse::<u16>().map_err(|_| {
        usage(format!(
            "--filter {key}={value:?} must be a port between 0 and 65535"
        ))
    })
}

fn port_matches(ports: Option<(u16, u16)>, source: Option<u16>, destination: Option<u16>) -> bool {
    let Some((from, to)) = ports else {
        return false;
    };
    source.is_none_or(|port| port == from) && destination.is_none_or(|port| port == to)
}

struct Datagram {
    proto: Option<Proto>,
    src: IpAddr,
    dst: IpAddr,
    ports: Option<(u16, u16)>,
}

/// Skips up to two VLAN tags and parses the IPv4/IPv6 header.
fn inspect(frame: &[u8]) -> Option<Datagram> {
    let mut offset = 12usize;
    let mut ethertype = read_u16(frame, offset)?;
    let mut tags = 0u8;
    while matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        if tags == 2 {
            return None;
        }
        offset += 4;
        ethertype = read_u16(frame, offset)?;
        tags += 1;
    }
    let payload_start = offset + 2;
    match ethertype {
        ETHERTYPE_IPV4 => inspect_ipv4(frame, payload_start),
        ETHERTYPE_IPV6 => inspect_ipv6(frame, payload_start),
        _ => None,
    }
}

fn inspect_ipv4(frame: &[u8], start: usize) -> Option<Datagram> {
    let version_ihl = *frame.get(start)?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_ihl & 0x0f) * 4;
    if header_len < 20 {
        return None;
    }
    let header = frame.get(start..start + header_len)?;

    let total_len = usize::from(read_u16(header, 2)?);
    if total_len != 0 && total_len < header_len {
        return None;
    }
    let fragment_field = read_u16(header, 6)?;
    let fragment_offset = fragment_field & 0x1fff;
    let protocol = header[9];
    let proto = match protocol {
        IP_PROTO_TCP => Some(Proto::Tcp),
        IP_PROTO_UDP => Some(Proto::Udp),
        IP_PROTO_ICMP => Some(Proto::Icmp),
        _ => None,
    };
    let src = IpAddr::V4(Ipv4Addr::new(
        header[12], header[13], header[14], header[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        header[16], header[17], header[18], header[19],
    ));
    let ports = if fragment_offset == 0 {
        tcp_udp_ports(frame, start + header_len, protocol)
    } else {
        // Non-first fragments do not carry a TCP/UDP header.
        None
    };

    Some(Datagram {
        proto,
        src,
        dst,
        ports,
    })
}

fn inspect_ipv6(frame: &[u8], start: usize) -> Option<Datagram> {
    let header = frame.get(start..start + 40)?;
    if header[0] >> 4 != 6 {
        return None;
    }

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&header[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&header[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut next_header = header[6];
    let mut offset = start + 40;
    let mut fragment_seen = false;
    let mut fragment_first = true;
    let mut hops = 0u8;

    loop {
        match next_header {
            IP_PROTO_TCP | IP_PROTO_UDP | IP_PROTO_ICMPV6 => break,
            // Hop-by-hop options, routing, destination options.
            0 | 43 | 60 => {
                let extension = frame.get(offset..offset + 2)?;
                next_header = extension[0];
                offset += (usize::from(extension[1]) + 1) * 8;
            }
            // Fragment header: 8 bytes, ports only on the first fragment.
            44 => {
                let extension = frame.get(offset..offset + 8)?;
                next_header = extension[0];
                fragment_seen = true;
                fragment_first = read_u16(extension, 2)? >> 3 == 0;
                offset += 8;
            }
            // Authentication header: length is in 4-byte units plus 2.
            51 => {
                let extension = frame.get(offset..offset + 2)?;
                next_header = extension[0];
                offset += (usize::from(extension[1]) + 2) * 4;
            }
            // ESP/other payloads cannot be parsed without keys or more state.
            _ => {
                return Some(Datagram {
                    proto: None,
                    src,
                    dst,
                    ports: None,
                });
            }
        }

        hops += 1;
        if hops > 8 || offset > frame.len() {
            return Some(Datagram {
                proto: None,
                src,
                dst,
                ports: None,
            });
        }
    }

    let proto = match next_header {
        IP_PROTO_TCP => Some(Proto::Tcp),
        IP_PROTO_UDP => Some(Proto::Udp),
        IP_PROTO_ICMPV6 => Some(Proto::Icmp),
        _ => None,
    };
    let ports = if fragment_seen && !fragment_first {
        None
    } else {
        tcp_udp_ports(frame, offset, next_header)
    };

    Some(Datagram {
        proto,
        src,
        dst,
        ports,
    })
}

fn tcp_udp_ports(frame: &[u8], offset: usize, protocol: u8) -> Option<(u16, u16)> {
    if protocol != IP_PROTO_TCP && protocol != IP_PROTO_UDP {
        return None;
    }
    let ports = frame.get(offset..offset + 4)?;
    Some((read_u16(ports, 0)?, read_u16(ports, 2)?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

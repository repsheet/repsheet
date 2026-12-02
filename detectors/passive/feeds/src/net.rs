//! IP networks: parsing, the canonical form decisions are written in, and the
//! checks that keep a feed from blocking what it must not.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address or network, host bits masked off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    /// `203.0.113.9`, `198.51.100.0/24`, `2001:db8::/32`. IPv4-mapped IPv6
    /// becomes IPv4, as the Repsheet module does.
    pub fn parse(text: &str) -> Result<Net, String> {
        let (a, p) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr = a
            .parse()
            .map_err(|_| format!("{text:?} is not an address"))?;
        let max = max_prefix(addr);
        let mut prefix = match p {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|&p| p <= max)
                .ok_or_else(|| format!("{text:?} has a bad prefix length"))?,
            None => max,
        };
        let mut addr = addr;
        if let IpAddr::V6(v6) = addr
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            if prefix < 96 {
                return Err(format!("{text:?} covers more than the IPv4-mapped range"));
            }
            addr = IpAddr::V4(v4);
            prefix -= 96;
        }
        Ok(Net {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// Whether `other` lies within this network.
    pub fn contains(&self, other: &Net) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4()
            && self.prefix <= other.prefix
            && mask(other.addr, self.prefix) == self.addr
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// Overlaps a range no public client comes from (private, loopback,
    /// link-local, documentation, multicast, reserved).
    pub fn reserved(&self) -> Option<&'static str> {
        RESERVED
            .iter()
            .find(|(net, _)| Net::parse(net).unwrap().overlaps(self))
            .map(|&(_, why)| why)
    }
}

impl fmt::Display for Net {
    /// The actor: a bare address for a single host, as the module stores it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == max_prefix(self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

const RESERVED: &[(&str, &str)] = &[
    ("0.0.0.0/8", "this network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "shared address space"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "IETF protocol assignments"),
    ("192.0.2.0/24", "documentation"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmarking"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("100::/64", "discard"),
    ("2001:db8::/32", "documentation"),
    ("fc00::/7", "unique local"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
];

fn max_prefix(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Net {
        Net::parse(s).unwrap()
    }

    #[test]
    fn parsing_and_canonical_form() {
        assert_eq!(n("1.10.16.0/20").to_string(), "1.10.16.0/20");
        assert_eq!(n("1.10.16.7/20").to_string(), "1.10.16.0/20");
        assert_eq!(n("171.25.193.25").to_string(), "171.25.193.25");
        assert_eq!(n("171.25.193.25/32").to_string(), "171.25.193.25");
        assert_eq!(n("2001:678:254::/48").to_string(), "2001:678:254::/48");
        assert_eq!(
            n("2001:678:254:0:0:0:0:1/128").to_string(),
            "2001:678:254::1"
        );
        assert_eq!(n("::ffff:1.2.3.4").to_string(), "1.2.3.4");
        assert_eq!(n("::ffff:1.2.3.0/120").to_string(), "1.2.3.0/24");
        assert_eq!(n("0.0.0.0/0").to_string(), "0.0.0.0/0");
        for bad in [
            "",
            "x",
            "1.2.3.4/33",
            "1.2.3.4/",
            "::/129",
            "1.2.3/24",
            "::ffff:0:0/80",
        ] {
            assert!(Net::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn containment() {
        assert!(n("1.2.0.0/16").contains(&n("1.2.3.4")));
        assert!(!n("1.2.3.4").contains(&n("1.2.0.0/16")));
        assert!(n("1.2.3.4").overlaps(&n("1.2.0.0/16")));
        assert!(!n("1.2.0.0/16").overlaps(&n("1.3.0.0/16")));
        assert!(!n("::/0").contains(&n("1.2.3.4")));
        assert!(n("0.0.0.0/0").contains(&n("1.2.3.4")));
    }

    #[test]
    fn reserved_ranges() {
        assert_eq!(n("10.1.0.0/16").reserved(), Some("private"));
        assert_eq!(n("8.0.0.0/7").reserved(), None);
        assert_eq!(n("0.0.0.0/1").reserved(), Some("this network"));
        assert_eq!(n("127.0.0.1").reserved(), Some("loopback"));
        assert_eq!(n("fd00::1").reserved(), Some("unique local"));
        assert_eq!(n("1.10.16.0/20").reserved(), None);
        assert_eq!(n("2001:678:254::/48").reserved(), None);
    }
}

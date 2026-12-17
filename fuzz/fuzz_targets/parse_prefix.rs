#![no_main]

use ipnetx::prefix::IpPrefix;
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv4Addr, Ipv6Addr};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(p) = s.parse::<IpPrefix<Ipv4Addr>>() {
        // Successful parses must round-trip through Display.
        let repr = p.to_string();
        let reparsed = repr
            .parse::<IpPrefix<Ipv4Addr>>()
            .expect("Display output must re-parse");
        assert_eq!(p, reparsed, "IPv4 round-trip failed for {repr}");

        // mask must be in [0, 32].
        assert!(p.mask() <= 32);

        // Parsing is canonical for IPv4: the address and the length each
        // have one accepted spelling, the one Display prints.
        assert_eq!(repr, s, "IPv4 parse accepted a non-canonical spelling");

        // masked() must be idempotent.
        assert_eq!(p.masked(), p.masked().masked());
    }

    if let Ok(p) = s.parse::<IpPrefix<Ipv6Addr>>() {
        let repr = p.to_string();
        let reparsed = repr
            .parse::<IpPrefix<Ipv6Addr>>()
            .expect("Display output must re-parse");
        assert_eq!(p, reparsed, "IPv6 round-trip failed for {repr}");

        assert!(p.mask() <= 128);

        // IPv6 addresses have many spellings, but the length has one.
        let len = s.rsplit_once('/').map(|(_, len)| len);
        assert_eq!(len, Some(p.mask().to_string().as_str()), "non-canonical length in {s:?}");
        assert_eq!(p.masked(), p.masked().masked());
    }
});

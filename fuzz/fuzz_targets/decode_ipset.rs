#![no_main]

use ipnetx::interfaces::IpAddress;
use ipnetx::ipset::IpSet;
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Decodes `data` as an `IpSet<A>` and, if that succeeds, checks that the
/// set is normalized and that the encoding is canonical: re-encoding gives
/// back exactly the input bytes.
fn check<A: IpAddress>(data: &[u8]) {
    let decoded = IpSet::<A>::decode(data);
    // The streaming decoder accepts the same input, minus the trailing-bytes
    // check: it stops after one set.
    let streamed = IpSet::<A>::decode_from(data);
    let Ok(set) = decoded else {
        return;
    };
    assert_eq!(streamed.ok().as_ref(), Some(&set));

    let ranges = set.ranges();
    for r in ranges {
        assert!(r.start() <= r.end());
    }
    for w in ranges.windows(2) {
        let end = w[0].end().to_u128();
        let next = w[1].start().to_u128();
        assert!(
            end < u128::MAX && next > end + 1,
            "normalization violated: end={end} next_start={next}"
        );
    }

    assert_eq!(set.encode(), data, "decoded set must re-encode to the input");
    assert_eq!(set.encoded_len(), data.len());
}

fuzz_target!(|data: &[u8]| {
    check::<Ipv4Addr>(data);
    check::<Ipv6Addr>(data);
});

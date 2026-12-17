//! Property-based regression tests.
//!
//! Covers algebraic laws, round-trips, and consistency invariants across
//! IpRange, IpPrefix, and IpSet for both IPv4 and IPv6.  Tests are
//! structured to act as a regression net over the O(m+n) rewrites of union,
//! difference, is_subset_of, and prefix decomposition.

use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{
    interfaces::IpAddress,
    ipset::{IpSet, IpSetBuilder},
    prefix::IpPrefix,
    range::IpRange,
};

// ── Strategies ────────────────────────────────────────────────────────────────

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<u32>().prop_map(Ipv4Addr::from_bits)
}

fn arb_ipv4_range() -> impl Strategy<Value = IpRange<Ipv4Addr>> {
    (any::<u32>(), any::<u32>()).prop_map(|(a, b)| {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        IpRange::new(Ipv4Addr::from_bits(lo), Ipv4Addr::from_bits(hi))
    })
}

fn arb_ipv4_prefix() -> impl Strategy<Value = IpPrefix<Ipv4Addr>> {
    (any::<u32>(), 0u8..=32u8)
        .prop_map(|(ip, mask)| IpPrefix::new(Ipv4Addr::from_bits(ip), mask).unwrap())
}

fn arb_ipv4_set() -> impl Strategy<Value = IpSet<Ipv4Addr>> {
    proptest::collection::vec(arb_ipv4_range(), 0..=8).prop_map(|ranges| {
        ranges
            .into_iter()
            .collect::<IpSetBuilder<Ipv4Addr>>()
            .build()
    })
}

// IPv6 addresses limited to the lower 32-bit range so that cardinalities stay
// manageable for tests that enumerate addresses or call prefixes().
fn arb_ipv6_small() -> impl Strategy<Value = Ipv6Addr> {
    any::<u32>().prop_map(|x| Ipv6Addr::from_bits(x as u128))
}

fn arb_ipv6_range_small() -> impl Strategy<Value = IpRange<Ipv6Addr>> {
    (any::<u32>(), any::<u32>()).prop_map(|(a, b)| {
        let (lo, hi) = if a <= b {
            (a as u128, b as u128)
        } else {
            (b as u128, a as u128)
        };
        IpRange::new(Ipv6Addr::from_bits(lo), Ipv6Addr::from_bits(hi))
    })
}

fn arb_ipv6_set_small() -> impl Strategy<Value = IpSet<Ipv6Addr>> {
    proptest::collection::vec(arb_ipv6_range_small(), 0..=8).prop_map(|ranges| {
        ranges
            .into_iter()
            .collect::<IpSetBuilder<Ipv6Addr>>()
            .build()
    })
}

// Full 128-bit address space — for IpRange/IpPrefix tests and algebra tests
// that don't enumerate individual addresses.
fn arb_ipv6() -> impl Strategy<Value = Ipv6Addr> {
    any::<u128>().prop_map(Ipv6Addr::from_bits)
}

fn arb_ipv6_prefix() -> impl Strategy<Value = IpPrefix<Ipv6Addr>> {
    (any::<u128>(), 0u8..=128u8)
        .prop_map(|(ip, mask)| IpPrefix::new(Ipv6Addr::from_bits(ip), mask).unwrap())
}

fn arb_ipv6_range_full() -> impl Strategy<Value = IpRange<Ipv6Addr>> {
    (any::<u128>(), any::<u128>()).prop_map(|(a, b)| {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        IpRange::new(Ipv6Addr::from_bits(lo), Ipv6Addr::from_bits(hi))
    })
}

fn arb_ipv6_set_full() -> impl Strategy<Value = IpSet<Ipv6Addr>> {
    proptest::collection::vec(arb_ipv6_range_full(), 0..=8).prop_map(|ranges| {
        ranges
            .into_iter()
            .collect::<IpSetBuilder<Ipv6Addr>>()
            .build()
    })
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn empty_v4() -> IpSet<Ipv4Addr> {
    IpSetBuilder::<Ipv4Addr>::new().build()
}

fn full_v4() -> IpSet<Ipv4Addr> {
    let mut b = IpSetBuilder::<Ipv4Addr>::new();
    b.add_range(IpRange::new(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST));
    b.build()
}

fn empty_v6() -> IpSet<Ipv6Addr> {
    IpSetBuilder::<Ipv6Addr>::new().build()
}

// ── IPv4: IpRange ─────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_range_contains_iff_in_bounds(r in arb_ipv4_range(), ip in arb_ipv4()) {
        let ip_u = ip.to_bits();
        let expected = ip_u >= r.start().to_bits() && ip_u <= r.end().to_bits();
        prop_assert_eq!(r.contains(ip), expected);
    }

    #[test]
    fn prop_v4_range_overlaps_reflexive(r in arb_ipv4_range()) {
        prop_assert!(r.overlaps(&r));
    }

    #[test]
    fn prop_v4_range_overlaps_symmetric(a in arb_ipv4_range(), b in arb_ipv4_range()) {
        prop_assert_eq!(a.overlaps(&b), b.overlaps(&a));
    }

    #[test]
    fn prop_v4_range_prefixes_cover_exact_addresses(r in arb_ipv4_range()) {
        // Rebuilding from prefix decomposition produces the same set as the range.
        let mut from_prefixes = IpSetBuilder::<Ipv4Addr>::new();
        for p in r.prefixes() {
            from_prefixes.add_prefix(p);
        }
        let mut from_range = IpSetBuilder::<Ipv4Addr>::new();
        from_range.add_range(r);
        prop_assert_eq!(from_prefixes.build(), from_range.build());
    }

    #[test]
    fn prop_v4_range_each_prefix_is_valid_cidr(r in arb_ipv4_range()) {
        // Every prefix from prefixes() round-trips through to_range().prefix().
        for p in r.prefixes() {
            let recovered = p.masked().to_range().prefix();
            prop_assert!(
                recovered.is_some(),
                "prefix {:?} did not round-trip; to_range().prefix() was None",
                p
            );
        }
    }
}

// ── IPv4: IpPrefix ────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_prefix_contains_iff_in_range(p in arb_ipv4_prefix(), ip in arb_ipv4()) {
        prop_assert_eq!(p.contains(ip), p.to_range().contains(ip));
    }

    #[test]
    fn prop_v4_prefix_to_range_roundtrip(p in arb_ipv4_prefix()) {
        // masked() gives canonical form; its range must identify as the same prefix.
        let canonical = p.masked();
        let recovered = canonical
            .to_range()
            .prefix()
            .expect("canonical prefix range must identify as CIDR");
        prop_assert_eq!(recovered, canonical);
    }

    #[test]
    fn prop_v4_prefix_masked_is_idempotent(p in arb_ipv4_prefix()) {
        prop_assert_eq!(p.masked().masked(), p.masked());
    }

    #[test]
    fn prop_v4_prefix_overlaps_self(p in arb_ipv4_prefix()) {
        prop_assert!(p.overlaps(&p));
    }

    #[test]
    fn prop_v4_prefix_overlaps_symmetric(a in arb_ipv4_prefix(), b in arb_ipv4_prefix()) {
        prop_assert_eq!(a.overlaps(&b), b.overlaps(&a));
    }
}

// ── IPv4: Union laws ──────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_union_commutative(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        prop_assert_eq!(a.union(&b), b.union(&a));
    }

    #[test]
    fn prop_v4_union_associative(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        c in arb_ipv4_set(),
    ) {
        prop_assert_eq!(a.union(&b).union(&c), a.union(&b.union(&c)));
    }

    #[test]
    fn prop_v4_union_identity(a in arb_ipv4_set()) {
        prop_assert_eq!(a.union(&empty_v4()), a.clone());
        prop_assert_eq!(empty_v4().union(&a), a);
    }

    #[test]
    fn prop_v4_union_with_full_is_full(a in arb_ipv4_set()) {
        prop_assert_eq!(a.union(&full_v4()), full_v4());
    }

    #[test]
    fn prop_v4_union_idempotent(a in arb_ipv4_set()) {
        prop_assert_eq!(a.union(&a), a);
    }
}

// ── IPv4: Intersection laws ───────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_intersection_commutative(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        prop_assert_eq!(a.intersection(&b), b.intersection(&a));
    }

    #[test]
    fn prop_v4_intersection_associative(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        c in arb_ipv4_set(),
    ) {
        prop_assert_eq!(
            a.intersection(&b).intersection(&c),
            a.intersection(&b.intersection(&c))
        );
    }

    #[test]
    fn prop_v4_intersection_with_empty_is_empty(a in arb_ipv4_set()) {
        prop_assert_eq!(a.intersection(&empty_v4()), empty_v4());
        prop_assert_eq!(empty_v4().intersection(&a), empty_v4());
    }

    #[test]
    fn prop_v4_intersection_with_full_is_self(a in arb_ipv4_set()) {
        prop_assert_eq!(a.intersection(&full_v4()), a);
    }

    #[test]
    fn prop_v4_intersection_idempotent(a in arb_ipv4_set()) {
        prop_assert_eq!(a.intersection(&a), a);
    }
}

// ── IPv4: Absorption and distributivity ───────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_absorption_union_of_intersection(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ∪ (a ∩ b) == a
        prop_assert_eq!(a.union(&a.intersection(&b)), a);
    }

    #[test]
    fn prop_v4_absorption_intersection_of_union(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ∩ (a ∪ b) == a
        prop_assert_eq!(a.intersection(&a.union(&b)), a);
    }

    #[test]
    fn prop_v4_distributivity_intersection_over_union(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        c in arb_ipv4_set(),
    ) {
        // a ∩ (b ∪ c) == (a ∩ b) ∪ (a ∩ c)
        prop_assert_eq!(
            a.intersection(&b.union(&c)),
            a.intersection(&b).union(&a.intersection(&c))
        );
    }

    #[test]
    fn prop_v4_distributivity_union_over_intersection(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        c in arb_ipv4_set(),
    ) {
        // a ∪ (b ∩ c) == (a ∪ b) ∩ (a ∪ c)
        prop_assert_eq!(
            a.union(&b.intersection(&c)),
            a.union(&b).intersection(&a.union(&c))
        );
    }
}

// ── IPv4: Complement laws ─────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_complement_involution(a in arb_ipv4_set()) {
        prop_assert_eq!(a.complement().complement(), a);
    }

    #[test]
    fn prop_v4_complement_union_is_full(a in arb_ipv4_set()) {
        prop_assert_eq!(a.union(&a.complement()), full_v4());
    }

    #[test]
    fn prop_v4_complement_intersection_is_empty(a in arb_ipv4_set()) {
        prop_assert!(a.intersection(&a.complement()).is_empty());
    }

    #[test]
    fn prop_v4_de_morgan_union(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // complement(a ∪ b) == complement(a) ∩ complement(b)
        prop_assert_eq!(
            a.union(&b).complement(),
            a.complement().intersection(&b.complement())
        );
    }

    #[test]
    fn prop_v4_de_morgan_intersection(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // complement(a ∩ b) == complement(a) ∪ complement(b)
        prop_assert_eq!(
            a.intersection(&b).complement(),
            a.complement().union(&b.complement())
        );
    }
}

// ── IPv4: Difference laws ─────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_difference_self_is_empty(a in arb_ipv4_set()) {
        prop_assert!(a.difference(&a).is_empty());
    }

    #[test]
    fn prop_v4_difference_with_empty(a in arb_ipv4_set()) {
        prop_assert_eq!(a.difference(&empty_v4()), a.clone());
        prop_assert!(empty_v4().difference(&a).is_empty());
    }

    #[test]
    fn prop_v4_difference_with_full_is_empty(a in arb_ipv4_set()) {
        prop_assert!(a.difference(&full_v4()).is_empty());
    }

    #[test]
    fn prop_v4_difference_equals_intersection_with_complement(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
    ) {
        // a ∖ b == a ∩ complement(b)  — cross-validates difference against complement+intersection
        prop_assert_eq!(a.difference(&b), a.intersection(&b.complement()));
    }

    #[test]
    fn prop_v4_difference_disjoint_from_subtracted(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // (a ∖ b) ∩ b == ∅
        prop_assert!(a.difference(&b).intersection(&b).is_empty());
    }

    #[test]
    fn prop_v4_difference_is_subset_of_original(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ∖ b ⊆ a
        prop_assert!(a.difference(&b).is_subset_of(&a));
    }

    #[test]
    fn prop_v4_original_subset_of_difference_union_b(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ⊆ (a ∖ b) ∪ b
        prop_assert!(a.is_subset_of(&a.difference(&b).union(&b)));
    }
}

// ── IPv4: Subset / superset ───────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_subset_reflexive(a in arb_ipv4_set()) {
        prop_assert!(a.is_subset_of(&a));
        prop_assert!(a.is_superset_of(&a));
    }

    #[test]
    fn prop_v4_empty_is_subset_of_everything(a in arb_ipv4_set()) {
        prop_assert!(empty_v4().is_subset_of(&a));
        prop_assert!(a.is_superset_of(&empty_v4()));
    }

    #[test]
    fn prop_v4_everything_is_subset_of_full(a in arb_ipv4_set()) {
        prop_assert!(a.is_subset_of(&full_v4()));
    }

    #[test]
    fn prop_v4_subset_iff_intersection_eq_self(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ⊆ b  ←→  a ∩ b == a
        prop_assert_eq!(a.is_subset_of(&b), a.intersection(&b) == a);
    }

    #[test]
    fn prop_v4_subset_iff_union_eq_other(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ⊆ b  ←→  a ∪ b == b
        prop_assert_eq!(a.is_subset_of(&b), a.union(&b) == b);
    }

    #[test]
    fn prop_v4_subset_iff_difference_empty(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ⊆ b  ←→  a ∖ b == ∅
        prop_assert_eq!(a.is_subset_of(&b), a.difference(&b).is_empty());
    }

    #[test]
    fn prop_v4_subset_antisymmetric(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // a ⊆ b ∧ b ⊆ a  →  a == b
        if a.is_subset_of(&b) && b.is_subset_of(&a) {
            prop_assert_eq!(a, b);
        }
    }

    #[test]
    fn prop_v4_subset_transitive(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        c in arb_ipv4_set(),
    ) {
        // a ⊆ b ∧ b ⊆ c  →  a ⊆ c
        if a.is_subset_of(&b) && b.is_subset_of(&c) {
            prop_assert!(a.is_subset_of(&c));
        }
    }
}

// ── IPv4: Overlaps ────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_overlaps_symmetric(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        prop_assert_eq!(a.overlaps_ip_set(&b), b.overlaps_ip_set(&a));
    }

    #[test]
    fn prop_v4_overlaps_iff_intersection_nonempty(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        prop_assert_eq!(a.overlaps_ip_set(&b), !a.intersection(&b).is_empty());
    }

    #[test]
    fn prop_v4_empty_does_not_overlap(a in arb_ipv4_set()) {
        prop_assert!(!empty_v4().overlaps_ip_set(&a));
        prop_assert!(!a.overlaps_ip_set(&empty_v4()));
    }
}

// ── IPv4: Count / cardinality ─────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_count_inclusion_exclusion(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // |a ∪ b| + |a ∩ b| == |a| + |b|
        prop_assert_eq!(
            a.union(&b).count() + a.intersection(&b).count(),
            a.count() + b.count()
        );
    }

    #[test]
    fn prop_v4_count_complement(a in arb_ipv4_set()) {
        // |a| + |complement(a)| == 2^32
        prop_assert_eq!(a.count() + a.complement().count(), 1u128 << 32);
    }

    #[test]
    fn prop_v4_count_difference(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        // |a ∖ b| == |a| − |a ∩ b|
        prop_assert_eq!(
            a.difference(&b).count(),
            a.count() - a.intersection(&b).count()
        );
    }

    #[test]
    fn prop_v4_count_monotone_union(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        let u = a.union(&b).count();
        prop_assert!(u >= a.count(), "|a ∪ b| < |a|");
        prop_assert!(u >= b.count(), "|a ∪ b| < |b|");
    }

    #[test]
    fn prop_v4_count_monotone_intersection(a in arb_ipv4_set(), b in arb_ipv4_set()) {
        let i = a.intersection(&b).count();
        prop_assert!(i <= a.count(), "|a ∩ b| > |a|");
        prop_assert!(i <= b.count(), "|a ∩ b| > |b|");
    }
}

// ── IPv4: Prefix round-trips ──────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_ipset_prefixes_roundtrip(a in arb_ipv4_set()) {
        // IpSet::prefixes() decomposes exactly; rebuilding gives the same set.
        let rebuilt: IpSetBuilder<Ipv4Addr> = a.prefixes().into_iter().collect();
        prop_assert_eq!(rebuilt.build(), a);
    }

    #[test]
    fn prop_v4_ipset_prefixes_idempotent(a in arb_ipv4_set()) {
        prop_assert_eq!(a.prefixes(), a.prefixes());
    }
}

// ── IPv4: Contains consistency ────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_contains_ip_iff_in_some_range(a in arb_ipv4_set(), ip in arb_ipv4()) {
        let expected = a.ranges().iter().any(|r| r.contains(ip));
        prop_assert_eq!(a.contains_ip(ip), expected);
    }

    #[test]
    fn prop_v4_contains_ip_union(a in arb_ipv4_set(), b in arb_ipv4_set(), ip in arb_ipv4()) {
        // ip ∈ a ∪ b  ←→  ip ∈ a OR ip ∈ b
        prop_assert_eq!(
            a.union(&b).contains_ip(ip),
            a.contains_ip(ip) || b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v4_contains_ip_intersection(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        ip in arb_ipv4(),
    ) {
        // ip ∈ a ∩ b  ←→  ip ∈ a AND ip ∈ b
        prop_assert_eq!(
            a.intersection(&b).contains_ip(ip),
            a.contains_ip(ip) && b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v4_contains_ip_difference(
        a in arb_ipv4_set(),
        b in arb_ipv4_set(),
        ip in arb_ipv4(),
    ) {
        // ip ∈ a ∖ b  ←→  ip ∈ a AND ip ∉ b
        prop_assert_eq!(
            a.difference(&b).contains_ip(ip),
            a.contains_ip(ip) && !b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v4_contains_ip_complement(a in arb_ipv4_set(), ip in arb_ipv4()) {
        // ip ∈ complement(a)  ←→  ip ∉ a
        prop_assert_eq!(a.complement().contains_ip(ip), !a.contains_ip(ip));
    }

    #[test]
    fn prop_v4_contains_range_implies_is_subset(a in arb_ipv4_set(), r in arb_ipv4_range()) {
        // contains_range(r) → the set {r} is a subset of a
        if a.contains_range(r) {
            let mut br = IpSetBuilder::<Ipv4Addr>::new();
            br.add_range(r);
            prop_assert!(br.build().is_subset_of(&a));
        }
    }
}

// ── IPv4: Normalization invariant ─────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v4_ranges_sorted_nonoverlapping_nonadjacent(a in arb_ipv4_set()) {
        // Consecutive stored ranges must be strictly separated (not adjacent, not overlapping).
        for w in a.ranges().windows(2) {
            let end = w[0].end().to_bits() as u128;
            let start = w[1].start().to_bits() as u128;
            prop_assert!(
                end + 1 < start,
                "ranges not properly separated: prev_end={end} next_start={start}"
            );
        }
    }
}

// ── IPv6: IpRange ─────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_range_contains_iff_in_bounds(r in arb_ipv6_range_full(), ip in arb_ipv6()) {
        let ip_u = ip.to_bits();
        let expected = ip_u >= r.start().to_bits() && ip_u <= r.end().to_bits();
        prop_assert_eq!(r.contains(ip), expected);
    }

    #[test]
    fn prop_v6_range_overlaps_reflexive(r in arb_ipv6_range_full()) {
        prop_assert!(r.overlaps(&r));
    }

    #[test]
    fn prop_v6_range_overlaps_symmetric(a in arb_ipv6_range_full(), b in arb_ipv6_range_full()) {
        prop_assert_eq!(a.overlaps(&b), b.overlaps(&a));
    }

    #[test]
    fn prop_v6_range_prefixes_cover_exact_addresses(r in arb_ipv6_range_small()) {
        // Use small ranges so prefix decomposition stays tractable.
        let mut from_prefixes = IpSetBuilder::<Ipv6Addr>::new();
        for p in r.prefixes() {
            from_prefixes.add_prefix(p);
        }
        let mut from_range = IpSetBuilder::<Ipv6Addr>::new();
        from_range.add_range(r);
        prop_assert_eq!(from_prefixes.build(), from_range.build());
    }

    #[test]
    fn prop_v6_range_each_prefix_is_valid_cidr(r in arb_ipv6_range_small()) {
        for p in r.prefixes() {
            let recovered = p.masked().to_range().prefix();
            prop_assert!(
                recovered.is_some(),
                "prefix {:?} did not round-trip; to_range().prefix() was None",
                p
            );
        }
    }
}

// ── IPv6: IpPrefix ────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_prefix_contains_iff_in_range(p in arb_ipv6_prefix(), ip in arb_ipv6()) {
        prop_assert_eq!(p.contains(ip), p.to_range().contains(ip));
    }

    #[test]
    fn prop_v6_prefix_to_range_roundtrip(p in arb_ipv6_prefix()) {
        let canonical = p.masked();
        let recovered = canonical
            .to_range()
            .prefix()
            .expect("canonical prefix range must identify as CIDR");
        prop_assert_eq!(recovered, canonical);
    }

    #[test]
    fn prop_v6_prefix_masked_is_idempotent(p in arb_ipv6_prefix()) {
        prop_assert_eq!(p.masked().masked(), p.masked());
    }

    #[test]
    fn prop_v6_prefix_overlaps_self(p in arb_ipv6_prefix()) {
        prop_assert!(p.overlaps(&p));
    }

    #[test]
    fn prop_v6_prefix_overlaps_symmetric(a in arb_ipv6_prefix(), b in arb_ipv6_prefix()) {
        prop_assert_eq!(a.overlaps(&b), b.overlaps(&a));
    }
}

// ── IPv6: Union laws ──────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_union_commutative(a in arb_ipv6_set_full(), b in arb_ipv6_set_full()) {
        prop_assert_eq!(a.union(&b), b.union(&a));
    }

    #[test]
    fn prop_v6_union_associative(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
        c in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.union(&b).union(&c), a.union(&b.union(&c)));
    }

    #[test]
    fn prop_v6_union_identity(a in arb_ipv6_set_full()) {
        prop_assert_eq!(a.union(&empty_v6()), a.clone());
        prop_assert_eq!(empty_v6().union(&a), a);
    }

    #[test]
    fn prop_v6_union_idempotent(a in arb_ipv6_set_full()) {
        prop_assert_eq!(a.union(&a), a);
    }
}

// ── IPv6: Intersection laws ───────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_intersection_commutative(a in arb_ipv6_set_full(), b in arb_ipv6_set_full()) {
        prop_assert_eq!(a.intersection(&b), b.intersection(&a));
    }

    #[test]
    fn prop_v6_intersection_associative(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
        c in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(
            a.intersection(&b).intersection(&c),
            a.intersection(&b.intersection(&c))
        );
    }

    #[test]
    fn prop_v6_intersection_idempotent(a in arb_ipv6_set_full()) {
        prop_assert_eq!(a.intersection(&a), a);
    }
}

// ── IPv6: Complement laws ─────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_complement_involution(a in arb_ipv6_set_full()) {
        prop_assert_eq!(a.complement().complement(), a);
    }

    #[test]
    fn prop_v6_complement_intersection_is_empty(a in arb_ipv6_set_full()) {
        prop_assert!(a.intersection(&a.complement()).is_empty());
    }

    #[test]
    fn prop_v6_de_morgan_union(a in arb_ipv6_set_full(), b in arb_ipv6_set_full()) {
        prop_assert_eq!(
            a.union(&b).complement(),
            a.complement().intersection(&b.complement())
        );
    }

    #[test]
    fn prop_v6_de_morgan_intersection(a in arb_ipv6_set_full(), b in arb_ipv6_set_full()) {
        prop_assert_eq!(
            a.intersection(&b).complement(),
            a.complement().union(&b.complement())
        );
    }
}

// ── IPv6: Difference laws ─────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_difference_equals_intersection_with_complement(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.difference(&b), a.intersection(&b.complement()));
    }

    #[test]
    fn prop_v6_difference_disjoint_from_subtracted(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert!(a.difference(&b).intersection(&b).is_empty());
    }

    #[test]
    fn prop_v6_difference_is_subset_of_original(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert!(a.difference(&b).is_subset_of(&a));
    }
}

// ── IPv6: Subset ──────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_subset_iff_intersection_eq_self(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.is_subset_of(&b), a.intersection(&b) == a);
    }

    #[test]
    fn prop_v6_subset_iff_union_eq_other(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.is_subset_of(&b), a.union(&b) == b);
    }

    #[test]
    fn prop_v6_subset_iff_difference_empty(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.is_subset_of(&b), a.difference(&b).is_empty());
    }
}

// ── IPv6: Overlaps ────────────────────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_overlaps_symmetric(a in arb_ipv6_set_full(), b in arb_ipv6_set_full()) {
        prop_assert_eq!(a.overlaps_ip_set(&b), b.overlaps_ip_set(&a));
    }

    #[test]
    fn prop_v6_overlaps_iff_intersection_nonempty(
        a in arb_ipv6_set_full(),
        b in arb_ipv6_set_full(),
    ) {
        prop_assert_eq!(a.overlaps_ip_set(&b), !a.intersection(&b).is_empty());
    }
}

// ── IPv6: Normalization invariant ─────────────────────────────────────────────

proptest! {
    #[test]
    fn prop_v6_ranges_sorted_nonoverlapping_nonadjacent(a in arb_ipv6_set_full()) {
        for w in a.ranges().windows(2) {
            let end = w[0].end().to_bits();
            let start = w[1].start().to_bits();
            // end < u128::MAX here (there can be no next range if end were u128::MAX)
            prop_assert!(
                end.checked_add(1).map_or(false, |n| n < start),
                "ranges not properly separated: prev_end={end} next_start={start}"
            );
        }
    }
}

// ── IPv6: Small-space count, prefixes, and membership ────────────────────────

proptest! {
    #[test]
    fn prop_v6_count_inclusion_exclusion(
        a in arb_ipv6_set_small(),
        b in arb_ipv6_set_small(),
    ) {
        prop_assert_eq!(
            a.union(&b).count() + a.intersection(&b).count(),
            a.count() + b.count()
        );
    }

    #[test]
    fn prop_v6_ipset_prefixes_roundtrip(a in arb_ipv6_set_small()) {
        let rebuilt: IpSetBuilder<Ipv6Addr> = a.prefixes().into_iter().collect();
        prop_assert_eq!(rebuilt.build(), a);
    }

    #[test]
    fn prop_v6_contains_ip_union(
        a in arb_ipv6_set_small(),
        b in arb_ipv6_set_small(),
        ip in arb_ipv6_small(),
    ) {
        prop_assert_eq!(
            a.union(&b).contains_ip(ip),
            a.contains_ip(ip) || b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v6_contains_ip_intersection(
        a in arb_ipv6_set_small(),
        b in arb_ipv6_set_small(),
        ip in arb_ipv6_small(),
    ) {
        prop_assert_eq!(
            a.intersection(&b).contains_ip(ip),
            a.contains_ip(ip) && b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v6_contains_ip_difference(
        a in arb_ipv6_set_small(),
        b in arb_ipv6_set_small(),
        ip in arb_ipv6_small(),
    ) {
        prop_assert_eq!(
            a.difference(&b).contains_ip(ip),
            a.contains_ip(ip) && !b.contains_ip(ip)
        );
    }

    #[test]
    fn prop_v6_contains_ip_complement(a in arb_ipv6_set_small(), ip in arb_ipv6_small()) {
        // ip is in the lower 32-bit subspace; complement covers everything not in a,
        // including both gaps within that subspace and the entire upper range.
        prop_assert_eq!(a.complement().contains_ip(ip), !a.contains_ip(ip));
    }
}

// ── IpPrefix::covers ──────────────────────────────────────────────────────────

/// Two prefixes that are often nested: independently random pairs almost never
/// are, so half the time the second one reuses the first one's address.
fn arb_related_pair<A>(
    first: impl Strategy<Value = IpPrefix<A>>,
    second: impl Strategy<Value = IpPrefix<A>>,
    bits: u8,
) -> impl Strategy<Value = (IpPrefix<A>, IpPrefix<A>)>
where
    A: IpAddress + 'static,
{
    (first, second, 0..=bits, any::<bool>()).prop_map(|(a, b, len, reuse)| {
        let b = if reuse {
            IpPrefix::new(a.ip(), len).unwrap()
        } else {
            b
        };
        (a, b)
    })
}

macro_rules! covers_props {
    ($by_range:ident, $overlap:ident, $mutual:ident, $prefix:ident, $bits:expr) => {
        proptest! {
            #[test]
            fn $by_range((a, b) in arb_related_pair($prefix(), $prefix(), $bits)) {
                let (outer, inner) = (a.to_range(), b.to_range());
                let expected = outer.start() <= inner.start() && inner.end() <= outer.end();
                prop_assert_eq!(a.covers(&b), expected);
            }

            #[test]
            fn $overlap((a, b) in arb_related_pair($prefix(), $prefix(), $bits)) {
                // CIDR blocks either nest or are disjoint.
                prop_assert_eq!(a.overlaps(&b), a.covers(&b) || b.covers(&a));
            }

            #[test]
            fn $mutual((a, b) in arb_related_pair($prefix(), $prefix(), $bits)) {
                prop_assert_eq!(a.covers(&b) && b.covers(&a), a.masked() == b.masked());
            }
        }
    };
}

covers_props!(
    prop_v4_covers_is_range_containment,
    prop_v4_overlap_is_cover_either_way,
    prop_v4_mutual_cover_is_same_network,
    arb_ipv4_prefix,
    32
);
covers_props!(
    prop_v6_covers_is_range_containment,
    prop_v6_overlap_is_cover_either_way,
    prop_v6_mutual_cover_is_same_network,
    arb_ipv6_prefix,
    128
);

// ── Builder merging ───────────────────────────────────────────────────────────

proptest! {
    /// Merging as the builder grows never changes what it builds: a builder
    /// that merges after almost every call matches one that never does.
    #[test]
    fn prop_builder_merging_never_changes_the_set(
        ops in proptest::collection::vec((any::<bool>(), arb_ipv4_range()), 0..=64),
        floor in 1usize..=8,
    ) {
        let mut eager = IpSetBuilder::<Ipv4Addr>::with_merge_floor(floor);
        let mut lazy = IpSetBuilder::<Ipv4Addr>::with_merge_floor(usize::MAX);
        for (add, range) in ops {
            if add {
                eager.add_range(range);
                lazy.add_range(range);
            } else {
                eager.remove_range(range);
                lazy.remove_range(range);
            }
        }
        prop_assert_eq!(eager.build(), lazy.build());
    }
}

// ── Binary encoding ───────────────────────────────────────────────────────────

/// Every range of `set` is sorted, non-overlapping and non-adjacent.
fn is_normalized<A: IpAddress>(set: &IpSet<A>) -> bool {
    set.ranges().iter().all(|r| r.start() <= r.end())
        && set.ranges().windows(2).all(|w| {
            w[0].end()
                .to_u128()
                .checked_add(1)
                .is_some_and(|e| e < w[1].start().to_u128())
        })
}

/// Up to 64 ranges, so encodings regularly need a two-byte count.
fn arb_ipv4_set_large() -> impl Strategy<Value = IpSet<Ipv4Addr>> {
    proptest::collection::vec(arb_ipv4_range(), 0..=64).prop_map(|ranges| {
        ranges
            .into_iter()
            .collect::<IpSetBuilder<Ipv4Addr>>()
            .build()
    })
}

/// Two sets that are often equal: independent random sets almost never are,
/// so half the time the second one is rebuilt from the first one's ranges in
/// a different order and split differently.
fn arb_set_pair<A, S>(set: fn() -> S) -> impl Strategy<Value = (IpSet<A>, IpSet<A>)>
where
    A: IpAddress + 'static,
    S: Strategy<Value = IpSet<A>>,
{
    (set(), set(), any::<bool>()).prop_map(|(a, b, same)| {
        if same {
            let mut builder = IpSetBuilder::new();
            for r in a.ranges().iter().rev() {
                builder.add_ip(r.start());
                builder.add_range(*r);
            }
            (a, builder.build())
        } else {
            (a, b)
        }
    })
}

macro_rules! encoding_props {
    (
        $addr:ty, $set:ident,
        $round_trip:ident, $canonical:ident, $random_bytes:ident, $mutated:ident,
        $truncated:ident
    ) => {
        proptest! {
            #[test]
            fn $round_trip(s in $set()) {
                let bytes = s.encode();
                prop_assert_eq!(bytes.len(), s.encoded_len());
                prop_assert_eq!(IpSet::<$addr>::decode(&bytes).unwrap(), s.clone());
                prop_assert_eq!(IpSet::<$addr>::decode_from(&bytes[..]).unwrap(), s);
            }

            #[test]
            fn $canonical((a, b) in arb_set_pair($set)) {
                prop_assert_eq!(a.encode() == b.encode(), a == b);
            }

            #[test]
            fn $random_bytes(
                body in proptest::collection::vec(any::<u8>(), 0..=96),
                header in any::<bool>(),
            ) {
                // Half the inputs get a valid header so the body is reached.
                let mut bytes = if header {
                    let mut h = b"IPNX\x01".to_vec();
                    h.push(if <$addr>::BITS == 32 { 4 } else { 6 });
                    h
                } else {
                    Vec::new()
                };
                bytes.extend_from_slice(&body);
                if let Ok(s) = IpSet::<$addr>::decode(&bytes) {
                    prop_assert!(is_normalized(&s));
                    // Canonical: the only accepted bytes are the encoding.
                    prop_assert_eq!(s.encode(), bytes);
                }
            }

            #[test]
            fn $mutated(s in $set(), at in any::<prop::sample::Index>(), byte in any::<u8>()) {
                // A one-byte change to a valid encoding either decodes to a
                // set that encodes back to exactly those bytes, or fails.
                let mut bytes = s.encode();
                let i = at.index(bytes.len());
                bytes[i] = byte;
                if let Ok(t) = IpSet::<$addr>::decode(&bytes) {
                    prop_assert!(is_normalized(&t));
                    prop_assert_eq!(t.encode(), bytes);
                }
            }

            #[test]
            fn $truncated(s in $set(), cut in any::<prop::sample::Index>()) {
                let bytes = s.encode();
                let len = cut.index(bytes.len());
                prop_assert!(IpSet::<$addr>::decode(&bytes[..len]).is_err());
            }
        }
    };
}

encoding_props!(
    Ipv4Addr,
    arb_ipv4_set_large,
    prop_v4_decode_inverts_encode,
    prop_v4_encoding_is_canonical,
    prop_v4_decode_random_bytes_never_panics,
    prop_v4_decode_mutated_encoding_is_canonical_or_rejected,
    prop_v4_truncated_encoding_is_rejected
);
/// Sets of aligned IPv6 prefixes of any length, /0 to /128: the case the
/// IPv6 trailing-zero layout is for.
fn arb_ipv6_prefix_set() -> impl Strategy<Value = IpSet<Ipv6Addr>> {
    proptest::collection::vec(arb_ipv6_prefix(), 0..=8).prop_map(|prefixes| {
        prefixes
            .into_iter()
            .map(|p| p.masked())
            .collect::<IpSetBuilder<Ipv6Addr>>()
            .build()
    })
}

encoding_props!(
    Ipv6Addr,
    arb_ipv6_prefix_set,
    prop_v6_prefixes_decode_inverts_encode,
    prop_v6_prefixes_encoding_is_canonical,
    prop_v6_prefixes_decode_random_bytes_never_panics,
    prop_v6_prefixes_decode_mutated_encoding_is_canonical_or_rejected,
    prop_v6_prefixes_truncated_encoding_is_rejected
);
encoding_props!(
    Ipv6Addr,
    arb_ipv6_set_full,
    prop_v6_decode_inverts_encode,
    prop_v6_encoding_is_canonical,
    prop_v6_decode_random_bytes_never_panics,
    prop_v6_decode_mutated_encoding_is_canonical_or_rejected,
    prop_v6_truncated_encoding_is_rejected
);

proptest! {
    /// Each IPv4 range costs at most 10 bytes (two 5-byte varints), plus a
    /// header of at most 16.
    #[test]
    fn prop_v4_encoded_size_bound(s in arb_ipv4_set_large()) {
        prop_assert!(s.encoded_len() <= 16 + 10 * s.len());
    }

    /// Each IPv6 range costs at most 40 bytes (two values of a trailing-zero
    /// byte and a 19-byte mantissa) and at least 4.
    #[test]
    fn prop_v6_encoded_size_bound(s in arb_ipv6_set_full()) {
        prop_assert!(s.encoded_len() <= 16 + 40 * s.len());
        prop_assert!(s.encoded_len() >= 7 + 4 * s.len());
    }

    /// An aligned IPv6 prefix costs at most a trailing-zero byte and the
    /// significant bits of its start (the first gap is the start, a later gap
    /// is at least the distance from the previous end), plus 2 bytes for its
    /// power-of-two length.
    #[test]
    fn prop_v6_single_prefix_size(p in arb_ipv6_prefix()) {
        let p = p.masked();
        let set = IpSetBuilder::from_iter([p]).build();
        let start = p.ip().to_bits();
        let mantissa_bits = if start == 0 {
            1
        } else {
            128 - start.leading_zeros() - start.trailing_zeros()
        };
        let gap_len = 1 + mantissa_bits.div_ceil(7) as usize;
        prop_assert_eq!(set.encoded_len(), 7 + gap_len + 2);
    }
}

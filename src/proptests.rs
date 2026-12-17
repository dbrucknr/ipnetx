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
    ipset::{IpSet, IpSetBuilder, NotNormalized},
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

// ── Set ergonomics: symmetric difference, operators, Ord, construction ───────

/// Checks the normalization invariant on a raw slice of ranges: valid,
/// sorted, non-overlapping, non-adjacent.
fn is_normalized<A: IpAddress>(ranges: &[IpRange<A>]) -> bool {
    ranges.iter().all(IpRange::is_valid)
        && ranges.windows(2).all(|w| {
            w[0].end()
                .to_u128()
                .checked_add(1)
                .is_some_and(|next| next < w[1].start().to_u128())
        })
}

/// A set whose ranges often touch the ends of the address space, so that
/// boundary cases in the set operations get exercised.
fn arb_ipv4_edge_set() -> impl Strategy<Value = IpSet<Ipv4Addr>> {
    let edge = prop_oneof![
        Just(0u32),
        Just(1u32),
        Just(u32::MAX - 1),
        Just(u32::MAX),
        0u32..64,
        (u32::MAX - 64)..=u32::MAX,
    ];
    proptest::collection::vec((edge.clone(), edge), 0..=6).prop_map(|pairs| {
        pairs
            .into_iter()
            .map(|(a, b)| {
                IpRange::new(Ipv4Addr::from_bits(a.min(b)), Ipv4Addr::from_bits(a.max(b)))
            })
            .collect()
    })
}

fn arb_ipv6_edge_set() -> impl Strategy<Value = IpSet<Ipv6Addr>> {
    let edge = prop_oneof![
        Just(0u128),
        Just(1u128),
        Just(u128::MAX - 1),
        Just(u128::MAX),
        0u128..64,
        (u128::MAX - 64)..=u128::MAX,
    ];
    proptest::collection::vec((edge.clone(), edge), 0..=6).prop_map(|pairs| {
        pairs
            .into_iter()
            .map(|(a, b)| {
                IpRange::new(Ipv6Addr::from_bits(a.min(b)), Ipv6Addr::from_bits(a.max(b)))
            })
            .collect()
    })
}

/// A set of 2 to 8 ranges with gaps between them, so it never collapses to
/// fewer than two ranges.
fn arb_spaced_set<A: IpAddress + 'static>() -> impl Strategy<Value = IpSet<A>> {
    proptest::collection::vec((any::<u16>(), any::<u16>()), 2..=8).prop_map(|spans| {
        let mut next = 0u128;
        let mut ranges = Vec::new();
        for (gap, len) in spans {
            let start = next + u128::from(gap);
            let end = start + u128::from(len);
            ranges.push(IpRange::new(A::from_u128(start), A::from_u128(end)));
            next = end + 2;
        }
        IpSet::from_sorted_ranges(ranges).unwrap()
    })
}

macro_rules! set_ergonomics_props {
    (
        $set:ident, $small_set:expr, $edge_set:ident, $range:ident, $ip:ident,
        $symdiff:ident, $symdiff_edges:ident, $symdiff_membership:ident,
        $operators:ident, $roundtrip:ident, $rejects_shuffled:ident,
        $rejects_overlap_or_adjacent:ident, $collect:ident
    ) => {
        proptest! {
            #[test]
            fn $symdiff(a in $set(), b in $set()) {
                let got = a.symmetric_difference(&b);
                prop_assert!(is_normalized(got.ranges()), "not normalized: {got}");
                prop_assert_eq!(&got, &a.difference(&b).union(&b.difference(&a)));
                prop_assert_eq!(&got, &b.symmetric_difference(&a));
            }

            #[test]
            fn $symdiff_edges(a in $edge_set(), b in $edge_set()) {
                let got = a.symmetric_difference(&b);
                prop_assert!(is_normalized(got.ranges()), "not normalized: {got}");
                prop_assert_eq!(&got, &a.difference(&b).union(&b.difference(&a)));
                prop_assert_eq!(&got, &a.union(&b).difference(&a.intersection(&b)));
            }

            #[test]
            fn $symdiff_membership(a in $set(), b in $set(), ip in $ip()) {
                prop_assert_eq!(
                    a.symmetric_difference(&b).contains_ip(ip),
                    a.contains_ip(ip) != b.contains_ip(ip)
                );
            }

            #[test]
            fn $operators(a in $set(), b in $set()) {
                prop_assert_eq!(&a | &b, a.union(&b));
                prop_assert_eq!(&a & &b, a.intersection(&b));
                prop_assert_eq!(&a - &b, a.difference(&b));
                prop_assert_eq!(&a ^ &b, a.symmetric_difference(&b));
                prop_assert_eq!(!&a, a.complement());
            }

            #[test]
            fn $roundtrip(a in $set()) {
                prop_assert_eq!(IpSet::from_sorted_ranges(a.ranges().to_vec()), Ok(a));
            }

            #[test]
            fn $rejects_shuffled(a in $small_set, seed in any::<u64>()) {
                // Rotate by a non-zero amount: the result is never sorted.
                let mut ranges = a.ranges().to_vec();
                let k = 1 + (seed as usize) % (ranges.len() - 1);
                ranges.rotate_left(k);
                prop_assert_eq!(
                    IpSet::from_sorted_ranges(ranges),
                    Err(NotNormalized::Unsorted { index: a.len() - k })
                );
            }

            #[test]
            fn $rejects_overlap_or_adjacent(a in $set(), r in $range(), at in any::<usize>()) {
                // Inserting any extra valid range where it sorts makes the
                // input overlapping or adjacent somewhere, unless it lands in
                // a gap without touching either neighbour.
                let mut ranges = a.ranges().to_vec();
                let pos = ranges.partition_point(|x| x < &r);
                ranges.insert(pos, r);
                let result = IpSet::from_sorted_ranges(ranges.clone());
                if is_normalized(&ranges) {
                    prop_assert!(result.is_ok());
                } else {
                    let err = result.unwrap_err();
                    prop_assert!(matches!(
                        err,
                        NotNormalized::Overlapping { .. } | NotNormalized::Adjacent { .. }
                    ), "{err:?}");
                }
                // Duplicating any range is always rejected as an overlap.
                if !a.is_empty() {
                    let mut dup = a.ranges().to_vec();
                    let i = at % dup.len();
                    dup.insert(i, dup[i]);
                    prop_assert_eq!(
                        IpSet::from_sorted_ranges(dup),
                        Err(NotNormalized::Overlapping { index: i + 1 })
                    );
                }
            }

            #[test]
            fn $collect(ranges in proptest::collection::vec($range(), 0..=8)) {
                let via_builder = ranges.iter().copied().collect::<IpSetBuilder<_>>().build();
                let direct: IpSet<_> = ranges.iter().copied().collect();
                prop_assert_eq!(&direct, &via_builder);
                let mut extended = IpSetBuilder::new();
                extended.extend(ranges.iter().copied());
                prop_assert_eq!(&extended.build(), &via_builder);
                let prefixes = via_builder.prefixes();
                let from_prefixes: IpSet<_> = prefixes.iter().copied().collect();
                prop_assert_eq!(&from_prefixes, &via_builder);
                let mut extended = IpSetBuilder::new();
                extended.extend(prefixes);
                prop_assert_eq!(&extended.build(), &via_builder);
            }
        }
    };
}

set_ergonomics_props!(
    arb_ipv4_set,
    arb_spaced_set::<Ipv4Addr>(),
    arb_ipv4_edge_set,
    arb_ipv4_range,
    arb_ipv4,
    prop_v4_symmetric_difference_matches_definition,
    prop_v4_symmetric_difference_at_address_space_edges,
    prop_v4_symmetric_difference_membership,
    prop_v4_operators_match_methods,
    prop_v4_from_sorted_ranges_roundtrip,
    prop_v4_from_sorted_ranges_rejects_shuffled,
    prop_v4_from_sorted_ranges_rejects_overlap_or_adjacent,
    prop_v4_collect_into_ipset_matches_builder
);
set_ergonomics_props!(
    arb_ipv6_set_full,
    arb_spaced_set::<Ipv6Addr>(),
    arb_ipv6_edge_set,
    arb_ipv6_range_small,
    arb_ipv6,
    prop_v6_symmetric_difference_matches_definition,
    prop_v6_symmetric_difference_at_address_space_edges,
    prop_v6_symmetric_difference_membership,
    prop_v6_operators_match_methods,
    prop_v6_from_sorted_ranges_roundtrip,
    prop_v6_from_sorted_ranges_rejects_shuffled,
    prop_v6_from_sorted_ranges_rejects_overlap_or_adjacent,
    prop_v6_collect_into_ipset_matches_builder
);

/// Derives a prefix from `a` that often shares its network, so that the
/// tie-breaking keys of the order get exercised. `how` picks the relation;
/// `other` supplies random bits.
fn close_prefix<A: IpAddress>(a: IpPrefix<A>, other: IpPrefix<A>, len: u8, how: u8) -> IpPrefix<A> {
    let net = a.to_range();
    let host_mask = net.end().to_u128() - net.start().to_u128();
    match how {
        // Same address, another length.
        0 => IpPrefix::new(a.ip(), len).unwrap(),
        // Same network and length, host bits taken from `other`.
        1 => {
            let ip = net.start().to_u128() | (other.ip().to_u128() & host_mask);
            IpPrefix::new(A::from_u128(ip), a.mask()).unwrap()
        }
        // Same network and length, host bits differing from `a` in only the
        // lowest or only the highest host bit (when there are host bits).
        2 | 3 => {
            let bit = if how == 2 {
                1 & host_mask
            } else {
                ((host_mask >> 1) + 1) & host_mask
            };
            IpPrefix::new(A::from_u128(a.ip().to_u128() ^ bit), a.mask()).unwrap()
        }
        // The same value again.
        4 => a,
        _ => other,
    }
}

/// Two prefixes that often share a network.
fn arb_close_prefix_pair<A>(
    first: impl Strategy<Value = IpPrefix<A>>,
    second: impl Strategy<Value = IpPrefix<A>>,
    bits: u8,
) -> impl Strategy<Value = (IpPrefix<A>, IpPrefix<A>)>
where
    A: IpAddress + 'static,
{
    (first, second, 0..=bits, 0u8..6)
        .prop_map(|(a, other, len, how)| (a, close_prefix(a, other, len, how)))
}

/// Three prefixes, the second and third each often sharing a network with
/// the first.
fn arb_close_prefix_triple<A>(
    first: impl Strategy<Value = IpPrefix<A>>,
    second: impl Strategy<Value = IpPrefix<A>>,
    third: impl Strategy<Value = IpPrefix<A>>,
    bits: u8,
) -> impl Strategy<Value = (IpPrefix<A>, IpPrefix<A>, IpPrefix<A>)>
where
    A: IpAddress + 'static,
{
    (first, second, third, 0..=bits, 0u8..6, 0..=bits, 0u8..6).prop_map(
        |(a, x, y, len_b, how_b, len_c, how_c)| {
            let b = close_prefix(a, x, len_b, how_b);
            // Relate `c` to `b` half the time, so all three can share a network.
            let base = if how_c % 2 == 0 { a } else { b };
            (a, b, close_prefix(base, y, len_c, how_c))
        },
    )
}

/// Up to a dozen prefixes in clusters that share networks, with repeats.
fn arb_close_prefix_vec<A>(
    pair: impl Strategy<Value = (IpPrefix<A>, IpPrefix<A>)>,
) -> impl Strategy<Value = Vec<IpPrefix<A>>>
where
    A: IpAddress + 'static,
{
    proptest::collection::vec(pair, 0..=6).prop_map(|pairs| {
        let mut v: Vec<IpPrefix<A>> = pairs.into_iter().flat_map(|(a, b)| [a, b]).collect();
        if let Some(&first) = v.first() {
            v.push(first);
        }
        v
    })
}

fn hash_of<T: std::hash::Hash>(value: &T) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(value)
}

macro_rules! prefix_ord_props {
    ($module:ident, $prefix:ident, $bits:expr) => {
        mod $module {
            use super::*;
            use std::cmp::Ordering;
            use std::collections::{BTreeSet, HashSet};

            proptest! {
                #[test]
                fn ord_consistent_with_eq_and_hash(
                    (a, b) in arb_close_prefix_pair($prefix(), $prefix(), $bits)
                ) {
                    prop_assert_eq!(a.cmp(&b) == Ordering::Equal, a == b);
                    if a == b {
                        prop_assert_eq!(hash_of(&a), hash_of(&b));
                    }
                    prop_assert_eq!(a.cmp(&a), Ordering::Equal);
                }

                #[test]
                fn ord_is_antisymmetric_and_total(
                    (a, b) in arb_close_prefix_pair($prefix(), $prefix(), $bits)
                ) {
                    prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
                    let holds = [a < b, a == b, a > b];
                    prop_assert_eq!(holds.iter().filter(|&&h| h).count(), 1);
                    prop_assert_eq!(a <= b, !(a > b));
                    prop_assert_eq!(a >= b, !(a < b));
                }

                #[test]
                fn partial_cmp_agrees_with_cmp(
                    (a, b) in arb_close_prefix_pair($prefix(), $prefix(), $bits)
                ) {
                    prop_assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
                }

                #[test]
                fn ord_is_transitive(
                    (a, b, c) in arb_close_prefix_triple($prefix(), $prefix(), $prefix(), $bits)
                ) {
                    let mut v = [a, b, c];
                    v.sort();
                    // Sorted, so every pair in order must compare in order.
                    prop_assert!(v[0] <= v[1] && v[1] <= v[2]);
                    prop_assert!(v[0] <= v[2]);
                    if v[0] < v[1] || v[1] < v[2] {
                        prop_assert!(v[0] < v[2]);
                    }
                }

                #[test]
                fn ord_is_network_then_len_then_ip(
                    (a, b) in arb_close_prefix_pair($prefix(), $prefix(), $bits)
                ) {
                    let key = |p: &IpPrefix<_>| (p.masked().ip(), p.mask(), p.ip());
                    prop_assert_eq!(a.cmp(&b), key(&a).cmp(&key(&b)));
                }

                #[test]
                fn network_order_agrees_with_range_start(
                    (a, b) in arb_close_prefix_pair($prefix(), $prefix(), $bits)
                ) {
                    prop_assert_eq!(
                        a.masked().ip().cmp(&b.masked().ip()),
                        a.to_range().start().cmp(&b.to_range().start())
                    );
                    // So sorting prefixes sorts their ranges by start.
                    if a <= b {
                        prop_assert!(a.to_range().start() <= b.to_range().start());
                    }
                }

                #[test]
                fn sort_dedup_matches_hash_and_btree_sets(
                    v in arb_close_prefix_vec(arb_close_prefix_pair($prefix(), $prefix(), $bits))
                ) {
                    let mut sorted = v.clone();
                    sorted.sort();
                    sorted.dedup();
                    let hashed: HashSet<_> = v.iter().copied().collect();
                    let btree: BTreeSet<_> = v.iter().copied().collect();
                    prop_assert_eq!(sorted.len(), hashed.len());
                    prop_assert_eq!(btree.len(), hashed.len());
                    prop_assert_eq!(sorted.iter().copied().collect::<HashSet<_>>(), hashed);
                    prop_assert_eq!(btree.into_iter().collect::<Vec<_>>(), sorted);
                }

                #[test]
                fn same_network_and_len_sort_adjacent(
                    v in arb_close_prefix_vec(arb_close_prefix_pair($prefix(), $prefix(), $bits))
                ) {
                    let mut sorted = v;
                    sorted.sort();
                    let key = |p: &IpPrefix<_>| (p.masked().ip(), p.mask());
                    // Once a (network, length) group ends, it never reappears.
                    let mut seen = HashSet::new();
                    for w in sorted.chunk_by(|x, y| key(x) == key(y)) {
                        prop_assert!(seen.insert(key(&w[0])), "group split: {:?}", key(&w[0]));
                    }
                }
            }
        }
    };
}

prefix_ord_props!(prop_v4_prefix_ord, arb_ipv4_prefix, 32);
prefix_ord_props!(prop_v6_prefix_ord, arb_ipv6_prefix, 128);

proptest! {
    #[test]
    fn prop_v4_range_ord_is_start_then_end(a in arb_ipv4_range(), b in arb_ipv4_range()) {
        prop_assert_eq!(a.cmp(&b), (a.start(), a.end()).cmp(&(b.start(), b.end())));
        prop_assert_eq!(a.cmp(&b) == std::cmp::Ordering::Equal, a == b);
    }

    #[test]
    fn prop_v6_range_ord_is_start_then_end(a in arb_ipv6_range_full(), b in arb_ipv6_range_full()) {
        prop_assert_eq!(a.cmp(&b), (a.start(), a.end()).cmp(&(b.start(), b.end())));
        prop_assert_eq!(a.cmp(&b) == std::cmp::Ordering::Equal, a == b);
    }

    #[test]
    fn prop_v4_display_lists_ranges(a in arb_ipv4_set()) {
        let inner: Vec<String> = a.ranges().iter().map(ToString::to_string).collect();
        prop_assert_eq!(a.to_string(), format!("{{{}}}", inner.join(", ")));
    }
}

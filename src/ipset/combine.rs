//! Combining many sets at once: [`IpSet::union_all`] and
//! [`IpSet::from_disjoint_parts`].

use std::borrow::Cow;

use super::IpSet;
use crate::{interfaces::IpAddress, range::IpRange};

/// Error returned by [`IpSet::from_disjoint_parts`] when the parts are not in
/// ascending address order or overlap.
///
/// # Examples
///
/// ```
/// use std::net::Ipv4Addr;
/// use ipnetx::ipset::{DisjointPartsError, IpSet, IpSetBuilder};
/// use ipnetx::prefix::IpPrefix;
///
/// let high: IpSet<Ipv4Addr> = [IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()]
///     .into_iter()
///     .collect::<IpSetBuilder<_>>()
///     .build();
/// let low: IpSet<Ipv4Addr> = [IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()]
///     .into_iter()
///     .collect::<IpSetBuilder<_>>()
///     .build();
///
/// let err = IpSet::from_disjoint_parts([high, low]).unwrap_err();
/// assert!(matches!(err, DisjointPartsError::OutOfOrder { part: 1, .. }));
/// assert_eq!(
///     err.to_string(),
///     "part 1 starts at 10.0.0.0, not after the previous part's end 192.168.255.255",
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisjointPartsError<A: IpAddress> {
    /// A part starts at or before the end of the part before it, so the
    /// parts overlap or are out of order.
    #[non_exhaustive]
    OutOfOrder {
        /// Position of the offending part in the input (counting empty
        /// parts).
        part: usize,
        /// The last address of the nearest non-empty part before it.
        previous_end: A,
        /// The first address of the offending part.
        start: A,
    },
}

impl<A: IpAddress> std::fmt::Display for DisjointPartsError<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutOfOrder {
                part,
                previous_end,
                start,
            } => write!(
                f,
                "part {part} starts at {start}, not after the previous part's end {previous_end}"
            ),
        }
    }
}

impl<A: IpAddress> std::error::Error for DisjointPartsError<A> {}

/// Appends `range` to a sorted, normalized `out`, merging it into the last
/// range when they overlap or touch. `range` must not start before the last
/// range in `out` does.
fn push_merged<A: IpAddress>(out: &mut Vec<IpRange<A>>, range: IpRange<A>) {
    if let Some(last) = out.last_mut() {
        if range.start().to_u128() <= last.end().to_u128().saturating_add(1) {
            *last = IpRange::new(last.start(), last.end().max(range.end()));
            return;
        }
    }
    out.push(range);
}

/// Merges two sorted, normalized range lists into one, in O(a + b).
fn merge_two<A: IpAddress>(a: &[IpRange<A>], b: &[IpRange<A>]) -> Vec<IpRange<A>> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].start() <= b[j].start() {
            push_merged(&mut out, a[i]);
            i += 1;
        } else {
            push_merged(&mut out, b[j]);
            j += 1;
        }
    }
    // The last range taken may reach past any number of the other side's
    // remaining ranges, so the tail goes through `push_merged` too.
    for &range in a[i..].iter().chain(&b[j..]) {
        push_merged(&mut out, range);
    }
    out
}

/// Merges sorted, normalized range lists as a balanced tree of pairwise
/// merges: each range is copied O(log k) times for `k` lists. A single list
/// is returned borrowed, so it is never copied.
fn merge_all<'a, A: IpAddress>(lists: &[&'a [IpRange<A>]]) -> Cow<'a, [IpRange<A>]> {
    match lists {
        [] => Cow::Borrowed(&[]),
        [one] => Cow::Borrowed(one),
        _ => {
            let (left, right) = lists.split_at(lists.len() / 2);
            Cow::Owned(merge_two(&merge_all(left), &merge_all(right)))
        }
    }
}

impl<A: IpAddress> IpSet<A> {
    /// Returns the union of any number of sets.
    ///
    /// Folding with [`union`](IpSet::union) rewrites the growing result once
    /// per set, which costs O(k·N) for `k` sets holding `N` ranges in all.
    /// `union_all` merges the sets as a balanced tree of pairwise merges
    /// instead, in O(N log k), merging overlapping and adjacent ranges as it
    /// goes. Empty sets are skipped, and no sets give the empty set.
    ///
    /// The sets are borrowed, so they stay usable afterwards; taking them by
    /// value would save nothing, because the result interleaves their ranges
    /// and needs a buffer of its own. While it runs, `union_all` holds at
    /// most about twice the size of the result in intermediate buffers.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::{IpSet, IpSetBuilder};
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let set = |s: &str| -> IpSet<Ipv4Addr> {
    ///     [s.parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect::<IpSetBuilder<_>>().build()
    /// };
    /// let feeds = [set("10.0.0.0/24"), set("10.0.1.0/24"), set("192.168.0.0/16")];
    ///
    /// let all = IpSet::union_all(&feeds);
    /// assert_eq!(all, feeds[0].union(&feeds[1]).union(&feeds[2]));
    /// assert_eq!(all.len(), 2); // the two /24s are adjacent and merge
    /// ```
    #[must_use]
    pub fn union_all<'a, I>(sets: I) -> IpSet<A>
    where
        I: IntoIterator<Item = &'a IpSet<A>>,
        A: 'a,
    {
        let lists: Vec<&[IpRange<A>]> = sets
            .into_iter()
            .map(|set| set.ranges.as_slice())
            .filter(|ranges| !ranges.is_empty())
            .collect();
        IpSet::new(merge_all(&lists).into_owned())
    }

    /// Joins sets that are already in ascending address order and don't
    /// overlap, in O(N).
    ///
    /// Each part's first address must come after the previous non-empty
    /// part's last address. Where a part starts right after the previous one
    /// ends, the two touching ranges are merged, so the result is normalized.
    /// Empty parts are skipped. The first non-empty part's buffer is reused
    /// for the result.
    ///
    /// This is the join step of partitioned processing: split the address
    /// space into buckets with a [`Partitioner`](crate::partition::Partitioner),
    /// build one set per bucket (possibly in parallel), then join the buckets
    /// in order. Unlike [`union_all`](IpSet::union_all), it never compares
    /// ranges from different parts beyond the seams.
    ///
    /// # Errors
    ///
    /// Returns [`DisjointPartsError::OutOfOrder`] if a part starts at or
    /// before the end of the non-empty part before it. The parts are consumed
    /// either way.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::{IpSet, IpSetBuilder};
    /// use ipnetx::range::IpRange;
    ///
    /// let set = |start: Ipv4Addr, end: Ipv4Addr| -> IpSet<Ipv4Addr> {
    ///     [IpRange::new(start, end)].into_iter().collect::<IpSetBuilder<_>>().build()
    /// };
    /// let low = set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
    /// let next = set(Ipv4Addr::new(10, 0, 1, 0), Ipv4Addr::new(10, 0, 1, 255));
    /// let high = set(Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(192, 168, 0, 255));
    ///
    /// let joined = IpSet::from_disjoint_parts([low, next, high]).unwrap();
    /// // The first two parts touch at the seam and merge into one range.
    /// assert_eq!(joined.ranges(), [
    ///     IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 1, 255)),
    ///     IpRange::new(Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(192, 168, 0, 255)),
    /// ]);
    /// ```
    pub fn from_disjoint_parts(
        parts: impl IntoIterator<Item = IpSet<A>>,
    ) -> Result<IpSet<A>, DisjointPartsError<A>> {
        let parts: Vec<IpSet<A>> = parts.into_iter().collect();
        let total: usize = parts.iter().map(IpSet::len).sum();
        let mut out: Vec<IpRange<A>> = Vec::new();
        for (part, set) in parts.into_iter().enumerate() {
            let Some(&first) = set.ranges.first() else {
                continue;
            };
            match out.last() {
                None => {
                    out = set.ranges;
                    out.reserve(total - out.len());
                }
                Some(last) if last.end() < first.start() => {
                    push_merged(&mut out, first);
                    out.extend_from_slice(&set.ranges[1..]);
                }
                Some(last) => {
                    return Err(DisjointPartsError::OutOfOrder {
                        part,
                        previous_end: last.end(),
                        start: first.start(),
                    });
                }
            }
        }
        Ok(IpSet::new(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipset::IpSetBuilder;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u32) -> Ipv4Addr {
        Ipv4Addr::from_bits(a)
    }

    fn v6(a: u128) -> Ipv6Addr {
        Ipv6Addr::from_bits(a)
    }

    fn set<A: IpAddress>(ranges: &[(A, A)]) -> IpSet<A> {
        ranges
            .iter()
            .map(|&(start, end)| IpRange::new(start, end))
            .collect::<IpSetBuilder<A>>()
            .build()
    }

    // --- union_all ---

    // cargo test ipset::combine::tests::test_v4_union_all_no_sets
    #[test]
    fn test_v4_union_all_no_sets() {
        let none: [IpSet<Ipv4Addr>; 0] = [];
        assert!(IpSet::union_all(&none).is_empty());
    }

    // cargo test ipset::combine::tests::test_v6_union_all_no_sets
    #[test]
    fn test_v6_union_all_no_sets() {
        assert!(IpSet::<Ipv6Addr>::union_all(std::iter::empty()).is_empty());
    }

    // cargo test ipset::combine::tests::test_v4_union_all_one_set
    #[test]
    fn test_v4_union_all_one_set() {
        let a = set(&[(v4(1), v4(5)), (v4(10), v4(20))]);
        assert_eq!(IpSet::union_all([&a]), a);
    }

    // cargo test ipset::combine::tests::test_v6_union_all_one_set
    #[test]
    fn test_v6_union_all_one_set() {
        let a = set(&[(v6(1), v6(5)), (v6(10), v6(u128::MAX))]);
        assert_eq!(IpSet::union_all([&a]), a);
    }

    // cargo test ipset::combine::tests::test_v4_union_all_only_empty_sets
    #[test]
    fn test_v4_union_all_only_empty_sets() {
        let e = set::<Ipv4Addr>(&[]);
        assert!(IpSet::union_all([&e, &e, &e]).is_empty());
    }

    // cargo test ipset::combine::tests::test_v6_union_all_empty_sets_skipped
    #[test]
    fn test_v6_union_all_empty_sets_skipped() {
        let e = set::<Ipv6Addr>(&[]);
        let a = set(&[(v6(7), v6(9))]);
        assert_eq!(IpSet::union_all([&e, &a, &e]), a);
    }

    // cargo test ipset::combine::tests::test_v4_union_all_many_sets
    #[test]
    fn test_v4_union_all_many_sets() {
        let a = set(&[(v4(0), v4(9)), (v4(100), v4(109))]);
        let b = set(&[(v4(10), v4(19)), (v4(200), v4(209))]); // touches a
        let c = set(&[(v4(5), v4(12)), (v4(300), v4(309))]); // overlaps a and b
        let d = set(&[(v4(150), v4(160)), (v4(u32::MAX - 1), v4(u32::MAX))]);
        let all = IpSet::union_all([&a, &b, &c, &d]);
        assert_eq!(
            all,
            set(&[
                (v4(0), v4(19)),
                (v4(100), v4(109)),
                (v4(150), v4(160)),
                (v4(200), v4(209)),
                (v4(300), v4(309)),
                (v4(u32::MAX - 1), v4(u32::MAX)),
            ])
        );
        assert_eq!(all, a.union(&b).union(&c).union(&d));
    }

    // cargo test ipset::combine::tests::test_v6_union_all_many_sets
    #[test]
    fn test_v6_union_all_many_sets() {
        let a = set(&[(v6(0), v6(9)), (v6(100), v6(109))]);
        let b = set(&[(v6(10), v6(19)), (v6(200), v6(209))]);
        let c = set(&[(v6(5), v6(12)), (v6(300), v6(309))]);
        let d = set(&[(v6(150), v6(160)), (v6(u128::MAX - 1), v6(u128::MAX))]);
        let all = IpSet::union_all(vec![&a, &b, &c, &d]);
        assert_eq!(all, a.union(&b).union(&c).union(&d));
        assert_eq!(all.len(), 6);
    }

    // cargo test ipset::combine::tests::test_v4_union_all_full_space
    #[test]
    fn test_v4_union_all_full_space() {
        let low = set(&[(v4(0), v4(u32::MAX / 2))]);
        let high = set(&[(v4(u32::MAX / 2 + 1), v4(u32::MAX))]);
        let full = set(&[(v4(0), v4(u32::MAX))]);
        assert_eq!(IpSet::union_all([&high, &low]), full);
        assert_eq!(IpSet::union_all([&full, &low, &high]), full);
    }

    // cargo test ipset::combine::tests::test_v6_union_all_full_space
    #[test]
    fn test_v6_union_all_full_space() {
        let low = set(&[(v6(0), v6(u128::MAX / 2))]);
        let high = set(&[(v6(u128::MAX / 2 + 1), v6(u128::MAX))]);
        let full = set(&[(v6(0), v6(u128::MAX))]);
        assert_eq!(IpSet::union_all([&high, &low]), full);
        assert_eq!(IpSet::union_all([&low, &full, &high]), full);
    }

    // cargo test ipset::combine::tests::test_v4_union_all_contained_range_keeps_end
    #[test]
    fn test_v4_union_all_contained_range_keeps_end() {
        // A later-starting range that ends earlier must not shrink the result.
        let wide = set(&[(v4(0), v4(100))]);
        let inner = set(&[(v4(10), v4(20))]);
        assert_eq!(IpSet::union_all([&inner, &wide]), wide);
    }

    // cargo test ipset::combine::tests::test_v6_union_all_contained_range_keeps_end
    #[test]
    fn test_v6_union_all_contained_range_keeps_end() {
        let wide = set(&[(v6(0), v6(u128::MAX))]);
        let inner = set(&[(v6(10), v6(20)), (v6(30), v6(40))]);
        assert_eq!(IpSet::union_all([&inner, &wide]), wide);
    }

    // cargo test ipset::combine::tests::test_v4_union_all_gap_of_one_stays_split
    #[test]
    fn test_v4_union_all_gap_of_one_stays_split() {
        let a = set(&[(v4(0), v4(9))]);
        let b = set(&[(v4(11), v4(20))]);
        assert_eq!(IpSet::union_all([&a, &b]).len(), 2);
    }

    // cargo test ipset::combine::tests::test_v6_union_all_gap_of_one_stays_split
    #[test]
    fn test_v6_union_all_gap_of_one_stays_split() {
        let a = set(&[(v6(0), v6(9))]);
        let b = set(&[(v6(11), v6(20))]);
        assert_eq!(IpSet::union_all([&b, &a]).len(), 2);
    }

    // --- from_disjoint_parts ---

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_no_parts
    #[test]
    fn test_v4_from_disjoint_parts_no_parts() {
        let none: [IpSet<Ipv4Addr>; 0] = [];
        assert!(IpSet::from_disjoint_parts(none).unwrap().is_empty());
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_only_empty_parts
    #[test]
    fn test_v6_from_disjoint_parts_only_empty_parts() {
        let parts = vec![set::<Ipv6Addr>(&[]), set(&[])];
        assert!(IpSet::from_disjoint_parts(parts).unwrap().is_empty());
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_one_part
    #[test]
    fn test_v4_from_disjoint_parts_one_part() {
        let a = set(&[(v4(0), v4(9)), (v4(u32::MAX), v4(u32::MAX))]);
        assert_eq!(IpSet::from_disjoint_parts([a.clone()]).unwrap(), a);
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_one_part
    #[test]
    fn test_v6_from_disjoint_parts_one_part() {
        let a = set(&[(v6(0), v6(u128::MAX))]);
        assert_eq!(IpSet::from_disjoint_parts([a.clone()]).unwrap(), a);
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_gap_seams
    #[test]
    fn test_v4_from_disjoint_parts_gap_seams() {
        let a = set(&[(v4(0), v4(9)), (v4(20), v4(29))]);
        let b = set(&[(v4(31), v4(40))]);
        let c = set(&[(v4(50), v4(59)), (v4(70), v4(u32::MAX))]);
        let joined = IpSet::from_disjoint_parts([a.clone(), b.clone(), c.clone()]).unwrap();
        assert_eq!(joined, a.union(&b).union(&c));
        assert_eq!(joined.len(), 5);
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_gap_seams
    #[test]
    fn test_v6_from_disjoint_parts_gap_seams() {
        let a = set(&[(v6(0), v6(9))]);
        let b = set(&[(v6(11), v6(40)), (v6(50), v6(60))]);
        let joined = IpSet::from_disjoint_parts([a.clone(), b.clone()]).unwrap();
        assert_eq!(joined, a.union(&b));
        assert_eq!(joined.len(), 3);
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_adjacent_seams_merge
    #[test]
    fn test_v4_from_disjoint_parts_adjacent_seams_merge() {
        // Three parts that tile the whole space join into one range.
        let a = set(&[(v4(0), v4(99))]);
        let b = set(&[(v4(100), v4(199))]);
        let c = set(&[(v4(200), v4(u32::MAX))]);
        let joined = IpSet::from_disjoint_parts([a, b, c]).unwrap();
        assert_eq!(joined, set(&[(v4(0), v4(u32::MAX))]));
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_adjacent_seams_merge
    #[test]
    fn test_v6_from_disjoint_parts_adjacent_seams_merge() {
        let a = set(&[(v6(0), v6(5)), (v6(10), v6(99))]);
        let b = set(&[(v6(100), v6(199)), (v6(300), v6(400))]);
        let c = set(&[(v6(401), v6(u128::MAX))]);
        let joined = IpSet::from_disjoint_parts([a, set(&[]), b, c]).unwrap();
        assert_eq!(
            joined,
            set(&[(v6(0), v6(5)), (v6(10), v6(199)), (v6(300), v6(u128::MAX))])
        );
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_empty_parts_between
    #[test]
    fn test_v4_from_disjoint_parts_empty_parts_between() {
        let a = set(&[(v4(0), v4(9))]);
        let b = set(&[(v4(10), v4(19))]);
        let joined = IpSet::from_disjoint_parts([set(&[]), a, set(&[]), set(&[]), b]).unwrap();
        assert_eq!(joined, set(&[(v4(0), v4(19))]));
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_allocates_once
    #[test]
    fn test_v4_from_disjoint_parts_allocates_once() {
        // The first part's buffer grows once, to exactly the total length.
        let part = |base: u32| {
            IpSet::new(
                (0..10)
                    .map(|i| IpRange::new(v4(base + 2 * i), v4(base + 2 * i)))
                    .collect(),
            )
        };
        let first = part(0);
        assert_eq!(first.ranges.capacity(), 10);
        let joined = IpSet::from_disjoint_parts([first, part(100), part(200)]).unwrap();
        assert_eq!(joined.len(), 30);
        assert_eq!(joined.ranges.capacity(), 30);
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_allocates_once
    #[test]
    fn test_v6_from_disjoint_parts_allocates_once() {
        let part = |base: u128| {
            IpSet::new(
                (0..4)
                    .map(|i| IpRange::new(v6(base + 2 * i), v6(base + 2 * i)))
                    .collect(),
            )
        };
        let joined =
            IpSet::from_disjoint_parts([part(0), part(100), part(200), part(300)]).unwrap();
        assert_eq!(joined.len(), 16);
        assert_eq!(joined.ranges.capacity(), 16);
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_overlap_is_error
    #[test]
    fn test_v4_from_disjoint_parts_overlap_is_error() {
        let a = set(&[(v4(0), v4(10))]);
        let b = set(&[(v4(10), v4(20))]); // shares address 10 with a
        assert_eq!(
            IpSet::from_disjoint_parts([a, set(&[]), b]),
            Err(DisjointPartsError::OutOfOrder {
                part: 2,
                previous_end: v4(10),
                start: v4(10),
            })
        );
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_overlap_is_error
    #[test]
    fn test_v6_from_disjoint_parts_overlap_is_error() {
        let a = set(&[(v6(0), v6(u128::MAX))]);
        let b = set(&[(v6(u128::MAX), v6(u128::MAX))]);
        assert_eq!(
            IpSet::from_disjoint_parts([a, b]),
            Err(DisjointPartsError::OutOfOrder {
                part: 1,
                previous_end: v6(u128::MAX),
                start: v6(u128::MAX),
            })
        );
    }

    // cargo test ipset::combine::tests::test_v4_from_disjoint_parts_out_of_order_is_error
    #[test]
    fn test_v4_from_disjoint_parts_out_of_order_is_error() {
        let low = set(&[(v4(0), v4(9))]);
        let mid = set(&[(v4(20), v4(29))]);
        let high = set(&[(v4(40), v4(49))]);
        let err = IpSet::from_disjoint_parts([low, high, mid]).unwrap_err();
        assert_eq!(
            err,
            DisjointPartsError::OutOfOrder {
                part: 2,
                previous_end: v4(49),
                start: v4(20),
            }
        );
        assert_eq!(
            err.to_string(),
            "part 2 starts at 0.0.0.20, not after the previous part's end 0.0.0.49"
        );
    }

    // cargo test ipset::combine::tests::test_v6_from_disjoint_parts_out_of_order_is_error
    #[test]
    fn test_v6_from_disjoint_parts_out_of_order_is_error() {
        let low = set(&[(v6(0), v6(9))]);
        let high = set(&[(v6(40), v6(49))]);
        let err = IpSet::from_disjoint_parts([high, low]).unwrap_err();
        assert_eq!(
            err,
            DisjointPartsError::OutOfOrder {
                part: 1,
                previous_end: v6(49),
                start: v6(0),
            }
        );
        let _: &dyn std::error::Error = &err;
        assert_eq!(
            err.to_string(),
            "part 1 starts at ::, not after the previous part's end ::31"
        );
    }
}

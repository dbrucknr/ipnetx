//! Splitting the address space into contiguous buckets.
//!
//! A [`Partitioner`] divides the whole address space of one family into
//! buckets at a list of boundary addresses. Every address belongs to exactly
//! one bucket, and buckets are numbered in address order, so ranges routed
//! to different buckets never overlap and the buckets can be processed
//! independently (for example on different threads) and then joined with
//! [`IpSet::from_disjoint_parts`](crate::ipset::IpSet::from_disjoint_parts).
//!
//! # Examples
//!
//! ```
//! use std::net::Ipv4Addr;
//! use ipnetx::ipset::{IpSet, IpSetBuilder};
//! use ipnetx::partition::Partitioner;
//! use ipnetx::range::IpRange;
//!
//! let ranges = [
//!     IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
//!     IpRange::new(Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(192, 168, 255, 255)),
//! ];
//!
//! // Three buckets: below 64.0.0.0, below 128.0.0.0, and the rest.
//! let partitioner = Partitioner::new([Ipv4Addr::new(64, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)]);
//! let mut buckets: Vec<IpSetBuilder<Ipv4Addr>> =
//!     (0..partitioner.bucket_count()).map(|_| IpSetBuilder::new()).collect();
//! for range in ranges {
//!     for (bucket, piece) in partitioner.split(range) {
//!         buckets[bucket].add_range(piece);
//!     }
//! }
//!
//! let set = IpSet::from_disjoint_parts(buckets.into_iter().map(IpSetBuilder::build)).unwrap();
//! assert_eq!(set, ranges.into_iter().collect::<IpSetBuilder<_>>().build());
//! ```

use crate::{interfaces::IpAddress, range::IpRange};

/// Divides the address space into contiguous buckets at sorted boundaries.
///
/// A partitioner built from boundaries `b₁ < b₂ < … < bₙ` has `n + 1`
/// buckets: bucket `0` is `[0, b₁ − 1]`, bucket `i` is `[bᵢ, bᵢ₊₁ − 1]`, and
/// the last bucket is `[bₙ, MAX]`. Together they cover every address exactly
/// once, in ascending order.
///
/// Boundaries may be given in any order and may repeat; they are sorted and
/// deduplicated on construction. A boundary at the lowest address (`0.0.0.0`
/// or `::`) is dropped, because bucket `0` already starts there, so no bucket
/// is ever empty.
///
/// # Examples
///
/// ```
/// use std::net::Ipv4Addr;
/// use ipnetx::partition::Partitioner;
/// use ipnetx::range::IpRange;
///
/// let p = Partitioner::new([Ipv4Addr::new(128, 0, 0, 0)]);
/// assert_eq!(p.bucket_count(), 2);
/// assert_eq!(p.bucket(Ipv4Addr::new(10, 0, 0, 1)), 0);
/// assert_eq!(p.bucket(Ipv4Addr::new(192, 168, 0, 1)), 1);
///
/// // A range that crosses a boundary is cut there.
/// let range = IpRange::new(Ipv4Addr::new(127, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 255));
/// let pieces: Vec<_> = p.split(range).collect();
/// assert_eq!(pieces, [
///     (0, IpRange::new(Ipv4Addr::new(127, 0, 0, 0), Ipv4Addr::new(127, 255, 255, 255))),
///     (1, IpRange::new(Ipv4Addr::new(128, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 255))),
/// ]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Partitioner<A: IpAddress> {
    /// Start address of buckets `1..`: sorted, distinct, none at address 0.
    boundaries: Vec<A>,
}

impl<A: IpAddress> Partitioner<A> {
    /// Creates a partitioner whose buckets start at `boundaries`.
    ///
    /// Boundaries are sorted and deduplicated, and one at the lowest address
    /// is dropped, so `n` distinct non-zero boundaries give `n + 1` buckets.
    /// With no boundaries there is a single bucket covering everything.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::partition::Partitioner;
    ///
    /// let p = Partitioner::new([
    ///     Ipv4Addr::new(192, 0, 0, 0),
    ///     Ipv4Addr::new(10, 0, 0, 0),
    ///     Ipv4Addr::new(10, 0, 0, 0), // duplicate
    ///     Ipv4Addr::new(0, 0, 0, 0),  // bucket 0 already starts here
    /// ]);
    /// assert_eq!(p.bucket_count(), 3);
    /// ```
    #[must_use]
    pub fn new(boundaries: impl IntoIterator<Item = A>) -> Self {
        let mut boundaries: Vec<A> = boundaries.into_iter().collect();
        boundaries.sort_unstable();
        boundaries.dedup();
        boundaries.retain(|b| !b.is_unspecified());
        Self { boundaries }
    }

    /// Returns the number of buckets, which is always at least one.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv6Addr;
    /// use ipnetx::partition::Partitioner;
    ///
    /// assert_eq!(Partitioner::<Ipv6Addr>::new([]).bucket_count(), 1);
    /// assert_eq!(Partitioner::new(["2000::".parse::<Ipv6Addr>().unwrap()]).bucket_count(), 2);
    /// ```
    #[must_use]
    pub fn bucket_count(&self) -> usize {
        self.boundaries.len() + 1
    }

    /// Returns the start addresses of buckets `1..`, sorted and distinct.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::partition::Partitioner;
    ///
    /// let p = Partitioner::new([Ipv4Addr::new(192, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 0)]);
    /// assert_eq!(p.boundaries(), [Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(192, 0, 0, 0)]);
    /// ```
    #[must_use]
    pub fn boundaries(&self) -> &[A] {
        &self.boundaries
    }

    /// Returns the bucket that contains `ip`. O(log n) in the number of
    /// buckets.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::partition::Partitioner;
    ///
    /// let p = Partitioner::new([Ipv4Addr::new(10, 0, 0, 0)]);
    /// assert_eq!(p.bucket(Ipv4Addr::new(9, 255, 255, 255)), 0);
    /// assert_eq!(p.bucket(Ipv4Addr::new(10, 0, 0, 0)), 1);
    /// assert_eq!(p.bucket(Ipv4Addr::BROADCAST), 1);
    /// ```
    #[must_use]
    pub fn bucket(&self, ip: A) -> usize {
        self.boundaries.partition_point(|&boundary| boundary <= ip)
    }

    /// Returns the addresses covered by `bucket`, or `None` if there is no
    /// such bucket.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::partition::Partitioner;
    /// use ipnetx::range::IpRange;
    ///
    /// let p = Partitioner::new([Ipv4Addr::new(10, 0, 0, 0)]);
    /// assert_eq!(
    ///     p.bucket_range(0),
    ///     Some(IpRange::new(Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(9, 255, 255, 255))),
    /// );
    /// assert_eq!(
    ///     p.bucket_range(1),
    ///     Some(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::BROADCAST)),
    /// );
    /// assert_eq!(p.bucket_range(2), None);
    /// ```
    #[must_use]
    pub fn bucket_range(&self, bucket: usize) -> Option<IpRange<A>> {
        let start = match bucket.checked_sub(1) {
            None => A::from_u128(0),
            Some(i) => *self.boundaries.get(i)?,
        };
        let end = match self.boundaries.get(bucket) {
            // Boundaries are never 0, so `next - 1` cannot underflow.
            Some(next) => A::from_u128(next.to_u128() - 1),
            None => A::from_u128(u128::MAX >> (128 - u32::from(A::BITS))),
        };
        Some(IpRange::new(start, end))
    }

    /// Cuts `range` at the bucket boundaries it crosses.
    ///
    /// Yields `(bucket, piece)` pairs in ascending address order. The pieces
    /// are non-empty, cover `range` exactly, and each lies entirely inside
    /// its bucket. A range inside one bucket yields itself once; an invalid
    /// range (`start > end`) yields nothing. Finding the first bucket costs
    /// O(log n); each further piece costs O(1).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv6Addr;
    /// use ipnetx::partition::Partitioner;
    /// use ipnetx::range::IpRange;
    ///
    /// let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    /// let p = Partitioner::new([ip("2000::"), ip("4000::")]);
    ///
    /// // The whole address space touches every bucket.
    /// let everything = IpRange::new(Ipv6Addr::UNSPECIFIED, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    /// let buckets: Vec<usize> = p.split(everything).map(|(bucket, _)| bucket).collect();
    /// assert_eq!(buckets, [0, 1, 2]);
    /// ```
    pub fn split(&self, range: IpRange<A>) -> impl Iterator<Item = (usize, IpRange<A>)> {
        let end = range.end();
        // The bucket and start address of the next piece, if any.
        let mut next = range
            .is_valid()
            .then(|| (self.bucket(range.start()), range.start()));
        std::iter::from_fn(move || {
            let (bucket, start) = next?;
            let piece_end = match self.boundaries.get(bucket) {
                Some(&boundary) if boundary <= end => {
                    next = Some((bucket + 1, boundary));
                    // `boundary > start >= 0`, so this cannot underflow.
                    A::from_u128(boundary.to_u128() - 1)
                }
                _ => {
                    next = None;
                    end
                }
            };
            Some((bucket, IpRange::new(start, piece_end)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u32) -> Ipv4Addr {
        Ipv4Addr::from_bits(a)
    }

    fn v6(a: u128) -> Ipv6Addr {
        Ipv6Addr::from_bits(a)
    }

    fn pieces<A: IpAddress>(p: &Partitioner<A>, start: A, end: A) -> Vec<(usize, A, A)> {
        p.split(IpRange::new(start, end))
            .map(|(bucket, piece)| (bucket, piece.start(), piece.end()))
            .collect()
    }

    // --- construction ---

    // cargo test partition::tests::test_v4_new_sorts_dedups_and_drops_zero
    #[test]
    fn test_v4_new_sorts_dedups_and_drops_zero() {
        let p = Partitioner::new([v4(30), v4(0), v4(10), v4(30), v4(20)]);
        assert_eq!(p.boundaries(), [v4(10), v4(20), v4(30)]);
        assert_eq!(p.bucket_count(), 4);
    }

    // cargo test partition::tests::test_v6_new_sorts_dedups_and_drops_zero
    #[test]
    fn test_v6_new_sorts_dedups_and_drops_zero() {
        let p = Partitioner::new([v6(u128::MAX), v6(0), v6(0), v6(5)]);
        assert_eq!(p.boundaries(), [v6(5), v6(u128::MAX)]);
        assert_eq!(p.bucket_count(), 3);
    }

    // cargo test partition::tests::test_v4_no_boundaries_is_one_bucket
    #[test]
    fn test_v4_no_boundaries_is_one_bucket() {
        let p = Partitioner::<Ipv4Addr>::new([]);
        assert_eq!(p.bucket_count(), 1);
        assert_eq!(p.bucket(v4(0)), 0);
        assert_eq!(p.bucket(v4(u32::MAX)), 0);
        assert_eq!(p.bucket_range(0), Some(IpRange::new(v4(0), v4(u32::MAX))));
        assert_eq!(p.bucket_range(1), None);
        assert_eq!(pieces(&p, v4(0), v4(u32::MAX)), [(0, v4(0), v4(u32::MAX))]);
    }

    // cargo test partition::tests::test_v6_only_zero_boundary_is_one_bucket
    #[test]
    fn test_v6_only_zero_boundary_is_one_bucket() {
        let p = Partitioner::new([v6(0)]);
        assert_eq!(p.bucket_count(), 1);
        assert_eq!(p.bucket_range(0), Some(IpRange::new(v6(0), v6(u128::MAX))));
        assert_eq!(
            pieces(&p, v6(0), v6(u128::MAX)),
            [(0, v6(0), v6(u128::MAX))]
        );
    }

    // --- bucket / bucket_range ---

    // cargo test partition::tests::test_v4_bucket_at_and_around_boundaries
    #[test]
    fn test_v4_bucket_at_and_around_boundaries() {
        let p = Partitioner::new([v4(10), v4(20)]);
        assert_eq!(p.bucket(v4(0)), 0);
        assert_eq!(p.bucket(v4(9)), 0);
        assert_eq!(p.bucket(v4(10)), 1);
        assert_eq!(p.bucket(v4(19)), 1);
        assert_eq!(p.bucket(v4(20)), 2);
        assert_eq!(p.bucket(v4(u32::MAX)), 2);
    }

    // cargo test partition::tests::test_v6_bucket_at_and_around_boundaries
    #[test]
    fn test_v6_bucket_at_and_around_boundaries() {
        let p = Partitioner::new([v6(1), v6(u128::MAX)]);
        assert_eq!(p.bucket(v6(0)), 0);
        assert_eq!(p.bucket(v6(1)), 1);
        assert_eq!(p.bucket(v6(u128::MAX - 1)), 1);
        assert_eq!(p.bucket(v6(u128::MAX)), 2);
    }

    // cargo test partition::tests::test_v4_bucket_ranges_tile_the_space
    #[test]
    fn test_v4_bucket_ranges_tile_the_space() {
        let p = Partitioner::new([v4(10), v4(20), v4(u32::MAX)]);
        let ranges: Vec<_> = (0..p.bucket_count())
            .map(|i| p.bucket_range(i).unwrap())
            .collect();
        assert_eq!(
            ranges,
            [
                IpRange::new(v4(0), v4(9)),
                IpRange::new(v4(10), v4(19)),
                IpRange::new(v4(20), v4(u32::MAX - 1)),
                IpRange::new(v4(u32::MAX), v4(u32::MAX)),
            ]
        );
        assert_eq!(p.bucket_range(4), None);
        assert_eq!(p.bucket_range(usize::MAX), None);
    }

    // cargo test partition::tests::test_v6_bucket_ranges_tile_the_space
    #[test]
    fn test_v6_bucket_ranges_tile_the_space() {
        let p = Partitioner::new([v6(1), v6(1 << 125)]);
        assert_eq!(p.bucket_range(0), Some(IpRange::new(v6(0), v6(0))));
        assert_eq!(
            p.bucket_range(1),
            Some(IpRange::new(v6(1), v6((1 << 125) - 1)))
        );
        assert_eq!(
            p.bucket_range(2),
            Some(IpRange::new(v6(1 << 125), v6(u128::MAX)))
        );
        assert_eq!(p.bucket_range(3), None);
    }

    // --- split ---

    // cargo test partition::tests::test_v4_split_inside_one_bucket
    #[test]
    fn test_v4_split_inside_one_bucket() {
        let p = Partitioner::new([v4(10), v4(20)]);
        assert_eq!(pieces(&p, v4(11), v4(19)), [(1, v4(11), v4(19))]);
        assert_eq!(pieces(&p, v4(20), v4(20)), [(2, v4(20), v4(20))]);
        assert_eq!(pieces(&p, v4(9), v4(9)), [(0, v4(9), v4(9))]);
    }

    // cargo test partition::tests::test_v6_split_inside_one_bucket
    #[test]
    fn test_v6_split_inside_one_bucket() {
        let p = Partitioner::new([v6(10), v6(20)]);
        assert_eq!(
            pieces(&p, v6(20), v6(u128::MAX)),
            [(2, v6(20), v6(u128::MAX))]
        );
        assert_eq!(pieces(&p, v6(0), v6(9)), [(0, v6(0), v6(9))]);
    }

    // cargo test partition::tests::test_v4_split_ends_on_boundary_minus_one
    #[test]
    fn test_v4_split_ends_on_boundary_minus_one() {
        // A range ending just before a boundary must not yield an empty piece
        // in the next bucket.
        let p = Partitioner::new([v4(10), v4(20)]);
        assert_eq!(
            pieces(&p, v4(5), v4(19)),
            [(0, v4(5), v4(9)), (1, v4(10), v4(19))]
        );
    }

    // cargo test partition::tests::test_v6_split_ends_on_boundary
    #[test]
    fn test_v6_split_ends_on_boundary() {
        let p = Partitioner::new([v6(10), v6(20)]);
        assert_eq!(
            pieces(&p, v6(5), v6(20)),
            [(0, v6(5), v6(9)), (1, v6(10), v6(19)), (2, v6(20), v6(20))]
        );
    }

    // cargo test partition::tests::test_v4_split_full_space_many_buckets
    #[test]
    fn test_v4_split_full_space_many_buckets() {
        let bounds: Vec<Ipv4Addr> = (0..=255u32).map(|i| v4(i << 24)).collect();
        let p = Partitioner::new(bounds);
        assert_eq!(p.bucket_count(), 256);
        let got = pieces(&p, v4(0), v4(u32::MAX));
        assert_eq!(got.len(), 256);
        for (i, &(bucket, start, end)) in got.iter().enumerate() {
            assert_eq!(bucket, i);
            assert_eq!(start, v4((i as u32) << 24));
            assert_eq!(end, v4(((i as u32) << 24) | 0x00ff_ffff));
        }
    }

    // cargo test partition::tests::test_v6_split_full_space_with_max_boundary
    #[test]
    fn test_v6_split_full_space_with_max_boundary() {
        let p = Partitioner::new([v6(0), v6(1), v6(u128::MAX)]);
        assert_eq!(
            pieces(&p, v6(0), v6(u128::MAX)),
            [
                (0, v6(0), v6(0)),
                (1, v6(1), v6(u128::MAX - 1)),
                (2, v6(u128::MAX), v6(u128::MAX)),
            ]
        );
    }

    // cargo test partition::tests::test_v4_split_max_boundary_single_address
    #[test]
    fn test_v4_split_max_boundary_single_address() {
        let p = Partitioner::new([v4(u32::MAX)]);
        assert_eq!(
            pieces(&p, v4(u32::MAX), v4(u32::MAX)),
            [(1, v4(u32::MAX), v4(u32::MAX))]
        );
        assert_eq!(
            pieces(&p, v4(u32::MAX - 1), v4(u32::MAX)),
            [
                (0, v4(u32::MAX - 1), v4(u32::MAX - 1)),
                (1, v4(u32::MAX), v4(u32::MAX))
            ]
        );
    }

    // cargo test partition::tests::test_v4_split_invalid_range_is_empty
    #[test]
    fn test_v4_split_invalid_range_is_empty() {
        let p = Partitioner::new([v4(10)]);
        assert_eq!(p.split(IpRange::new(v4(20), v4(5))).count(), 0);
    }

    // cargo test partition::tests::test_v6_split_invalid_range_is_empty
    #[test]
    fn test_v6_split_invalid_range_is_empty() {
        let p = Partitioner::<Ipv6Addr>::new([]);
        assert_eq!(p.split(IpRange::new(v6(1), v6(0))).count(), 0);
    }

    // cargo test partition::tests::test_v4_split_is_fused
    #[test]
    fn test_v4_split_is_fused() {
        let p = Partitioner::new([v4(10)]);
        let mut it = p.split(IpRange::new(v4(5), v4(15)));
        assert_eq!(it.next(), Some((0, IpRange::new(v4(5), v4(9)))));
        assert_eq!(it.next(), Some((1, IpRange::new(v4(10), v4(15)))));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);
    }
}

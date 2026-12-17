use crate::{
    interfaces::IpAddress,
    prefix::IpPrefix,
    range::IpRange,
    tools::range::{merge_sorted, normalize},
};

/// A builder for constructing a normalized [`IpSet`].
///
/// Ranges and prefixes may be added or removed in any order and any
/// combination. Additions and removals are accumulated separately and applied
/// together at [`build`](IpSetBuilder::build) time: the final set is
/// `union(adds) − union(removes)`, so removals always win regardless of the
/// order in which `add_*` and `remove_*` calls are interleaved. When
/// [`build`](IpSetBuilder::build) is called the builder normalizes both sides
/// and computes the difference in a single O((n + k) log(n + k)) pass.
///
/// # Memory
///
/// Memory follows the distinct ranges, not the number of calls. Each side
/// (additions and removals) is merged in place whenever it grows to twice
/// what its last merge left, and to at least a few thousand ranges, so a
/// million additions of one prefix hold a few thousand ranges at most, not
/// a million, and a side that collapses on merging gives back the memory
/// it no longer needs. Merging keeps the cost of each call O(log n),
/// amortized, and never changes the set that
/// [`build`](IpSetBuilder::build) returns.
///
/// # Examples
///
/// ```
/// use std::net::Ipv4Addr;
/// use ipnetx::prefix::IpPrefix;
/// use ipnetx::ipset::IpSetBuilder;
///
/// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
/// builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
/// builder.remove_ip(Ipv4Addr::new(10, 0, 0, 1));
/// let set = builder.build();
///
/// assert!(!set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
/// assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 2)));
/// ```
pub struct IpSetBuilder<A: IpAddress> {
    adds: Pending<A>,
    removes: Pending<A>,
}

/// The fewest ranges a side of the builder holds before it is merged.
const MERGE_FLOOR: usize = 4096;

/// One side of a builder: ranges added (or removed) and not yet built,
/// merged in place as they grow so that memory stays bounded.
struct Pending<A: IpAddress> {
    ranges: Vec<IpRange<A>>,
    /// The length at which `ranges` is merged next.
    merge_at: usize,
    /// The smallest `merge_at` may be.
    floor: usize,
}

impl<A: IpAddress> Pending<A> {
    fn new(floor: usize) -> Self {
        Self {
            ranges: Vec::new(),
            merge_at: floor,
            floor,
        }
    }

    /// Records `range`, then merges if the side has doubled since its last
    /// merge. The union of the ranges is unchanged by merging.
    fn push(&mut self, range: IpRange<A>) {
        self.ranges.push(range);
        if self.ranges.len() >= self.merge_at {
            self.ranges = normalize(std::mem::take(&mut self.ranges));
            self.merge_at = self.ranges.len().saturating_mul(2).max(self.floor);
            // Normalizing keeps the input's allocation, so a buffer that
            // collapsed would hold its old size until the next merge.
            self.ranges.shrink_to(self.merge_at);
        }
    }
}

impl<A: IpAddress> Default for IpSetBuilder<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: IpAddress> IpSetBuilder<A> {
    /// Creates a new empty builder.
    ///
    /// Equivalent to [`IpSetBuilder::default`].
    pub fn new() -> Self {
        Self {
            adds: Pending::new(MERGE_FLOOR),
            removes: Pending::new(MERGE_FLOOR),
        }
    }

    /// A builder that merges each side once it holds `floor` ranges, or
    /// twice what its last merge left. Only tests choose a floor.
    #[cfg(test)]
    pub(crate) fn with_merge_floor(floor: usize) -> Self {
        Self {
            adds: Pending::new(floor),
            removes: Pending::new(floor),
        }
    }

    /// Adds a single IP address to the set.
    ///
    /// Equivalent to adding a host prefix (`/32` for IPv4, `/128` for IPv6).
    /// Adjacent or overlapping entries are merged as the builder grows, and
    /// when [`build`](IpSetBuilder::build) is called.
    pub fn add_ip(&mut self, ip: A) {
        // A single IP is nothing more than a range where start == end — a range of size 1
        let range = IpRange::new(ip, ip);
        self.add_range(range);
    }

    /// Removes a single IP address from the set.
    ///
    /// If the address falls in the middle of a stored range, that range is
    /// split into two. Has no effect if the address is not present.
    pub fn remove_ip(&mut self, ip: A) {
        let range = IpRange::new(ip, ip);
        self.remove_range(range);
    }

    /// Adds an address range to the set.
    ///
    /// Invalid ranges (`start > end`) are silently ignored. Adjacent or
    /// overlapping ranges are merged as the builder grows, and when
    /// [`build`](IpSetBuilder::build) is called.
    pub fn add_range(&mut self, range: IpRange<A>) {
        if range.is_valid() {
            self.adds.push(range);
        }
    }

    /// Queues an address range for removal.
    ///
    /// The removal is applied at [`build`](IpSetBuilder::build) time against the
    /// fully merged add-set. This is O(1) amortized: removals are
    /// accumulated, merged among themselves as they grow, and applied in a
    /// single pass during `build()`.
    ///
    /// Invalid ranges (`start > end`) are silently ignored.
    pub fn remove_range(&mut self, range: IpRange<A>) {
        if range.is_valid() {
            self.removes.push(range);
        }
    }

    /// Adds all addresses covered by `prefix` to the set.
    ///
    /// Equivalent to `add_range(prefix.to_range())`.
    pub fn add_prefix(&mut self, prefix: IpPrefix<A>) {
        let range = prefix.to_range();
        self.add_range(range);
    }

    /// Removes all addresses covered by `prefix` from the set.
    ///
    /// Equivalent to `remove_range(prefix.to_range())`.
    pub fn remove_prefix(&mut self, prefix: IpPrefix<A>) {
        let range = prefix.to_range();
        self.remove_range(range);
    }

    /// Adds all addresses in `other` to this builder.
    ///
    /// Equivalent to calling [`add_range`](IpSetBuilder::add_range) for each
    /// range in `other`. Adjacent or overlapping spans are merged when
    /// [`build`](IpSetBuilder::build) is called.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
    /// b1.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)));
    /// let other = b1.build();
    ///
    /// let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
    /// b2.add_ipset(&other);
    /// let set = b2.build();
    ///
    /// assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
    /// ```
    pub fn add_ipset(&mut self, other: &IpSet<A>) {
        for range in &other.ranges {
            self.add_range(*range);
        }
    }

    /// Removes all addresses in `other` from this builder.
    ///
    /// Equivalent to calling [`remove_range`](IpSetBuilder::remove_range) for
    /// each range in `other`. Has no effect for addresses not currently in
    /// the builder.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
    /// b1.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)));
    ///
    /// let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
    /// b2.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 127)));
    /// let to_remove = b2.build();
    ///
    /// b1.remove_ipset(&to_remove);
    /// let set = b1.build();
    ///
    /// assert!(!set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
    /// assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 128)));
    /// ```
    pub fn remove_ipset(&mut self, other: &IpSet<A>) {
        for range in &other.ranges {
            self.remove_range(*range);
        }
    }

    /// Consumes the builder and returns a normalized [`IpSet`].
    ///
    /// Normalizes the accumulated adds and removes separately, then computes
    /// `union(adds) − union(removes)` in a single O((n + k) log(n + k)) pass.
    /// The resulting [`IpSet`] contains non-overlapping ranges in ascending order.
    #[must_use]
    pub fn build(self) -> IpSet<A> {
        let adds = IpSet::new(normalize(self.adds.ranges));
        if self.removes.ranges.is_empty() {
            return adds;
        }
        let removes = IpSet::new(normalize(self.removes.ranges));
        adds.difference(&removes)
    }
}

impl<A: IpAddress> FromIterator<IpRange<A>> for IpSetBuilder<A> {
    /// Constructs an [`IpSetBuilder`] from an iterator of [`IpRange`] values.
    ///
    /// This allows collecting a set of ranges directly into a builder using
    /// iterator adapters.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let ranges = vec![
    ///     IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)),
    ///     IpRange::new(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(192, 168, 1, 255)),
    /// ];
    /// let builder: IpSetBuilder<Ipv4Addr> = ranges.into_iter().collect();
    /// let set = builder.build();
    /// assert_eq!(set.len(), 2);
    /// ```
    fn from_iter<I: IntoIterator<Item = IpRange<A>>>(iter: I) -> Self {
        let mut builder = IpSetBuilder::new();
        for range in iter {
            builder.add_range(range);
        }
        builder
    }
}

impl<A: IpAddress> FromIterator<IpPrefix<A>> for IpSetBuilder<A> {
    /// Constructs an [`IpSetBuilder`] from an iterator of [`IpPrefix`] values.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let prefixes = vec![
    ///     IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
    ///     IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
    /// ];
    /// let builder: IpSetBuilder<Ipv4Addr> = prefixes.into_iter().collect();
    /// let set = builder.build();
    /// assert!(set.contains_ip(Ipv4Addr::new(10, 1, 2, 3)));
    /// assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 100)));
    /// ```
    fn from_iter<I: IntoIterator<Item = IpPrefix<A>>>(iter: I) -> Self {
        let mut builder = IpSetBuilder::new();
        for prefix in iter {
            builder.add_prefix(prefix);
        }
        builder
    }
}

/// An immutable, normalized set of IP addresses.
///
/// An `IpSet` is constructed through [`IpSetBuilder::build`] (or by
/// collecting ranges or prefixes, which uses the builder), which guarantees
/// that the internal ranges are sorted by start address, non-overlapping,
/// and non-adjacent. [`IpSet::from_sorted_ranges`] accepts ranges that
/// already meet this invariant and checks rather than re-establishes it.
/// This invariant enables O(log n) membership queries via binary search.
///
/// Because the representation is canonical, two sets holding the same
/// addresses are `==` and hash alike, so sets can be `HashMap` keys. The
/// set operations are also available as operators on references, as with
/// [`BTreeSet`](std::collections::BTreeSet): `&a | &b`, `&a & &b`, `&a - &b`,
/// `&a ^ &b`, and `!&a`. [`Display`](std::fmt::Display) prints the ranges as
/// `{start..end, ...}`.
///
/// # Examples
///
/// ```
/// use std::net::Ipv4Addr;
/// use ipnetx::prefix::IpPrefix;
/// use ipnetx::ipset::IpSetBuilder;
///
/// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
/// builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
/// let set = builder.build();
///
/// assert!(set.contains_ip(Ipv4Addr::new(10, 1, 2, 3)));
/// assert!(!set.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpSet<A: IpAddress> {
    ranges: Vec<IpRange<A>>,
}

impl<A: IpAddress> IpSet<A> {
    fn new(ranges: Vec<IpRange<A>>) -> Self {
        Self { ranges }
    }

    /// Returns the normalized ranges that make up this set.
    ///
    /// Ranges are sorted by start address, non-overlapping, and non-adjacent.
    #[must_use]
    pub fn ranges(&self) -> &[IpRange<A>] {
        &self.ranges
    }

    /// Returns the minimal list of CIDR prefixes that exactly cover this set.
    ///
    /// Each internal range is decomposed via [`IpRange::prefixes`] and the
    /// results are concatenated in ascending address order. The returned list
    /// can be large for sets that contain many unaligned ranges.
    #[must_use]
    pub fn prefixes(&self) -> Vec<IpPrefix<A>> {
        let mut prefixes = Vec::<IpPrefix<A>>::new();
        for range in &self.ranges {
            prefixes.extend(range.prefixes());
        }
        prefixes
    }

    /// Returns `true` if `ip` is a member of this set.
    ///
    /// Uses binary search — O(log n) in the number of stored ranges.
    #[must_use]
    pub fn contains_ip(&self, ip: A) -> bool {
        // O(log n) instead of O(n) linear scan
        self.ranges
            .binary_search_by(|range| {
                if ip < range.start() {
                    std::cmp::Ordering::Greater
                } else if ip > range.end() {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Returns `true` if every address in `range` is a member of this set.
    ///
    /// The entire range must be enclosed within a *single* stored range. A
    /// query that spans a gap between two stored ranges returns `false` even
    /// if both endpoints are individually contained. Returns `false` for
    /// invalid ranges (`start > end`).
    ///
    /// Uses binary search — O(log n) in the number of stored ranges.
    #[must_use]
    pub fn contains_range(&self, range: IpRange<A>) -> bool {
        if !range.is_valid() {
            return false;
        }

        // O(log n) instead of O(n) linear scan
        let idx = self.ranges.binary_search_by(|r| {
            if range.start() < r.start() {
                std::cmp::Ordering::Greater
            } else if range.end() > r.end() {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        });

        match idx {
            Ok(i) => range.end() <= self.ranges[i].end(),
            Err(_) => false,
        }
    }

    /// Returns `true` if every address in `prefix` is a member of this set.
    ///
    /// Host bits in `prefix` are ignored, so `10.1.2.3/16` is queried as
    /// `10.1.0.0/16`. Like [`contains_range`](IpSet::contains_range), the whole
    /// prefix must be enclosed within a *single* stored range: a prefix that
    /// spans a gap between two stored ranges returns `false`.
    ///
    /// This asks about addresses, not about which prefixes were added. Adjacent
    /// ranges are merged when the set is built, so a set made from two adjacent
    /// `/25`s does contain their `/24`.
    ///
    /// Uses binary search — O(log n) in the number of stored ranges.
    ///
    /// Equivalent to `contains_range(prefix.to_range())`, with the same cost.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::{ipset::IpSetBuilder, prefix::IpPrefix};
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
    /// let set = builder.build();
    ///
    /// let inside = IpPrefix::new(Ipv4Addr::new(10, 1, 2, 3), 24).unwrap();
    /// let wider = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 7).unwrap();
    /// assert!(set.contains_prefix(inside));
    /// assert!(!set.contains_prefix(wider));
    /// ```
    #[must_use]
    pub fn contains_prefix(&self, prefix: IpPrefix<A>) -> bool {
        // `to_range` masks host bits itself, and its result is always valid.
        self.contains_range(prefix.to_range())
    }

    /// Returns `true` if this set and `other` share at least one address.
    ///
    /// Exploits the sorted, non-overlapping invariant of both sets to walk
    /// them simultaneously in O(n + m) time rather than the O(n × m) of a
    /// naive nested loop.
    #[must_use]
    pub fn overlaps_ip_set(&self, other: &IpSet<A>) -> bool {
        // Both sets are sorted and non-overlapping (guaranteed by the IpSetBuilder's .build())
        // We can walk them together in O(n + m) time rather than O(n * m) if we were to loop over all pairs (nested loops)
        let mut i = 0;
        let mut j = 0;

        while i < self.ranges.len() && j < other.ranges.len() {
            let a = &self.ranges[i];
            let b = &other.ranges[j];

            if a.overlaps(b) {
                return true;
            }

            if a.end().to_u128() < b.end().to_u128() {
                i += 1;
            } else {
                j += 1;
            }
        }

        false
    }

    /// Returns the total number of IP addresses in the set.
    ///
    /// Each stored range contributes `end - start + 1` addresses. For an IPv6
    /// set covering the entire address space (2¹²⁸ addresses), the true count
    /// cannot fit in `u128`; this method saturates at `u128::MAX` in that case.
    /// Use [`count_checked`](IpSet::count_checked) to detect the overflow.
    ///
    /// See [`len`](IpSet::len) to get the number of stored *ranges* instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut b = IpSetBuilder::<Ipv4Addr>::new();
    /// b.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9)));
    /// b.add_range(IpRange::new(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(192, 168, 1, 4)));
    /// let set = b.build();
    ///
    /// assert_eq!(set.count(), 15); // 10 + 5
    /// ```
    #[must_use]
    pub fn count(&self) -> u128 {
        self.ranges.iter().fold(0u128, |acc, r| {
            acc.saturating_add((r.end().to_u128() - r.start().to_u128()).saturating_add(1))
        })
    }

    /// Returns the total number of IP addresses in the set, or `None` if the
    /// count exceeds `u128::MAX`.
    ///
    /// This can only return `None` for an IPv6 set that covers the entire
    /// address space (2¹²⁸ addresses). For all other sets, including any IPv4
    /// set, the result is always `Some`. Use [`count`](IpSet::count) when you
    /// are certain the set cannot span the full IPv6 address space.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut b = IpSetBuilder::<Ipv4Addr>::new();
    /// b.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9)));
    /// let set = b.build();
    ///
    /// assert_eq!(set.count_checked(), Some(10));
    /// ```
    #[must_use]
    pub fn count_checked(&self) -> Option<u128> {
        self.ranges.iter().try_fold(0u128, |acc, r| {
            let range_count = (r.end().to_u128() - r.start().to_u128()).checked_add(1)?;
            acc.checked_add(range_count)
        })
    }

    /// Returns `true` if every address in `self` is also contained in `other`.
    ///
    /// An empty set is a subset of every set (including another empty set).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut ba = IpSetBuilder::<Ipv4Addr>::new();
    /// ba.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100)));
    /// let a = ba.build();
    ///
    /// let mut bb = IpSetBuilder::<Ipv4Addr>::new();
    /// bb.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)));
    /// let b = bb.build();
    ///
    /// assert!(a.is_subset_of(&b));   // a ⊆ b
    /// assert!(!b.is_subset_of(&a));  // b ⊄ a
    /// ```
    #[must_use]
    pub fn is_subset_of(&self, other: &IpSet<A>) -> bool {
        if self.is_empty() {
            return true;
        }
        if other.is_empty() {
            return false;
        }
        // Two-pointer walk — O(m + n), no allocation.
        // Both sets are sorted and non-overlapping. For each range in self,
        // find the single range in other that must fully cover it (a normalized
        // set has no adjacent ranges, so a span crossing a gap is never covered).
        let mut j = 0usize;
        for a in &self.ranges {
            let a_start = a.start().to_u128();
            let a_end = a.end().to_u128();
            // Skip other-ranges that end before this range starts.
            while j < other.ranges.len() && other.ranges[j].end().to_u128() < a_start {
                j += 1;
            }
            // No candidate, or candidate starts after a_start, or ends before a_end.
            if j >= other.ranges.len()
                || other.ranges[j].start().to_u128() > a_start
                || other.ranges[j].end().to_u128() < a_end
            {
                return false;
            }
        }
        true
    }

    /// Returns `true` if every address in `other` is also contained in `self`.
    ///
    /// Equivalent to `other.is_subset_of(self)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut ba = IpSetBuilder::<Ipv4Addr>::new();
    /// ba.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)));
    /// let a = ba.build();
    ///
    /// let mut bb = IpSetBuilder::<Ipv4Addr>::new();
    /// bb.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100)));
    /// let b = bb.build();
    ///
    /// assert!(a.is_superset_of(&b));   // a ⊇ b
    /// assert!(!b.is_superset_of(&a));  // b ⊉ a
    /// ```
    #[must_use]
    pub fn is_superset_of(&self, other: &IpSet<A>) -> bool {
        other.is_subset_of(self)
    }

    /// Returns the number of distinct ranges in this set.
    ///
    /// This is the count of *ranges*, not individual IP addresses — a single
    /// range can span billions of addresses.  See [`count`](IpSet::count) for
    /// the total address cardinality.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Returns `true` if the set contains no addresses.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Returns a new set containing every address that is in `self`, `other`,
    /// or both (A ∪ B).
    ///
    /// The result is normalized: ranges from both sets are merged and sorted,
    /// so adjacent or overlapping spans are collapsed automatically.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::prefix::IpPrefix;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
    /// b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
    /// let a = b1.build();
    ///
    /// let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
    /// b2.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
    /// let b = b2.build();
    ///
    /// let u = a.union(&b);
    /// assert!(u.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));      // from a
    /// assert!(u.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));   // from b
    /// assert_eq!(u.len(), 2);                                    // disjoint — two ranges
    /// ```
    #[must_use]
    pub fn union(&self, other: &IpSet<A>) -> IpSet<A> {
        // Both sets are already sorted. Merge the two sorted slices in O(m+n)
        // via a two-pointer walk rather than concatenating and re-sorting in
        // O((m+n) log(m+n)). merge_sorted then collapses adjacent/overlapping
        // spans produced by the interleaving.
        let mut merged = Vec::with_capacity(self.ranges.len() + other.ranges.len());
        let mut i = 0;
        let mut j = 0;
        while i < self.ranges.len() && j < other.ranges.len() {
            if self.ranges[i].start() <= other.ranges[j].start() {
                merged.push(self.ranges[i]);
                i += 1;
            } else {
                merged.push(other.ranges[j]);
                j += 1;
            }
        }
        merged.extend_from_slice(&self.ranges[i..]);
        merged.extend_from_slice(&other.ranges[j..]);
        IpSet::new(merge_sorted(merged))
    }

    /// Returns a new set containing every address that is in `self` but not in
    /// `other` (A ∖ B).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::prefix::IpPrefix;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
    /// b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
    /// let a = b1.build();
    ///
    /// let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
    /// b2.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
    /// let b = b2.build();
    ///
    /// let diff = a.difference(&b);
    /// assert!(!diff.contains_ip(Ipv4Addr::new(10, 0, 0, 1))); // carved out
    /// assert!(diff.contains_ip(Ipv4Addr::new(10, 0, 1, 1)));  // still present
    /// ```
    #[must_use]
    pub fn difference(&self, other: &IpSet<A>) -> IpSet<A> {
        // Two-pointer walk — O(m + n).
        // Both sets are sorted and non-overlapping. We emit the portions of
        // self that are not covered by other.
        //
        // `cur` is the next address in the current self-range that we haven't
        // decided on yet. `j` advances through other.ranges and never resets.
        //
        // Overflow notes:
        //   `b_start - 1` is safe: we only compute it when `b_start > cur >= 0`,
        //     so b_start >= 1.
        //   `b_end + 1` is safe: we only compute it when `b_end < a_end`; since
        //     a_end is a valid address (≤ u128::MAX), b_end ≤ u128::MAX − 1.
        let mut result = Vec::new();
        let mut j = 0usize;

        for a in &self.ranges {
            let mut cur = a.start().to_u128();
            let a_end = a.end().to_u128();
            let mut consumed = false;

            // Skip removals that end before `cur` — they cannot affect this range.
            while j < other.ranges.len() && other.ranges[j].end().to_u128() < cur {
                j += 1;
            }

            while j < other.ranges.len() {
                let b_start = other.ranges[j].start().to_u128();
                let b_end = other.ranges[j].end().to_u128();

                if b_start > a_end {
                    // This and all later removals are past the current a-range.
                    break;
                }

                // Emit the gap between `cur` and the start of this removal.
                if b_start > cur {
                    result.push(IpRange::new(A::from_u128(cur), A::from_u128(b_start - 1)));
                }

                if b_end >= a_end {
                    // Removal reaches or passes the end of this a-range; no tail.
                    // Keep j here — b may still overlap the next a-range.
                    consumed = true;
                    break;
                }

                // Removal ends inside this a-range; advance past it and try the next.
                cur = b_end + 1;
                j += 1;
            }

            if !consumed {
                result.push(IpRange::new(A::from_u128(cur), A::from_u128(a_end)));
            }
        }

        IpSet::new(result)
    }

    /// Returns a new set containing every address that is in both `self` and
    /// `other` (A ∩ B).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::prefix::IpPrefix;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
    /// b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
    /// let a = b1.build();
    ///
    /// let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
    /// b2.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
    /// let b = b2.build();
    ///
    /// let inter = a.intersection(&b);
    /// assert!(inter.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));  // in both
    /// assert!(!inter.contains_ip(Ipv4Addr::new(10, 0, 1, 1))); // only in a
    /// ```
    #[must_use]
    pub fn intersection(&self, other: &IpSet<A>) -> IpSet<A> {
        // Two-pointer merge — O(m + n).
        // Both sets are sorted and non-overlapping, so we walk them together.
        // When two ranges overlap their intersection is [max(start), min(end)].
        // We then advance whichever pointer ends first — it cannot contribute
        // further intersections with the other set's current range.
        // The output is produced in ascending order and is already non-overlapping,
        // so no normalize pass is needed.
        let mut result = Vec::new();
        let mut i = 0;
        let mut j = 0;

        while i < self.ranges.len() && j < other.ranges.len() {
            let a = &self.ranges[i];
            let b = &other.ranges[j];

            let a_start = a.start().to_u128();
            let a_end = a.end().to_u128();
            let b_start = b.start().to_u128();
            let b_end = b.end().to_u128();

            if a.overlaps(b) {
                let start = A::from_u128(a_start.max(b_start));
                let end = A::from_u128(a_end.min(b_end));
                result.push(IpRange::new(start, end));
            }

            // Advance the range that ends first; if tied, advance both.
            if a_end < b_end {
                i += 1;
            } else if b_end < a_end {
                j += 1;
            } else {
                i += 1;
                j += 1;
            }
        }

        IpSet::new(result)
    }

    /// Returns a new set containing every address that is *not* in `self`.
    ///
    /// For IPv4 the complement covers `0.0.0.0/0` minus `self`; for IPv6 it
    /// covers `::/0` minus `self`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::prefix::IpPrefix;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
    /// let a = builder.build();
    ///
    /// let c = a.complement();
    /// assert!(!c.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));     // was in a
    /// assert!(c.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));    // not in a
    /// ```
    #[must_use]
    pub fn complement(&self) -> IpSet<A> {
        // MAX address for this address family:
        //   IPv4 → u32::MAX (low 32 bits of u128)
        //   IPv6 → u128::MAX
        // Computed as u128::MAX >> (128 - BITS).  When BITS == 128 the shift is
        // 0, giving u128::MAX.  When BITS == 32 the shift is 96, giving 0xFFFF_FFFF.
        let max_addr = u128::MAX >> (128u32.saturating_sub(A::BITS as u32));

        // Empty set — complement is the entire address space.
        if self.is_empty() {
            return IpSet::new(vec![IpRange::new(A::from_u128(0), A::from_u128(max_addr))]);
        }

        let mut result = Vec::new();

        // Head gap: [0 .. first.start - 1]
        let first_start = self.ranges[0].start().to_u128();
        if first_start > 0 {
            result.push(IpRange::new(A::from_u128(0), A::from_u128(first_start - 1)));
        }

        // Interior gaps: between every consecutive pair of stored ranges.
        // A normalised set is strictly non-overlapping and non-adjacent, so
        // next_start is always > prev_end + 1.
        for window in self.ranges.windows(2) {
            let prev_end = window[0].end().to_u128();
            let next_start = window[1].start().to_u128();
            result.push(IpRange::new(
                A::from_u128(prev_end + 1),
                A::from_u128(next_start - 1),
            ));
        }

        // Tail gap: [last.end + 1 .. MAX]
        let last_end = self.ranges.last().unwrap().end().to_u128();
        if last_end < max_addr {
            result.push(IpRange::new(
                A::from_u128(last_end + 1),
                A::from_u128(max_addr),
            ));
        }

        // Output is already sorted and non-overlapping — no normalize pass needed.
        IpSet::new(result)
    }
}

impl<'a, A: IpAddress> IntoIterator for &'a IpSet<A> {
    type Item = &'a IpRange<A>;
    type IntoIter = std::slice::Iter<'a, IpRange<A>>;

    fn into_iter(self) -> Self::IntoIter {
        self.ranges.iter()
    }
}

impl<A: IpAddress> IntoIterator for IpSet<A> {
    type Item = IpRange<A>;
    type IntoIter = std::vec::IntoIter<IpRange<A>>;

    fn into_iter(self) -> Self::IntoIter {
        self.ranges.into_iter()
    }
}

// ── Symmetric difference and construction from normalized input ──────────────

impl<A: IpAddress> IpSet<A> {
    /// Returns a new set containing every address that is in exactly one of
    /// `self` and `other` (A △ B).
    ///
    /// Equal to `(a − b) ∪ (b − a)`, but computed in a single O(m + n) pass
    /// over both sets, with no intermediate sets. The result is normalized:
    /// pieces from `self` and `other` that touch end to end are merged.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::range::IpRange;
    ///
    /// let r = |a: u8, b: u8| IpRange::new(Ipv4Addr::new(10, 0, 0, a), Ipv4Addr::new(10, 0, 0, b));
    /// let before: IpSet<Ipv4Addr> = [r(0, 99)].into_iter().collect();
    /// let after: IpSet<Ipv4Addr> = [r(50, 149)].into_iter().collect();
    ///
    /// // What changed: dropped 10.0.0.0–49, added 10.0.0.100–149.
    /// let changed = before.symmetric_difference(&after);
    /// assert_eq!(changed.ranges(), &[r(0, 49), r(100, 149)]);
    /// ```
    #[must_use]
    pub fn symmetric_difference(&self, other: &IpSet<A>) -> IpSet<A> {
        // Two-pointer walk — O(m + n). `a` and `b` hold what is left of the
        // current range on each side (a range is trimmed from the front as
        // its overlap with the other side is cut away). Each step emits the
        // part of the earlier-starting range that lies before the other one,
        // drops the overlap, and keeps whichever range reaches further.
        //
        // Overflow notes:
        //   `hi_start - 1` is only computed when `lo_start < hi_start`, so
        //     hi_start >= 1.
        //   `min_end + 1` is only computed when one range ends strictly after
        //     the other, so min_end < max_end <= the family's maximum.
        let mut result: Vec<IpRange<A>> =
            Vec::with_capacity(self.ranges.len() + other.ranges.len());
        let mut xs = self
            .ranges
            .iter()
            .map(|r| (r.start().to_u128(), r.end().to_u128()));
        let mut ys = other
            .ranges
            .iter()
            .map(|r| (r.start().to_u128(), r.end().to_u128()));
        let mut a = xs.next();
        let mut b = ys.next();

        loop {
            match (a, b) {
                (None, None) => break,
                (Some(x), None) => {
                    push_merged(&mut result, x);
                    a = xs.next();
                }
                (None, Some(y)) => {
                    push_merged(&mut result, y);
                    b = ys.next();
                }
                (Some(x), Some(y)) if x.1 < y.0 => {
                    push_merged(&mut result, x);
                    a = xs.next();
                }
                (Some(x), Some(y)) if y.1 < x.0 => {
                    push_merged(&mut result, y);
                    b = ys.next();
                }
                (Some(x), Some(y)) => {
                    // The ranges overlap on [max(starts), min(ends)].
                    let (lo_start, hi_start) = (x.0.min(y.0), x.0.max(y.0));
                    if lo_start < hi_start {
                        push_merged(&mut result, (lo_start, hi_start - 1));
                    }
                    if x.1 < y.1 {
                        b = Some((x.1 + 1, y.1));
                        a = xs.next();
                    } else if y.1 < x.1 {
                        a = Some((y.1 + 1, x.1));
                        b = ys.next();
                    } else {
                        a = xs.next();
                        b = ys.next();
                    }
                }
            }
        }

        IpSet::new(result)
    }

    /// Builds a set from ranges that are already normalized, checking the
    /// invariant instead of re-establishing it.
    ///
    /// `ranges` must be exactly what [`ranges`](IpSet::ranges) would return
    /// for some set: every range valid (`start <= end`), sorted by start
    /// address, non-overlapping, and non-adjacent (at least one address
    /// between consecutive ranges). This is the case for ranges taken from
    /// another `IpSet`, or read back from storage that wrote them out in
    /// order.
    ///
    /// The check is a single O(n) pass with no sort and no allocation; the
    /// vector is kept as the set's storage. Use
    /// [`IpSetBuilder`] (or `collect()`) for input in any other shape.
    ///
    /// # Errors
    ///
    /// Returns [`NotNormalized`] describing the first offending range if the
    /// input breaks the invariant.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::{IpSet, NotNormalized};
    /// use ipnetx::range::IpRange;
    ///
    /// let r = |a: u8, b: u8| IpRange::new(Ipv4Addr::new(10, 0, 0, a), Ipv4Addr::new(10, 0, 0, b));
    ///
    /// let set = IpSet::from_sorted_ranges(vec![r(0, 9), r(20, 29)]).unwrap();
    /// assert_eq!(set.len(), 2);
    ///
    /// // Round-trips any set's ranges.
    /// assert_eq!(IpSet::from_sorted_ranges(set.ranges().to_vec()), Ok(set));
    ///
    /// // 10.0.0.9 and 10.0.0.10 touch, so these two ranges should be one.
    /// assert_eq!(
    ///     IpSet::from_sorted_ranges(vec![r(0, 9), r(10, 19)]),
    ///     Err(NotNormalized::Adjacent { index: 1 }),
    /// );
    /// ```
    pub fn from_sorted_ranges(ranges: Vec<IpRange<A>>) -> Result<IpSet<A>, NotNormalized> {
        for (index, range) in ranges.iter().enumerate() {
            if !range.is_valid() {
                return Err(NotNormalized::InvalidRange { index });
            }
            if index == 0 {
                continue;
            }
            // `prev` was checked valid on the previous iteration.
            let prev = &ranges[index - 1];
            let start = range.start().to_u128();
            let prev_end = prev.end().to_u128();
            if range.start() < prev.start() {
                return Err(NotNormalized::Unsorted { index });
            }
            if start <= prev_end {
                return Err(NotNormalized::Overlapping { index });
            }
            // start > prev_end here, so `start - 1` cannot underflow.
            if start - 1 == prev_end {
                return Err(NotNormalized::Adjacent { index });
            }
        }
        Ok(IpSet::new(ranges))
    }
}

/// Appends `(start, end)` to `ranges`, which is sorted and ends before
/// `start`, merging it into the last range if the two touch.
fn push_merged<A: IpAddress>(ranges: &mut Vec<IpRange<A>>, (start, end): (u128, u128)) {
    if let Some(last) = ranges.last_mut() {
        // The caller guarantees last.end < start, so `start - 1` cannot
        // underflow.
        if last.end().to_u128() == start - 1 {
            *last = IpRange::new(last.start(), A::from_u128(end));
            return;
        }
    }
    ranges.push(IpRange::new(A::from_u128(start), A::from_u128(end)));
}

/// Error returned by [`IpSet::from_sorted_ranges`] when the input is not
/// already normalized.
///
/// Each variant carries the `index` of the first range that breaks the
/// invariant; for the ordering variants that range is compared with the one
/// before it (`index - 1`).
///
/// # Variants at a glance
///
/// | Input (IPv4, abbreviated) | Variant |
/// |---|---|
/// | `[10.0.0.9..10.0.0.0]` (start > end) | `InvalidRange { index: 0 }` |
/// | `[10.0.0.20..10.0.0.29, 10.0.0.0..10.0.0.9]` | `Unsorted { index: 1 }` |
/// | `[10.0.0.0..10.0.0.9, 10.0.0.5..10.0.0.19]` | `Overlapping { index: 1 }` |
/// | `[10.0.0.0..10.0.0.9, 10.0.0.10..10.0.0.19]` | `Adjacent { index: 1 }` |
///
/// New variants may be added in future releases: the enum is
/// `#[non_exhaustive]`, so a `match` on it outside this crate needs a
/// wildcard (`_ =>`) arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotNormalized {
    /// The range at `index` has `start > end`.
    InvalidRange {
        /// Position of the offending range in the input.
        index: usize,
    },
    /// The range at `index` starts before the range before it.
    Unsorted {
        /// Position of the offending range in the input.
        index: usize,
    },
    /// The range at `index` starts inside the range before it.
    Overlapping {
        /// Position of the offending range in the input.
        index: usize,
    },
    /// The range at `index` starts right after the range before it ends, so
    /// the two should have been merged into one.
    Adjacent {
        /// Position of the offending range in the input.
        index: usize,
    },
}

impl NotNormalized {
    /// Position of the first range in the input that breaks the invariant.
    #[must_use]
    pub fn index(&self) -> usize {
        match *self {
            Self::InvalidRange { index }
            | Self::Unsorted { index }
            | Self::Overlapping { index }
            | Self::Adjacent { index } => index,
        }
    }
}

impl std::fmt::Display for NotNormalized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRange { index } => write!(f, "range {index} has start > end"),
            Self::Unsorted { index } => {
                write!(f, "range {index} starts before the range before it")
            }
            Self::Overlapping { index } => {
                write!(f, "range {index} overlaps the range before it")
            }
            Self::Adjacent { index } => {
                write!(f, "range {index} is adjacent to the range before it")
            }
        }
    }
}

impl std::error::Error for NotNormalized {}

// ── Standard trait implementations ───────────────────────────────────────────

impl<A: IpAddress> Default for IpSet<A> {
    /// Returns the empty set.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    ///
    /// let set = IpSet::<Ipv4Addr>::default();
    /// assert!(set.is_empty());
    /// ```
    fn default() -> Self {
        IpSet::new(Vec::new())
    }
}

impl<A: IpAddress> std::fmt::Display for IpSet<A> {
    /// Formats the set as its ranges, in ascending order, between braces:
    /// `{start..end, start..end}`. Each range uses [`IpRange`]'s
    /// [`Display`](std::fmt::Display) form. The empty set prints as `{}`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let set: IpSet<Ipv4Addr> = [
    ///     "192.168.0.0/16".parse::<IpPrefix<Ipv4Addr>>().unwrap(),
    ///     "10.0.0.0/24".parse().unwrap(),
    /// ]
    /// .into_iter()
    /// .collect();
    ///
    /// assert_eq!(
    ///     set.to_string(),
    ///     "{10.0.0.0..10.0.0.255, 192.168.0.0..192.168.255.255}"
    /// );
    /// assert_eq!(IpSet::<Ipv4Addr>::default().to_string(), "{}");
    /// ```
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("{")?;
        for (i, range) in self.ranges.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{range}")?;
        }
        f.write_str("}")
    }
}

impl<A: IpAddress> FromIterator<IpRange<A>> for IpSet<A> {
    /// Builds a normalized set from ranges in any order, through an
    /// [`IpSetBuilder`]. Invalid ranges (`start > end`) are ignored.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::range::IpRange;
    ///
    /// let set: IpSet<Ipv4Addr> = [
    ///     IpRange::new(Ipv4Addr::new(10, 0, 1, 0), Ipv4Addr::new(10, 0, 1, 255)),
    ///     IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)),
    /// ]
    /// .into_iter()
    /// .collect();
    /// assert_eq!(set.len(), 1); // adjacent, so merged
    /// ```
    fn from_iter<I: IntoIterator<Item = IpRange<A>>>(iter: I) -> Self {
        iter.into_iter().collect::<IpSetBuilder<A>>().build()
    }
}

impl<A: IpAddress> FromIterator<IpPrefix<A>> for IpSet<A> {
    /// Builds a normalized set from prefixes in any order, through an
    /// [`IpSetBuilder`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let set: IpSet<Ipv4Addr> = ["10.0.0.0/8", "192.168.0.0/16"]
    ///     .iter()
    ///     .map(|s| s.parse::<IpPrefix<Ipv4Addr>>().unwrap())
    ///     .collect();
    /// assert!(set.contains_ip(Ipv4Addr::new(10, 1, 2, 3)));
    /// assert_eq!(set.len(), 2);
    /// ```
    fn from_iter<I: IntoIterator<Item = IpPrefix<A>>>(iter: I) -> Self {
        iter.into_iter().collect::<IpSetBuilder<A>>().build()
    }
}

impl<A: IpAddress> Extend<IpRange<A>> for IpSetBuilder<A> {
    /// Adds every range from `iter`, as [`add_range`](IpSetBuilder::add_range)
    /// does. Invalid ranges (`start > end`) are ignored.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.extend([
    ///     IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9)),
    ///     IpRange::new(Ipv4Addr::new(10, 0, 0, 20), Ipv4Addr::new(10, 0, 0, 29)),
    /// ]);
    /// assert_eq!(builder.build().len(), 2);
    /// ```
    fn extend<I: IntoIterator<Item = IpRange<A>>>(&mut self, iter: I) {
        for range in iter {
            self.add_range(range);
        }
    }
}

impl<A: IpAddress> Extend<IpPrefix<A>> for IpSetBuilder<A> {
    /// Adds every prefix from `iter`, as
    /// [`add_prefix`](IpSetBuilder::add_prefix) does.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.extend(["10.0.0.0/8", "192.168.0.0/16"].map(|s| s.parse::<IpPrefix<Ipv4Addr>>().unwrap()));
    /// let set = builder.build();
    /// assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
    /// ```
    fn extend<I: IntoIterator<Item = IpPrefix<A>>>(&mut self, iter: I) {
        for prefix in iter {
            self.add_prefix(prefix);
        }
    }
}

// ── Operators ────────────────────────────────────────────────────────────────
//
// As with `std::collections::BTreeSet`, the operators take both operands by
// reference and return a new set, so neither input is consumed.

impl<A: IpAddress> std::ops::BitOr<&IpSet<A>> for &IpSet<A> {
    type Output = IpSet<A>;

    /// Returns `self ∪ rhs`, the same as [`IpSet::union`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a: IpSet<Ipv4Addr> = ["10.0.0.0/24".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// let b: IpSet<Ipv4Addr> = ["10.0.1.0/24".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// assert_eq!(&a | &b, a.union(&b));
    /// assert_eq!((&a | &b).to_string(), "{10.0.0.0..10.0.1.255}");
    /// ```
    fn bitor(self, rhs: &IpSet<A>) -> IpSet<A> {
        self.union(rhs)
    }
}

impl<A: IpAddress> std::ops::BitAnd<&IpSet<A>> for &IpSet<A> {
    type Output = IpSet<A>;

    /// Returns `self ∩ rhs`, the same as [`IpSet::intersection`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a: IpSet<Ipv4Addr> = ["10.0.0.0/8".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// let b: IpSet<Ipv4Addr> = ["10.0.0.0/24".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// assert_eq!(&a & &b, b);
    /// ```
    fn bitand(self, rhs: &IpSet<A>) -> IpSet<A> {
        self.intersection(rhs)
    }
}

impl<A: IpAddress> std::ops::Sub<&IpSet<A>> for &IpSet<A> {
    type Output = IpSet<A>;

    /// Returns `self ∖ rhs`, the same as [`IpSet::difference`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a: IpSet<Ipv4Addr> = ["10.0.0.0/24".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// let b: IpSet<Ipv4Addr> = ["10.0.0.128/25".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// assert_eq!((&a - &b).to_string(), "{10.0.0.0..10.0.0.127}");
    /// ```
    fn sub(self, rhs: &IpSet<A>) -> IpSet<A> {
        self.difference(rhs)
    }
}

impl<A: IpAddress> std::ops::BitXor<&IpSet<A>> for &IpSet<A> {
    type Output = IpSet<A>;

    /// Returns `self △ rhs`, the same as [`IpSet::symmetric_difference`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a: IpSet<Ipv4Addr> = ["10.0.0.0/24".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// let b: IpSet<Ipv4Addr> = ["10.0.0.128/25".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// assert_eq!((&a ^ &b).to_string(), "{10.0.0.0..10.0.0.127}");
    /// assert!((&a ^ &a).is_empty());
    /// ```
    fn bitxor(self, rhs: &IpSet<A>) -> IpSet<A> {
        self.symmetric_difference(rhs)
    }
}

impl<A: IpAddress> std::ops::Not for &IpSet<A> {
    type Output = IpSet<A>;

    /// Returns every address not in `self`, the same as
    /// [`IpSet::complement`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSet;
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a: IpSet<Ipv4Addr> = ["128.0.0.0/1".parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect();
    /// assert_eq!((!&a).to_string(), "{0.0.0.0..127.255.255.255}");
    /// assert_eq!(!&!&a, a);
    /// ```
    fn not(self) -> IpSet<A> {
        self.complement()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // --- Memory ---

    // cargo test ipset::tests::test_duplicate_adds_stay_bounded
    #[test]
    fn test_duplicate_adds_stay_bounded() {
        let prefix = IpPrefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).unwrap();
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        for _ in 0..100_000 {
            builder.add_prefix(prefix);
            assert!(builder.adds.ranges.len() <= MERGE_FLOOR);
        }
        let set = builder.build();
        assert_eq!(set.ranges(), &[prefix.to_range()]);
    }

    // cargo test ipset::tests::test_duplicate_removes_stay_bounded
    #[test]
    fn test_duplicate_removes_stay_bounded() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
        for _ in 0..100_000 {
            builder.remove_ip(Ipv4Addr::new(10, 0, 0, 1));
            assert!(builder.removes.ranges.len() <= MERGE_FLOOR);
        }
        let set = builder.build();
        assert!(!set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 2)));
    }

    // cargo test ipset::tests::test_collapsed_buffer_releases_its_memory
    #[test]
    fn test_collapsed_buffer_releases_its_memory() {
        // 65 535 hosts two apart grow the buffer well past the floor; one
        // covering /0 then collapses it to a single range, and the spare
        // allocation must go with it.
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        for index in 0..65_535_u32 {
            builder.add_ip(Ipv4Addr::from(index * 2));
        }
        builder.add_prefix(IpPrefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap());
        assert_eq!(builder.adds.ranges.len(), 1);
        assert!(builder.adds.ranges.capacity() <= MERGE_FLOOR);
        assert_eq!(builder.adds.merge_at, MERGE_FLOOR);
    }

    // cargo test ipset::tests::test_distinct_ranges_are_all_kept
    #[test]
    fn test_distinct_ranges_are_all_kept() {
        // Hosts two apart never merge, so all are kept, and the builder
        // holds at most twice them between merges.
        let hosts: Vec<Ipv4Addr> = (0..20_000_u32)
            .map(|index| Ipv4Addr::from(0x0A00_0000 + index * 2))
            .collect();
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        for host in &hosts {
            builder.add_ip(*host);
            let bound = (hosts.len() * 2).max(MERGE_FLOOR);
            assert!(builder.adds.ranges.len() <= bound);
            assert!(builder.adds.ranges.capacity() <= bound * 2);
        }
        let set = builder.build();
        assert_eq!(set.len(), hosts.len());
        assert!(hosts.iter().all(|host| set.contains_ip(*host)));
    }

    // cargo test ipset::tests::test_merging_never_changes_the_set
    #[test]
    fn test_merging_never_changes_the_set() {
        // A floor of 2 merges after nearly every call; usize::MAX never
        // merges until build. Removes still win, whatever the order.
        let ops = [
            (true, (10, 0, 0, 0), (10, 0, 0, 255)),
            (false, (10, 0, 0, 16), (10, 0, 0, 31)),
            (true, (10, 0, 0, 20), (10, 0, 1, 10)),
            (false, (10, 0, 0, 250), (10, 0, 1, 2)),
            (true, (10, 0, 0, 0), (10, 0, 0, 0)),
        ];
        let build = |floor| {
            let mut builder = IpSetBuilder::<Ipv4Addr>::with_merge_floor(floor);
            for (add, (a, b, c, d), (e, f, g, h)) in ops {
                let range = IpRange::new(Ipv4Addr::new(a, b, c, d), Ipv4Addr::new(e, f, g, h));
                if add {
                    builder.add_range(range)
                } else {
                    builder.remove_range(range)
                }
            }
            builder.build()
        };
        assert_eq!(build(2), build(usize::MAX));
    }

    // --- Construction ---

    // cargo test ipset::tests::test_v4_ipset_default_construction
    #[test]
    fn test_v4_ipset_default_construction() {
        let builder = IpSetBuilder::<Ipv4Addr>::default();
        let ipset = builder.build();
        assert!(ipset.is_empty());
    }

    // cargo test ipset::tests::test_v6_ipset_default_construction
    #[test]
    fn test_v6_ipset_default_construction() {
        let builder = IpSetBuilder::<Ipv6Addr>::default();
        let ipset = builder.build();
        assert!(ipset.is_empty());
    }

    // cargo test ipset::tests::test_v4_ipset_add_range_construction
    #[test]
    fn test_v4_ipset_add_range_construction() {
        let start = Ipv4Addr::new(192, 168, 0, 0);
        let end = Ipv4Addr::new(192, 168, 255, 255);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
    }

    #[test]
    fn test_v4_ipset_multi_add_adjacent_ranges() {
        let start1 = Ipv4Addr::new(192, 168, 0, 0);
        let end1 = Ipv4Addr::new(192, 168, 255, 255);
        let range1 = IpRange::new(start1, end1);

        let start2 = Ipv4Addr::new(192, 168, 1, 0);
        let end2 = Ipv4Addr::new(192, 168, 255, 255);
        let range2 = IpRange::new(start2, end2);

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
    }

    // cargo test ipset::tests::test_v4_ipset_multi_add_disjoint_ranges
    #[test]
    fn test_v4_ipset_multi_add_disjoint_ranges() {
        let start1 = Ipv4Addr::new(192, 168, 0, 0);
        let end1 = Ipv4Addr::new(192, 168, 255, 255);
        let range1 = IpRange::new(start1, end1);

        let start2 = Ipv4Addr::new(10, 0, 0, 0);
        let end2 = Ipv4Addr::new(10, 255, 255, 255);
        let range2 = IpRange::new(start2, end2);

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 2);
    }

    // cargo test ipset::tests::test_v6_ipset_add_range_construction
    #[test]
    fn test_v6_ipset_add_range_construction() {
        let start = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0);
        let end = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
    }

    // cargo test ipset::tests::test_v6_ipset_multi_add_adjacent_ranges
    #[test]
    fn test_v6_ipset_multi_add_adjacent_ranges() {
        let start1 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0);
        let end1 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10);
        let range1 = IpRange::new(start1, end1);

        let start2 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11);
        let end2 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20);
        let range2 = IpRange::new(start2, end2);

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20)
        );
    }

    #[test]
    fn test_v6_ipset_multi_add_disjoint_ranges() {
        let start1 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0);
        let end1 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10);
        let range1 = IpRange::new(start1, end1);

        let start2 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 12);
        let end2 = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20);
        let range2 = IpRange::new(start2, end2);

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);

        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 2);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
        assert_eq!(
            ipset.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 12)
        );
        assert_eq!(
            ipset.ranges()[1].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20)
        );
    }

    // --- Add Ip ---
    // cargo test ipset::tests::test_add_ip
    #[test]
    fn test_add_ip() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_ip(Ipv4Addr::new(192, 168, 1, 1));

        let ipset = builder.build();

        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(192, 168, 1, 1));
    }

    // cargo test ipset::tests::test_v6_add_ip
    #[test]
    fn test_v6_add_ip() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_ip(ip);
        let ipset = builder.build();
        assert!(!ipset.is_empty());
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), ip);
        assert_eq!(ipset.ranges()[0].end(), ip);
    }

    // --- Remove IP ---
    // cargo test ipset::tests::test_remove_ip
    #[test]
    fn test_remove_ip() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_ip(Ipv4Addr::new(192, 168, 1, 1));
        builder.remove_ip(Ipv4Addr::new(192, 168, 1, 1));
        let ipset = builder.build();

        assert!(ipset.is_empty());
        assert_eq!(ipset.len(), 0);
    }

    // cargo test ipset::tests::test_v6_remove_ip
    #[test]
    fn test_v6_remove_ip() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_ip(ip);
        builder.remove_ip(ip);
        let ipset = builder.build();
        assert!(ipset.is_empty());
    }

    // --- Remove IP: split and no-op ---
    // cargo test ipset::tests::test_remove_ip_splits_range
    #[test]
    fn test_remove_ip_splits_range() {
        // Remove 10.0.0.5 from [10.0.0.1..10.0.0.10] → [1..4] and [6..10]
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_ip(Ipv4Addr::new(10, 0, 0, 5));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 4));
        assert_eq!(ipset.ranges()[1].start(), Ipv4Addr::new(10, 0, 0, 6));
        assert_eq!(ipset.ranges()[1].end(), Ipv4Addr::new(10, 0, 0, 10));
    }

    // cargo test ipset::tests::test_v6_remove_ip_splits_range
    #[test]
    fn test_v6_remove_ip_splits_range() {
        // Remove ::5 from [::1..::10] → [::1..::4] and [::6..::10]
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 4)
        );
        assert_eq!(
            ipset.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 6)
        );
        assert_eq!(
            ipset.ranges()[1].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
    }

    // cargo test ipset::tests::test_remove_ip_not_in_set
    #[test]
    fn test_remove_ip_not_in_set() {
        // Removing an IP that isn't in the set is a no-op
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_ip(Ipv4Addr::new(10, 0, 0, 20));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
    }

    // cargo test ipset::tests::test_v6_remove_ip_not_in_set
    #[test]
    fn test_v6_remove_ip_not_in_set() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
    }

    // --- Add IP: merging ---
    // cargo test ipset::tests::test_add_ip_merges_adjacent
    #[test]
    fn test_add_ip_merges_adjacent() {
        // 10.0.0.11 is adjacent to [10.0.0.1..10.0.0.10] — should merge
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.add_ip(Ipv4Addr::new(10, 0, 0, 11));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 11));
    }

    // cargo test ipset::tests::test_v6_add_ip_merges_adjacent
    #[test]
    fn test_v6_add_ip_merges_adjacent() {
        // ::b is adjacent to [::1..::a] — should merge
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11)
        );
    }

    // Note on remove operations: removing from the middle of a stored range requires splitting it into up to two pieces.
    // Five cases arise per stored range: no overlap (keep), fully covered (drop), clips left end (trim start),
    // clips right end (trim end), removal in the middle (split into two).

    // cargo test ipset::tests::test_remove_range_invalid_is_noop
    #[test]
    fn test_remove_range_invalid_is_noop() {
        // An invalid range (start > end) is silently ignored — stored ranges unchanged
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 1), // start > end — invalid
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 10));
    }

    // cargo test ipset::tests::test_v6_remove_range_invalid_is_noop
    #[test]
    fn test_v6_remove_range_invalid_is_noop() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), // invalid
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
    }

    // --- Remove Range ---
    // cargo test ipset::tests::test_remove_range
    #[test]
    fn test_remove_range() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        let ipset = builder.build();

        assert!(ipset.is_empty());
        assert_eq!(ipset.len(), 0);
    }

    // cargo test ipset::tests::test_remove_range_no_overlap
    #[test]
    fn test_remove_range_no_overlap() {
        // Removing a range that doesn't touch stored ranges is a no-op
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 20),
            Ipv4Addr::new(10, 0, 0, 30),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 10));
    }

    // cargo test ipset::tests::test_remove_range_clips_left_of_stored
    #[test]
    fn test_remove_range_clips_left_of_stored() {
        // Remove [1..5] from stored [1..10] → right piece [6..10] survives
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 5),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 6));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 10));
    }

    // cargo test ipset::tests::test_remove_range_clips_right_of_stored
    #[test]
    fn test_remove_range_clips_right_of_stored() {
        // Remove [6..10] from stored [1..10] → left piece [1..5] survives
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 6),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 5));
    }

    // cargo test ipset::tests::test_remove_range_middle_split
    #[test]
    fn test_remove_range_middle_split() {
        // Remove [4..7] from stored [1..10] → two pieces: [1..3] and [8..10]
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 4),
            Ipv4Addr::new(10, 0, 0, 7),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 3));
        assert_eq!(ipset.ranges()[1].start(), Ipv4Addr::new(10, 0, 0, 8));
        assert_eq!(ipset.ranges()[1].end(), Ipv4Addr::new(10, 0, 0, 10));
    }

    // cargo test ipset::tests::test_v6_remove_range
    #[test]
    fn test_v6_remove_range() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        assert!(builder.build().is_empty());
    }

    // cargo test ipset::tests::test_v6_remove_range_no_overlap
    #[test]
    fn test_v6_remove_range_no_overlap() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
    }

    // cargo test ipset::tests::test_v6_remove_range_clips_left_of_stored
    #[test]
    fn test_v6_remove_range_clips_left_of_stored() {
        // Remove [::1..::5] from [::1..::10] → right piece [::6..::10] survives
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 6)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
    }

    // cargo test ipset::tests::test_v6_remove_range_clips_right_of_stored
    #[test]
    fn test_v6_remove_range_clips_right_of_stored() {
        // Remove [::6..::10] from [::1..::10] → left piece [::1..::5] survives
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 6),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5)
        );
    }

    // cargo test ipset::tests::test_v6_remove_range_middle_split
    #[test]
    fn test_v6_remove_range_middle_split() {
        // Remove [::4..::7] from [::1..::10] → [::1..::3] and [::8..::10]
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 4),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 7),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 3)
        );
        assert_eq!(
            ipset.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 8)
        );
        assert_eq!(
            ipset.ranges()[1].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
    }

    // --- Remove Prefix
    // cargo test ipset::tests::test_remove_prefix
    #[test]
    fn test_remove_prefix() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
        builder.remove_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
        let ipset = builder.build();

        assert!(ipset.is_empty());
        assert_eq!(ipset.len(), 0);
    }

    // cargo test ipset::tests::test_v6_remove_prefix
    #[test]
    fn test_v6_remove_prefix() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder
            .add_prefix(IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap());
        builder.remove_prefix(
            IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        );
        assert!(builder.build().is_empty());
    }

    // --- Builder: edge cases ---

    // cargo test ipset::tests::test_v4_builder_empty
    #[test]
    fn test_v4_builder_empty() {
        let ipset = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(ipset.is_empty());
        assert_eq!(ipset.len(), 0);
    }

    // cargo test ipset::tests::test_v6_builder_empty
    #[test]
    fn test_v6_builder_empty() {
        let ipset = IpSetBuilder::<Ipv6Addr>::new().build();
        assert!(ipset.is_empty());
        assert_eq!(ipset.len(), 0);
    }

    // cargo test ipset::tests::test_v4_builder_invalid_range_ignored
    #[test]
    fn test_v4_builder_invalid_range_ignored() {
        // start > end — builder silently drops it; set stays empty
        let invalid = IpRange::new(Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 0));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(invalid);
        assert!(builder.build().is_empty());
    }

    // cargo test ipset::tests::test_v6_builder_invalid_range_ignored
    #[test]
    fn test_v6_builder_invalid_range_ignored() {
        let invalid = IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(invalid);
        assert!(builder.build().is_empty());
    }

    // cargo test ipset::tests::test_v4_builder_add_prefix
    #[test]
    fn test_v4_builder_add_prefix() {
        // 10.0.0.0/8 → range 10.0.0.0..10.255.255.255
        let prefix = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(prefix);
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v6_builder_add_prefix
    #[test]
    fn test_v6_builder_add_prefix() {
        // 1::/120 → range 1::0..1::ff
        let prefix = IpPrefix::new(Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 0), 120).unwrap();
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_prefix(prefix);
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 255)
        );
    }

    // cargo test ipset::tests::test_v6_builder_overlapping_ranges_merged
    #[test]
    fn test_v6_builder_overlapping_ranges_merged() {
        // Two overlapping v6 ranges collapse into one
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30)
        );
    }

    // cargo test ipset::tests::test_v4_builder_overlapping_ranges_merged
    #[test]
    fn test_v4_builder_overlapping_ranges_merged() {
        // [0..10] and [5..20] overlap — should collapse to [0..20]
        let range1 = IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 10));
        let range2 = IpRange::new(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 20));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);
        let ipset = builder.build();
        assert_eq!(ipset.len(), 1);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 20));
    }

    // cargo test ipset::tests::test_v6_builder_three_ranges_partial_merge
    #[test]
    fn test_v6_builder_three_ranges_partial_merge() {
        // Three ranges: first two merge, third stays separate
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        ));
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(
            ipset.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            ipset.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20)
        );
        assert_eq!(
            ipset.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50)
        );
        assert_eq!(
            ipset.ranges()[1].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60)
        );
    }

    // cargo test ipset::tests::test_v4_builder_three_ranges_partial_merge
    #[test]
    fn test_v4_builder_three_ranges_partial_merge() {
        // [1..5] and [3..8] overlap → merged to [1..8]; [20..30] stays separate
        let range1 = IpRange::new(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 5));
        let range2 = IpRange::new(Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 8));
        let range3 = IpRange::new(Ipv4Addr::new(10, 0, 0, 20), Ipv4Addr::new(10, 0, 0, 30));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range1);
        builder.add_range(range2);
        builder.add_range(range3);
        let ipset = builder.build();
        assert_eq!(ipset.len(), 2);
        assert_eq!(ipset.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(ipset.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 8));
        assert_eq!(ipset.ranges()[1].start(), Ipv4Addr::new(10, 0, 0, 20));
        assert_eq!(ipset.ranges()[1].end(), Ipv4Addr::new(10, 0, 0, 30));
    }

    // --- Contains IP: boundary and gap ---

    // cargo test ipset::tests::test_v6_contains_ip_start_boundary
    #[test]
    fn test_v6_contains_ip_start_boundary() {
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        let set = b.build();
        assert!(set.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10))); // start inclusive
        assert!(!set.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9))); // just before
    }

    // cargo test ipset::tests::test_v6_contains_ip_end_boundary
    #[test]
    fn test_v6_contains_ip_end_boundary() {
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        let set = b.build();
        assert!(set.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20))); // end inclusive
        assert!(!set.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 21))); // just after
    }

    // cargo test ipset::tests::test_v6_contains_ip_empty_set
    #[test]
    fn test_v6_contains_ip_empty_set() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        assert!(!empty.contains_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    }

    // cargo test ipset::tests::test_v4_contains_ip_start_boundary
    #[test]
    fn test_v4_contains_ip_start_boundary() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let ipset = builder.build();
        assert!(ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 1))); // inclusive
        assert!(!ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 0))); // just before
    }

    // cargo test ipset::tests::test_v4_contains_ip_end_boundary
    #[test]
    fn test_v4_contains_ip_end_boundary() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let ipset = builder.build();
        assert!(ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 10))); // inclusive
        assert!(!ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 11))); // just after
    }

    // cargo test ipset::tests::test_v4_contains_ip_in_gap
    #[test]
    fn test_v4_contains_ip_in_gap() {
        // Two ranges with a gap at .6..=.9
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 5),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 20),
        ));
        let ipset = builder.build();
        assert!(!ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 7))); // in the gap
        assert!(ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 5))); // last of first range
        assert!(ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 10))); // first of second range
    }

    // cargo test ipset::tests::test_v6_contains_ip_in_gap
    #[test]
    fn test_v6_contains_ip_in_gap() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        let ipset = builder.build();
        assert!(!ipset.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 7)));
    }

    // cargo test ipset::tests::test_v4_contains_ip_empty_set
    #[test]
    fn test_v4_contains_ip_empty_set() {
        let ipset = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(!ipset.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
    }

    // --- Contains Range ---

    // cargo test ipset::tests::test_v4_contains_range_fully_contained
    #[test]
    fn test_v4_contains_range_fully_contained() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 100),
        ));
        let ipset = builder.build();
        let query = IpRange::new(Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 50));
        assert!(ipset.contains_range(query));
    }

    // cargo test ipset::tests::test_v6_contains_range_exact_match
    #[test]
    fn test_v6_contains_range_exact_match() {
        let range = IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(range);
        let set = b.build();
        assert!(set.contains_range(range));
    }

    // cargo test ipset::tests::test_v6_contains_range_exceeds_stored
    #[test]
    fn test_v6_contains_range_exceeds_stored() {
        // Asked range is wider than any stored range
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        let set = b.build();
        let wide = IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 25),
        );
        assert!(!set.contains_range(wide));
    }

    // cargo test ipset::tests::test_v6_contains_range_invalid_input
    #[test]
    fn test_v6_contains_range_invalid_input() {
        // Invalid range (start > end) is never contained
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let set = b.build();
        let bad = IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 3),
        );
        assert!(!set.contains_range(bad));
    }

    // cargo test ipset::tests::test_v4_contains_range_exact_match
    #[test]
    fn test_v4_contains_range_exact_match() {
        // A range identical to a stored range is contained
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 100),
        ));
        let ipset = builder.build();
        let query = IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 100));
        assert!(ipset.contains_range(query));
    }

    // cargo test ipset::tests::test_v4_contains_range_spans_gap
    #[test]
    fn test_v4_contains_range_spans_gap() {
        // Query crosses the gap between two stored ranges — not fully contained
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 20),
            Ipv4Addr::new(10, 0, 0, 30),
        ));
        let ipset = builder.build();
        let query = IpRange::new(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 25));
        assert!(!ipset.contains_range(query));
    }

    // cargo test ipset::tests::test_v4_contains_prefix_basic
    #[test]
    fn test_v4_contains_prefix_basic() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
        let set = builder.build();

        let p = |a, m| IpPrefix::new(a, m).unwrap();
        // Equal, narrower, and host-bit-carrying prefixes are contained.
        assert!(set.contains_prefix(p(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(set.contains_prefix(p(Ipv4Addr::new(10, 1, 0, 0), 16)));
        assert!(set.contains_prefix(p(Ipv4Addr::new(10, 1, 2, 3), 24)));
        assert!(set.contains_prefix(p(Ipv4Addr::new(10, 255, 255, 255), 32)));
        // Wider, partially overlapping, and disjoint prefixes are not.
        assert!(!set.contains_prefix(p(Ipv4Addr::new(10, 0, 0, 0), 7)));
        assert!(!set.contains_prefix(p(Ipv4Addr::new(0, 0, 0, 0), 0)));
        assert!(!set.contains_prefix(p(Ipv4Addr::new(11, 0, 0, 0), 8)));
    }

    // cargo test ipset::tests::test_v4_contains_prefix_spans_gap
    #[test]
    fn test_v4_contains_prefix_spans_gap() {
        // Two /25s with a hole between them; the covering /24 is not contained.
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 26).unwrap());
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 128), 26).unwrap());
        let set = builder.build();
        assert!(!set.contains_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap()));
        assert!(set.contains_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 26).unwrap()));
    }

    // cargo test ipset::tests::test_v4_contains_prefix_empty_set
    #[test]
    fn test_v4_contains_prefix_empty_set() {
        let set = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(!set.contains_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()));
    }

    // cargo test ipset::tests::test_v6_contains_prefix_basic
    #[test]
    fn test_v6_contains_prefix_basic() {
        let base: Ipv6Addr = "2001:db8::".parse().unwrap();
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_prefix(IpPrefix::new(base, 32).unwrap());
        let set = builder.build();

        let inside: Ipv6Addr = "2001:db8:abcd::1".parse().unwrap();
        assert!(set.contains_prefix(IpPrefix::new(inside, 48).unwrap()));
        assert!(set.contains_prefix(IpPrefix::new(inside, 128).unwrap()));
        assert!(!set.contains_prefix(IpPrefix::new(base, 16).unwrap()));
        assert!(!set.contains_prefix(IpPrefix::new("2001:db9::".parse().unwrap(), 32).unwrap()));
        // /0 over a set that is not the whole space
        assert!(!set.contains_prefix(IpPrefix::new(Ipv6Addr::UNSPECIFIED, 0).unwrap()));
    }

    // cargo test ipset::tests::test_contains_prefix_matches_masked_range_form
    #[test]
    fn test_contains_prefix_matches_masked_range_form() {
        // Host bits must not matter:
        // contains_prefix(p) == contains_range(p.masked().to_range()).
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
        builder.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap());
        let set = builder.build();
        for ip in [
            Ipv4Addr::new(10, 9, 8, 7),
            Ipv4Addr::new(192, 168, 200, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            for mask in 0..=32u8 {
                let p = IpPrefix::new(ip, mask).unwrap();
                assert_eq!(
                    set.contains_prefix(p),
                    set.contains_range(p.masked().to_range()),
                    "{p}"
                );
            }
        }
    }

    // cargo test ipset::tests::test_v4_contains_range_exceeds_stored
    #[test]
    fn test_v4_contains_range_exceeds_stored() {
        // Query is larger than any stored range — not contained
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 20),
        ));
        let ipset = builder.build();
        let query = IpRange::new(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 25));
        assert!(!ipset.contains_range(query));
    }

    // cargo test ipset::tests::test_v4_contains_range_invalid_input
    #[test]
    fn test_v4_contains_range_invalid_input() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 100),
        ));
        let ipset = builder.build();
        let invalid = IpRange::new(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 10));
        assert!(!ipset.contains_range(invalid));
    }

    // cargo test ipset::tests::test_v6_contains_range_fully_contained
    #[test]
    fn test_v6_contains_range_fully_contained() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 100),
        ));
        let ipset = builder.build();
        let query = IpRange::new(
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 50),
        );
        assert!(ipset.contains_range(query));
    }

    // cargo test ipset::tests::test_v6_contains_range_spans_gap
    #[test]
    fn test_v6_contains_range_spans_gap() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let ipset = builder.build();
        let query = IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 25),
        );
        assert!(!ipset.contains_range(query));
    }

    // --- Overlaps IP Set ---

    // cargo test ipset::tests::test_v4_overlaps_ip_set_overlap
    #[test]
    fn test_v4_overlaps_ip_set_overlap() {
        let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
        b1.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 20),
        ));
        let set1 = b1.build();

        let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
        b2.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 30),
        ));
        let set2 = b2.build();

        assert!(set1.overlaps_ip_set(&set2));
        assert!(set2.overlaps_ip_set(&set1)); // symmetric
    }

    // cargo test ipset::tests::test_v4_overlaps_ip_set_disjoint
    #[test]
    fn test_v4_overlaps_ip_set_disjoint() {
        let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
        b1.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let set1 = b1.build();

        let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
        b2.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 20),
            Ipv4Addr::new(10, 0, 0, 30),
        ));
        let set2 = b2.build();

        assert!(!set1.overlaps_ip_set(&set2));
        assert!(!set2.overlaps_ip_set(&set1)); // symmetric
    }

    // cargo test ipset::tests::test_v4_overlaps_ip_set_empty
    #[test]
    fn test_v4_overlaps_ip_set_empty() {
        let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
        b1.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let populated = b1.build();
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();

        assert!(!populated.overlaps_ip_set(&empty));
        assert!(!empty.overlaps_ip_set(&populated));
        assert!(!empty.overlaps_ip_set(&empty));
    }

    // cargo test ipset::tests::test_v6_overlaps_ip_set_single_address_touch
    #[test]
    fn test_v6_overlaps_ip_set_single_address_touch() {
        // Sets that share exactly one address
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert!(a.overlaps_ip_set(&b));
        assert!(b.overlaps_ip_set(&a));
    }

    // cargo test ipset::tests::test_v6_overlaps_ip_set_subset
    #[test]
    fn test_v6_overlaps_ip_set_subset() {
        // One set fully contained in the other still overlaps
        let outer = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100),
        );
        let inner = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert!(outer.overlaps_ip_set(&inner));
        assert!(inner.overlaps_ip_set(&outer));
    }

    // cargo test ipset::tests::test_v4_overlaps_ip_set_single_address_touch
    #[test]
    fn test_v4_overlaps_ip_set_single_address_touch() {
        // The sets share exactly one address (10.0.0.10) — that counts as overlap
        let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
        b1.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        let set1 = b1.build();

        let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
        b2.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 20),
        ));
        let set2 = b2.build();

        assert!(set1.overlaps_ip_set(&set2));
    }

    // cargo test ipset::tests::test_v4_overlaps_ip_set_subset
    #[test]
    fn test_v4_overlaps_ip_set_subset() {
        // One set fully inside the other — still overlaps
        let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
        b1.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 100),
        ));
        let outer = b1.build();

        let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
        b2.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 40),
            Ipv4Addr::new(10, 0, 0, 60),
        ));
        let inner = b2.build();

        assert!(outer.overlaps_ip_set(&inner));
        assert!(inner.overlaps_ip_set(&outer)); // symmetric
    }

    // cargo test ipset::tests::test_v6_overlaps_ip_set_overlap
    #[test]
    fn test_v6_overlaps_ip_set_overlap() {
        let mut b1 = IpSetBuilder::<Ipv6Addr>::new();
        b1.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        let set1 = b1.build();

        let mut b2 = IpSetBuilder::<Ipv6Addr>::new();
        b2.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let set2 = b2.build();

        assert!(set1.overlaps_ip_set(&set2));
        assert!(set2.overlaps_ip_set(&set1)); // symmetric
    }

    // cargo test ipset::tests::test_v6_overlaps_ip_set_disjoint
    #[test]
    fn test_v6_overlaps_ip_set_disjoint() {
        let mut b1 = IpSetBuilder::<Ipv6Addr>::new();
        b1.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let set1 = b1.build();

        let mut b2 = IpSetBuilder::<Ipv6Addr>::new();
        b2.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let set2 = b2.build();

        assert!(!set1.overlaps_ip_set(&set2));
        assert!(!set2.overlaps_ip_set(&set1)); // symmetric
    }

    // cargo test ipset::tests::test_v6_overlaps_ip_set_empty
    #[test]
    fn test_v6_overlaps_ip_set_empty() {
        let mut b1 = IpSetBuilder::<Ipv6Addr>::new();
        b1.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let populated = b1.build();
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();

        assert!(!populated.overlaps_ip_set(&empty));
        assert!(!empty.overlaps_ip_set(&populated));
    }

    // --- Prefixes ---

    // cargo test ipset::tests::test_v4_ipset_prefixes_single_range
    #[test]
    fn test_v4_ipset_prefixes_single_range() {
        // An aligned range produces exactly one CIDR prefix
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        let ipset = builder.build();
        let prefixes = ipset.prefixes();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].ip(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(prefixes[0].mask(), 24);
    }

    // cargo test ipset::tests::test_v6_ipset_prefixes_single_range
    #[test]
    fn test_v6_ipset_prefixes_single_range() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 255),
        ));
        let ipset = builder.build();
        let prefixes = ipset.prefixes();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].ip(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(prefixes[0].mask(), 120);
    }

    // cargo test ipset::tests::test_v4_ipset_prefixes_multiple_ranges
    #[test]
    fn test_v4_ipset_prefixes_multiple_ranges() {
        // Two disjoint ranges — prefixes from each are concatenated in order
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        let ipset = builder.build();
        let prefixes = ipset.prefixes();
        assert_eq!(prefixes.len(), 2);
        assert_eq!(prefixes[0].ip(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(prefixes[0].mask(), 24);
        assert_eq!(prefixes[1].ip(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(prefixes[1].mask(), 24);
    }

    // cargo test ipset::tests::test_v6_ipset_prefixes_multiple_ranges
    #[test]
    fn test_v6_ipset_prefixes_multiple_ranges() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 255),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(2001, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(2001, 0, 0, 0, 0, 0, 0, 255),
        ));
        let ipset = builder.build();
        let prefixes = ipset.prefixes();
        assert_eq!(prefixes.len(), 2);
        assert_eq!(prefixes[0].ip(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(prefixes[0].mask(), 120);
        assert_eq!(prefixes[1].ip(), Ipv6Addr::new(2001, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(prefixes[1].mask(), 120);
    }

    // cargo test ipset::tests::test_v4_ipset_prefixes_empty_set
    #[test]
    fn test_v4_ipset_prefixes_empty_set() {
        let ipset = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(ipset.prefixes().is_empty());
    }

    // cargo test ipset::tests::test_v6_ipset_prefixes_empty_set
    #[test]
    fn test_v6_ipset_prefixes_empty_set() {
        let ipset = IpSetBuilder::<Ipv6Addr>::new().build();
        assert!(ipset.prefixes().is_empty());
    }

    // --- Contains ---

    // cargo test ipset::tests::test_v4_ipset_contains_ip
    #[test]
    fn test_v4_ipset_contains_ip() {
        let start = Ipv4Addr::new(192, 168, 0, 0);
        let end = Ipv4Addr::new(192, 168, 255, 255);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(ipset.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
    }

    // cargo test ipset::tests::test_v6_ipset_contains_ip
    #[test]
    fn test_v6_ipset_contains_ip() {
        let start = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0);
        let end = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(ipset.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)));
    }

    // cargo test ipset::tests::test_v4_ipset_not_contains_ip
    #[test]
    fn test_v4_ipset_not_contains_ip() {
        let start = Ipv4Addr::new(192, 168, 0, 0);
        let end = Ipv4Addr::new(192, 168, 255, 255);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(!ipset.contains_ip(Ipv4Addr::new(192, 169, 0, 0)));
    }

    // cargo test ipset::tests::test_v6_ipset_not_contains_ip
    #[test]
    fn test_v6_ipset_not_contains_ip() {
        let start = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0);
        let end = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10);
        let range = IpRange::new(start, end);

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range);

        let ipset = builder.build();
        assert!(!ipset.contains_ip(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11)));
    }

    // --- Union ---

    fn make_v4_set(start: Ipv4Addr, end: Ipv4Addr) -> super::IpSet<Ipv4Addr> {
        let mut b = IpSetBuilder::new();
        b.add_range(IpRange::new(start, end));
        b.build()
    }

    fn make_v6_set(start: Ipv6Addr, end: Ipv6Addr) -> super::IpSet<Ipv6Addr> {
        let mut b = IpSetBuilder::new();
        b.add_range(IpRange::new(start, end));
        b.build()
    }

    // cargo test ipset::tests::test_v4_union_disjoint
    #[test]
    fn test_v4_union_disjoint() {
        // Two completely separate ranges — result contains both, no merging
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        let u = a.union(&b);
        assert_eq!(u.len(), 2);
        assert!(u.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(u.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!u.contains_ip(Ipv4Addr::new(172, 16, 0, 1)));
    }

    // cargo test ipset::tests::test_v4_union_overlapping
    #[test]
    fn test_v4_union_overlapping() {
        // Overlapping ranges — merged into one
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 10));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 20));
        let u = a.union(&b);
        assert_eq!(u.len(), 1);
        assert_eq!(u.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(u.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 20));
    }

    // cargo test ipset::tests::test_v4_union_adjacent
    #[test]
    fn test_v4_union_adjacent() {
        // Adjacent ranges (no gap) — merged into one
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 127));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 128), Ipv4Addr::new(10, 0, 0, 255));
        let u = a.union(&b);
        assert_eq!(u.len(), 1);
        assert_eq!(u.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(u.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_union_subset
    #[test]
    fn test_v4_union_subset() {
        // b is entirely inside a — result equals a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        let u = a.union(&b);
        assert_eq!(u.len(), 1);
        assert_eq!(u.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(u.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_union_with_empty
    #[test]
    fn test_v4_union_with_empty() {
        // Union with empty set — result equals the non-empty set
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        assert_eq!(a.union(&empty), a);
        assert_eq!(empty.union(&a), a);
    }

    // cargo test ipset::tests::test_v4_union_both_empty
    #[test]
    fn test_v4_union_both_empty() {
        let a = IpSetBuilder::<Ipv4Addr>::new().build();
        let b = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(a.union(&b).is_empty());
    }

    // cargo test ipset::tests::test_v4_union_symmetric
    #[test]
    fn test_v4_union_symmetric() {
        // a ∪ b == b ∪ a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        assert_eq!(a.union(&b), b.union(&a));
    }

    // cargo test ipset::tests::test_v6_union_adjacent
    #[test]
    fn test_v6_union_adjacent() {
        // Adjacent ranges collapse into one after union
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let u = a.union(&b);
        assert_eq!(u.len(), 1);
        assert_eq!(u.ranges()[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(u.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20));
    }

    // cargo test ipset::tests::test_v6_union_subset
    #[test]
    fn test_v6_union_subset() {
        // One set fully inside the other — union equals the larger
        let outer = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100),
        );
        let inner = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert_eq!(outer.union(&inner), outer);
    }

    // cargo test ipset::tests::test_v6_union_with_empty
    #[test]
    fn test_v6_union_with_empty() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        assert_eq!(a.union(&empty), a);
        assert_eq!(empty.union(&a), a);
    }

    // cargo test ipset::tests::test_v6_union_both_empty
    #[test]
    fn test_v6_union_both_empty() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        assert!(empty.union(&empty).is_empty());
    }

    // cargo test ipset::tests::test_v6_union_symmetric
    #[test]
    fn test_v6_union_symmetric() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert_eq!(a.union(&b), b.union(&a));
    }

    // cargo test ipset::tests::test_v6_union_disjoint
    #[test]
    fn test_v6_union_disjoint() {
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0xff),
        );
        let u = a.union(&b);
        assert_eq!(u.len(), 2);
        assert!(u.contains_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        assert!(u.contains_ip(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1)));
    }

    // cargo test ipset::tests::test_v6_union_overlapping
    #[test]
    fn test_v6_union_overlapping() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let u = a.union(&b);
        assert_eq!(u.len(), 1);
        assert_eq!(u.ranges()[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(u.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20));
    }

    // --- Difference ---

    // cargo test ipset::tests::test_v4_difference_clips_left
    #[test]
    fn test_v4_difference_clips_left() {
        // Remove the first half of a range — right piece survives
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 100));
        let d = a.difference(&b);
        assert_eq!(d.len(), 1);
        assert_eq!(d.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 101));
        assert_eq!(d.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_difference_clips_right
    #[test]
    fn test_v4_difference_clips_right() {
        // Remove the last portion of a range — left piece survives
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 0, 255));
        let d = a.difference(&b);
        assert_eq!(d.len(), 1);
        assert_eq!(d.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(d.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 99));
    }

    // cargo test ipset::tests::test_v4_difference_punches_hole
    #[test]
    fn test_v4_difference_punches_hole() {
        // Remove from the middle — range splits into two
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        let d = a.difference(&b);
        assert_eq!(d.len(), 2);
        assert_eq!(d.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(d.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 49));
        assert_eq!(d.ranges()[1].start(), Ipv4Addr::new(10, 0, 0, 101));
        assert_eq!(d.ranges()[1].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_difference_disjoint
    #[test]
    fn test_v4_difference_disjoint() {
        // b doesn't overlap a — result equals a unchanged
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        let d = a.difference(&b);
        assert_eq!(d, a);
    }

    // cargo test ipset::tests::test_v4_difference_equal
    #[test]
    fn test_v4_difference_equal() {
        // a minus itself is empty
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(a.difference(&a).is_empty());
    }

    // cargo test ipset::tests::test_v4_difference_fully_covered
    #[test]
    fn test_v4_difference_fully_covered() {
        // b entirely contains a — result is empty
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(a.difference(&b).is_empty());
    }

    // cargo test ipset::tests::test_v4_difference_with_empty
    #[test]
    fn test_v4_difference_with_empty() {
        // a minus empty is a; empty minus a is empty
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        assert_eq!(a.difference(&empty), a);
        assert!(empty.difference(&a).is_empty());
    }

    // cargo test ipset::tests::test_v4_difference_not_symmetric
    #[test]
    fn test_v4_difference_not_symmetric() {
        // a ∖ b ≠ b ∖ a in general
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 1, 255));
        assert_ne!(a.difference(&b), b.difference(&a));
    }

    // cargo test ipset::tests::test_v4_difference_multi_range
    #[test]
    fn test_v4_difference_multi_range() {
        // a has two disjoint ranges; b overlaps only the first
        let mut ba = IpSetBuilder::<Ipv4Addr>::new();
        ba.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        ba.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        let a = ba.build();
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let d = a.difference(&b);
        // Only the 192.168.1.0/24 range survives
        assert_eq!(d.len(), 1);
        assert_eq!(d.ranges()[0].start(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(d.ranges()[0].end(), Ipv4Addr::new(192, 168, 1, 255));
    }

    // cargo test ipset::tests::test_v6_difference_clips_left
    #[test]
    fn test_v6_difference_clips_left() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let d = a.difference(&b);
        assert_eq!(d.len(), 1);
        assert_eq!(
            d.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11)
        );
        assert_eq!(d.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20));
    }

    // cargo test ipset::tests::test_v6_difference_clips_right
    #[test]
    fn test_v6_difference_clips_right() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let d = a.difference(&b);
        assert_eq!(d.len(), 1);
        assert_eq!(d.ranges()[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(d.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9));
    }

    // cargo test ipset::tests::test_v6_difference_equal
    #[test]
    fn test_v6_difference_equal() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert!(a.difference(&a).is_empty());
    }

    // cargo test ipset::tests::test_v6_difference_fully_covered
    #[test]
    fn test_v6_difference_fully_covered() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 15),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert!(a.difference(&b).is_empty());
    }

    // cargo test ipset::tests::test_v6_difference_with_empty
    #[test]
    fn test_v6_difference_with_empty() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        assert_eq!(a.difference(&empty), a);
        assert!(empty.difference(&a).is_empty());
    }

    // cargo test ipset::tests::test_v6_difference_not_symmetric
    #[test]
    fn test_v6_difference_not_symmetric() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        );
        assert_ne!(a.difference(&b), b.difference(&a));
    }

    // cargo test ipset::tests::test_v6_difference_multi_range
    #[test]
    fn test_v6_difference_multi_range() {
        // b punches two holes in a
        let mut ba = IpSetBuilder::<Ipv6Addr>::new();
        ba.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100),
        ));
        let a = ba.build();

        let mut bb = IpSetBuilder::<Ipv6Addr>::new();
        bb.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        bb.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        ));
        let b = bb.build();

        let d = a.difference(&b);
        assert_eq!(d.len(), 3);
        assert_eq!(d.ranges()[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(d.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9));
        assert_eq!(
            d.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 21)
        );
        assert_eq!(d.ranges()[1].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 49));
        assert_eq!(
            d.ranges()[2].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 61)
        );
        assert_eq!(d.ranges()[2].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100));
    }

    // cargo test ipset::tests::test_v6_difference_punches_hole
    #[test]
    fn test_v6_difference_punches_hole() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 255),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100),
        );
        let d = a.difference(&b);
        assert_eq!(d.len(), 2);
        assert_eq!(d.ranges()[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(d.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 49));
        assert_eq!(
            d.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 101)
        );
        assert_eq!(d.ranges()[1].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v6_difference_disjoint
    #[test]
    fn test_v6_difference_disjoint() {
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0xff),
        );
        assert_eq!(a.difference(&b), a);
    }

    // --- Intersection ---

    // cargo test ipset::tests::test_v4_intersection_subset
    #[test]
    fn test_v4_intersection_subset() {
        // b ⊂ a — intersection equals b
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(a.intersection(&b), b);
    }

    // cargo test ipset::tests::test_v4_intersection_partial_overlap
    #[test]
    fn test_v4_intersection_partial_overlap() {
        // Ranges cross — only the overlapping portion is kept
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 150));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 0, 255));
        let inter = a.intersection(&b);
        assert_eq!(inter.len(), 1);
        assert_eq!(inter.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(inter.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 150));
    }

    // cargo test ipset::tests::test_v4_intersection_disjoint
    #[test]
    fn test_v4_intersection_disjoint() {
        // No shared addresses — result is empty
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        assert!(a.intersection(&b).is_empty());
    }

    // cargo test ipset::tests::test_v4_intersection_equal
    #[test]
    fn test_v4_intersection_equal() {
        // a ∩ a == a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert_eq!(a.intersection(&a), a);
    }

    // cargo test ipset::tests::test_v4_intersection_with_empty
    #[test]
    fn test_v4_intersection_with_empty() {
        // a ∩ ∅ == ∅
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        assert!(a.intersection(&empty).is_empty());
        assert!(empty.intersection(&a).is_empty());
    }

    // cargo test ipset::tests::test_v4_intersection_symmetric
    #[test]
    fn test_v4_intersection_symmetric() {
        // a ∩ b == b ∩ a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 200));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 0, 255));
        assert_eq!(a.intersection(&b), b.intersection(&a));
    }

    // cargo test ipset::tests::test_v4_intersection_multiple_ranges
    #[test]
    fn test_v4_intersection_multiple_ranges() {
        // Both sets have multiple ranges — two-pointer correctly pairs them up
        // a: [10.0.0.0..10.0.0.100] and [192.168.0.0..192.168.0.255]
        // b: [10.0.0.50..10.0.0.200] and [192.168.0.100..192.168.1.50]
        // expected: [10.0.0.50..10.0.0.100] and [192.168.0.100..192.168.0.255]
        let mut ba = IpSetBuilder::<Ipv4Addr>::new();
        ba.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 100),
        ));
        ba.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 0, 0),
            Ipv4Addr::new(192, 168, 0, 255),
        ));
        let a = ba.build();

        let mut bb = IpSetBuilder::<Ipv4Addr>::new();
        bb.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 50),
            Ipv4Addr::new(10, 0, 0, 200),
        ));
        bb.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 0, 100),
            Ipv4Addr::new(192, 168, 1, 50),
        ));
        let b = bb.build();

        let inter = a.intersection(&b);
        assert_eq!(inter.len(), 2);
        assert_eq!(inter.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 50));
        assert_eq!(inter.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(inter.ranges()[1].start(), Ipv4Addr::new(192, 168, 0, 100));
        assert_eq!(inter.ranges()[1].end(), Ipv4Addr::new(192, 168, 0, 255));
    }

    // cargo test ipset::tests::test_v4_intersection_tied_ends
    #[test]
    fn test_v4_intersection_tied_ends() {
        // Two ranges that end at exactly the same address — both pointers advance
        // a: [10.0.0.0..10.0.0.255] and [10.0.1.0..10.0.1.255]
        // b: [10.0.0.100..10.0.0.255] and [10.0.1.100..10.0.1.255]
        let mut ba = IpSetBuilder::<Ipv4Addr>::new();
        ba.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        ba.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 1, 0),
            Ipv4Addr::new(10, 0, 1, 255),
        ));
        let a = ba.build();

        let mut bb = IpSetBuilder::<Ipv4Addr>::new();
        bb.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 100),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        bb.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 1, 100),
            Ipv4Addr::new(10, 0, 1, 255),
        ));
        let b = bb.build();

        let inter = a.intersection(&b);
        assert_eq!(inter.len(), 2);
        assert_eq!(inter.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(inter.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
        assert_eq!(inter.ranges()[1].start(), Ipv4Addr::new(10, 0, 1, 100));
        assert_eq!(inter.ranges()[1].end(), Ipv4Addr::new(10, 0, 1, 255));
    }

    // cargo test ipset::tests::test_v6_intersection_partial_overlap
    #[test]
    fn test_v6_intersection_partial_overlap() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 15),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 25),
        );
        let i = a.intersection(&b);
        assert_eq!(i.len(), 1);
        assert_eq!(
            i.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
        assert_eq!(i.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 15));
    }

    // cargo test ipset::tests::test_v6_intersection_equal
    #[test]
    fn test_v6_intersection_equal() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert_eq!(a.intersection(&a), a);
    }

    // cargo test ipset::tests::test_v6_intersection_with_empty
    #[test]
    fn test_v6_intersection_with_empty() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        assert!(a.intersection(&empty).is_empty());
        assert!(empty.intersection(&a).is_empty());
    }

    // cargo test ipset::tests::test_v6_intersection_symmetric
    #[test]
    fn test_v6_intersection_symmetric() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 15),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 25),
        );
        assert_eq!(a.intersection(&b), b.intersection(&a));
    }

    // cargo test ipset::tests::test_v6_intersection_multiple_ranges
    #[test]
    fn test_v6_intersection_multiple_ranges() {
        let mut ba = IpSetBuilder::<Ipv6Addr>::new();
        ba.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        ba.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 70),
        ));
        let a = ba.build();

        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        );

        let i = a.intersection(&b);
        assert_eq!(i.len(), 2);
        assert_eq!(
            i.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
        assert_eq!(i.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20));
        assert_eq!(
            i.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50)
        );
        assert_eq!(i.ranges()[1].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60));
    }

    // cargo test ipset::tests::test_v6_intersection_tied_ends
    #[test]
    fn test_v6_intersection_tied_ends() {
        // Ranges whose start or end exactly coincide
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let i = a.intersection(&b);
        assert_eq!(i.len(), 1);
        assert_eq!(
            i.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10)
        );
        assert_eq!(i.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10));
    }

    // cargo test ipset::tests::test_v6_intersection_subset
    #[test]
    fn test_v6_intersection_subset() {
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x80),
        );
        assert_eq!(a.intersection(&b), b);
    }

    // cargo test ipset::tests::test_v6_intersection_disjoint
    #[test]
    fn test_v6_intersection_disjoint() {
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0xff),
        );
        assert!(a.intersection(&b).is_empty());
    }

    // --- Complement ---

    // cargo test ipset::tests::test_v4_complement_empty
    #[test]
    fn test_v4_complement_empty() {
        // complement(∅) == full address space
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        let c = empty.complement();
        assert_eq!(c.len(), 1);
        assert_eq!(c.ranges()[0].start(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(c.ranges()[0].end(), Ipv4Addr::new(255, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_full_space
    #[test]
    fn test_v4_complement_full_space() {
        // complement(full) == ∅
        let mut b = IpSetBuilder::<Ipv4Addr>::new();
        b.add_range(IpRange::new(
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
        ));
        let full = b.build();
        assert!(full.complement().is_empty());
    }

    // cargo test ipset::tests::test_v4_complement_middle_range
    #[test]
    fn test_v4_complement_middle_range() {
        // complement([10.0.0.0..10.0.0.255]) == [0.0.0.0..9.255.255.255, 10.0.1.0..255.255.255.255]
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let c = a.complement();
        assert_eq!(c.len(), 2);
        assert_eq!(c.ranges()[0].start(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(c.ranges()[0].end(), Ipv4Addr::new(9, 255, 255, 255));
        assert_eq!(c.ranges()[1].start(), Ipv4Addr::new(10, 0, 1, 0));
        assert_eq!(c.ranges()[1].end(), Ipv4Addr::new(255, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_starts_at_zero
    #[test]
    fn test_v4_complement_starts_at_zero() {
        // Set starts at 0 — no head gap
        let a = make_v4_set(Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let c = a.complement();
        assert_eq!(c.len(), 1);
        assert_eq!(c.ranges()[0].start(), Ipv4Addr::new(10, 0, 1, 0));
        assert_eq!(c.ranges()[0].end(), Ipv4Addr::new(255, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_ends_at_max
    #[test]
    fn test_v4_complement_ends_at_max() {
        // Set ends at 255.255.255.255 — no tail gap
        let a = make_v4_set(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        let c = a.complement();
        assert_eq!(c.len(), 1);
        assert_eq!(c.ranges()[0].start(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(c.ranges()[0].end(), Ipv4Addr::new(9, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_double
    #[test]
    fn test_v4_complement_double() {
        // complement(complement(a)) == a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert_eq!(a.complement().complement(), a);
    }

    // cargo test ipset::tests::test_v4_complement_multiple_ranges
    #[test]
    fn test_v4_complement_multiple_ranges() {
        // Two stored ranges — complement fills head, interior gap, and tail.
        // a: [10.0.0.0..10.0.0.255] and [192.168.0.0..192.168.0.255]
        // complement: [0.0.0.0..9.255.255.255], [10.0.1.0..192.167.255.255], [192.168.1.0..255.255.255.255]
        let mut ba = IpSetBuilder::<Ipv4Addr>::new();
        ba.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        ba.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 0, 0),
            Ipv4Addr::new(192, 168, 0, 255),
        ));
        let a = ba.build();

        let c = a.complement();
        assert_eq!(c.len(), 3);
        assert_eq!(c.ranges()[0].start(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(c.ranges()[0].end(), Ipv4Addr::new(9, 255, 255, 255));
        assert_eq!(c.ranges()[1].start(), Ipv4Addr::new(10, 0, 1, 0));
        assert_eq!(c.ranges()[1].end(), Ipv4Addr::new(192, 167, 255, 255));
        assert_eq!(c.ranges()[2].start(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(c.ranges()[2].end(), Ipv4Addr::new(255, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_union_is_full
    #[test]
    fn test_v4_complement_union_is_full() {
        // a ∪ complement(a) == full address space
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let c = a.complement();
        let full = a.union(&c);
        assert_eq!(full.len(), 1);
        assert_eq!(full.ranges()[0].start(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(full.ranges()[0].end(), Ipv4Addr::new(255, 255, 255, 255));
    }

    // cargo test ipset::tests::test_v4_complement_intersection_is_empty
    #[test]
    fn test_v4_complement_intersection_is_empty() {
        // a ∩ complement(a) == ∅
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(a.intersection(&a.complement()).is_empty());
    }

    // cargo test ipset::tests::test_v6_complement_full_space
    #[test]
    fn test_v6_complement_full_space() {
        // complement(full) == ∅
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::from(0u128),
            Ipv6Addr::from(u128::MAX),
        ));
        assert!(b.build().complement().is_empty());
    }

    // cargo test ipset::tests::test_v6_complement_starts_at_zero
    #[test]
    fn test_v6_complement_starts_at_zero() {
        // Set starting at :: — no head gap in complement
        let a = make_v6_set(
            Ipv6Addr::from(0u128),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0xff),
        );
        let c = a.complement();
        assert_eq!(c.len(), 1);
        // ::ff is 0xff; next address is 0x100 = ::100
        assert_eq!(
            c.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x100)
        );
        assert_eq!(c.ranges()[0].end(), Ipv6Addr::from(u128::MAX));
    }

    // cargo test ipset::tests::test_v6_complement_ends_at_max
    #[test]
    fn test_v6_complement_ends_at_max() {
        // Set ending at ffff:...:ffff — no tail gap in complement
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::from(u128::MAX),
        );
        let c = a.complement();
        assert_eq!(c.len(), 1);
        assert_eq!(c.ranges()[0].start(), Ipv6Addr::from(0u128));
        assert_eq!(
            c.ranges()[0].end(),
            Ipv6Addr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0).to_bits() - 1)
        );
    }

    // cargo test ipset::tests::test_v6_complement_multiple_ranges
    #[test]
    fn test_v6_complement_multiple_ranges() {
        // Two stored ranges — complement fills head, interior gap, and tail
        let mut ba = IpSetBuilder::<Ipv6Addr>::new();
        ba.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        ba.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        ));
        let a = ba.build();
        let c = a.complement();
        assert_eq!(c.len(), 3);
        assert_eq!(c.ranges()[0].start(), Ipv6Addr::from(0u128));
        assert_eq!(c.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9));
        assert_eq!(
            c.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 21)
        );
        assert_eq!(c.ranges()[1].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 49));
        assert_eq!(
            c.ranges()[2].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 61)
        );
        assert_eq!(c.ranges()[2].end(), Ipv6Addr::from(u128::MAX));
    }

    // cargo test ipset::tests::test_v6_complement_union_is_full
    #[test]
    fn test_v6_complement_union_is_full() {
        // a ∪ complement(a) == full IPv6 space
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let full = a.union(&a.complement());
        assert_eq!(full.len(), 1);
        assert_eq!(full.ranges()[0].start(), Ipv6Addr::from(0u128));
        assert_eq!(full.ranges()[0].end(), Ipv6Addr::from(u128::MAX));
    }

    // cargo test ipset::tests::test_v6_complement_intersection_is_empty
    #[test]
    fn test_v6_complement_intersection_is_empty() {
        // a ∩ complement(a) == ∅
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        assert!(a.intersection(&a.complement()).is_empty());
    }

    // cargo test ipset::tests::test_v6_complement_empty
    #[test]
    fn test_v6_complement_empty() {
        // complement(∅) == full IPv6 address space (single range)
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        let c = empty.complement();
        assert_eq!(c.len(), 1);
        assert_eq!(c.ranges()[0].start(), Ipv6Addr::from(0u128));
        assert_eq!(c.ranges()[0].end(), Ipv6Addr::from(u128::MAX));
    }

    // cargo test ipset::tests::test_v6_complement_double
    #[test]
    fn test_v6_complement_double() {
        // complement(complement(a)) == a for IPv6
        let a = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        assert_eq!(a.complement().complement(), a);
    }

    // cargo test ipset::tests::test_v6_complement_middle_range
    #[test]
    fn test_v6_complement_middle_range() {
        // A mid-range produces exactly two complement ranges (head + tail)
        let start = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let end = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
        let a = make_v6_set(start, end);
        let c = a.complement();
        assert_eq!(c.len(), 2);
        assert_eq!(c.ranges()[0].start(), Ipv6Addr::from(0u128));
        assert_eq!(c.ranges()[0].end(), Ipv6Addr::from(start.to_bits() - 1));
        assert_eq!(c.ranges()[1].start(), Ipv6Addr::from(end.to_bits() + 1));
        assert_eq!(c.ranges()[1].end(), Ipv6Addr::from(u128::MAX));
    }

    // --- Count ---

    // cargo test ipset::tests::test_v4_count_single_range
    #[test]
    fn test_v4_count_single_range() {
        // 10.0.0.0..10.0.0.9 is 10 addresses
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9));
        assert_eq!(a.count(), 10);
    }

    // cargo test ipset::tests::test_v4_count_empty
    #[test]
    fn test_v4_count_empty() {
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        assert_eq!(empty.count(), 0);
    }

    // cargo test ipset::tests::test_v4_count_multiple_ranges
    #[test]
    fn test_v4_count_multiple_ranges() {
        // 10 + 5 = 15
        let mut b = IpSetBuilder::<Ipv4Addr>::new();
        b.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 9),
        ));
        b.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 4),
        ));
        assert_eq!(b.build().count(), 15);
    }

    // cargo test ipset::tests::test_v4_count_single_ip
    #[test]
    fn test_v4_count_single_ip() {
        let mut b = IpSetBuilder::<Ipv4Addr>::new();
        b.add_ip(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(b.build().count(), 1);
    }

    // cargo test ipset::tests::test_v4_count_full_space
    #[test]
    fn test_v4_count_full_space() {
        let mut b = IpSetBuilder::<Ipv4Addr>::new();
        b.add_range(IpRange::new(
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 255),
        ));
        let set = b.build();
        assert_eq!(set.count(), u32::MAX as u128 + 1);
        assert_eq!(set.count_checked(), Some(u32::MAX as u128 + 1));
    }

    // cargo test ipset::tests::test_v6_count_single_range
    #[test]
    fn test_v6_count_single_range() {
        // ::0 .. ::9 is 10 addresses
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9),
        );
        assert_eq!(a.count(), 10);
    }

    // cargo test ipset::tests::test_v6_count_empty
    #[test]
    fn test_v6_count_empty() {
        assert_eq!(IpSetBuilder::<Ipv6Addr>::new().build().count(), 0);
    }

    // cargo test ipset::tests::test_v6_count_multiple_ranges
    #[test]
    fn test_v6_count_multiple_ranges() {
        // 10 + 5 = 15
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9),
        ));
        b.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 54),
        ));
        assert_eq!(b.build().count(), 15);
    }

    // cargo test ipset::tests::test_v6_count_large_range
    #[test]
    fn test_v6_count_large_range() {
        // ::0 .. ::ffff is 65536 addresses.
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::from(0u128),
            Ipv6Addr::from(0xffffu128),
        ));
        let set = b.build();
        assert_eq!(set.count(), 65536);
        assert_eq!(set.count_checked(), Some(65536));
    }

    // cargo test ipset::tests::test_v6_count_full_space
    #[test]
    fn test_v6_count_full_space() {
        // The full IPv6 space holds 2^128 addresses, which overflows u128.
        // count() saturates at u128::MAX; count_checked() returns None.
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_range(IpRange::new(
            Ipv6Addr::from(0u128),
            Ipv6Addr::from(u128::MAX),
        ));
        let set = b.build();
        assert_eq!(set.count(), u128::MAX);
        assert_eq!(set.count_checked(), None);
    }

    // cargo test ipset::tests::test_v6_count_single_ip
    #[test]
    fn test_v6_count_single_ip() {
        let mut b = IpSetBuilder::<Ipv6Addr>::new();
        b.add_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert_eq!(b.build().count(), 1);
    }

    // --- is_subset_of / is_superset_of ---

    // cargo test ipset::tests::test_v4_subset_proper
    #[test]
    fn test_v4_subset_proper() {
        // a ⊂ b
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(a.is_subset_of(&b));
        assert!(!b.is_subset_of(&a));
    }

    // cargo test ipset::tests::test_v4_superset_proper
    #[test]
    fn test_v4_superset_proper() {
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100));
        assert!(a.is_superset_of(&b));
        assert!(!b.is_superset_of(&a));
    }

    // cargo test ipset::tests::test_v4_subset_equal
    #[test]
    fn test_v4_subset_equal() {
        // a ⊆ a
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(a.is_subset_of(&a));
        assert!(a.is_superset_of(&a));
    }

    // cargo test ipset::tests::test_v4_subset_disjoint
    #[test]
    fn test_v4_subset_disjoint() {
        // Disjoint sets — neither is a subset of the other
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let b = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        assert!(!a.is_subset_of(&b));
        assert!(!b.is_subset_of(&a));
    }

    // cargo test ipset::tests::test_v4_empty_subset_of_any
    #[test]
    fn test_v4_empty_subset_of_any() {
        // ∅ ⊆ everything
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        let a = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        assert!(empty.is_subset_of(&a));
        assert!(empty.is_subset_of(&empty));
        assert!(a.is_superset_of(&empty));
    }

    // cargo test ipset::tests::test_v6_subset_proper
    #[test]
    fn test_v6_subset_proper() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
        );
        assert!(a.is_subset_of(&b));
        assert!(!b.is_subset_of(&a));
    }

    // cargo test ipset::tests::test_v6_superset_proper
    #[test]
    fn test_v6_superset_proper() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        );
        assert!(a.is_superset_of(&b));
        assert!(!b.is_superset_of(&a));
    }

    // cargo test ipset::tests::test_v6_subset_equal
    #[test]
    fn test_v6_subset_equal() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
        );
        assert!(a.is_subset_of(&a));
        assert!(a.is_superset_of(&a));
    }

    // cargo test ipset::tests::test_v6_subset_disjoint
    #[test]
    fn test_v6_subset_disjoint() {
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let b = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        );
        assert!(!a.is_subset_of(&b));
        assert!(!b.is_subset_of(&a));
    }

    // cargo test ipset::tests::test_v6_empty_subset_of_any
    #[test]
    fn test_v6_empty_subset_of_any() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        let a = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
        );
        assert!(empty.is_subset_of(&a));
        assert!(empty.is_subset_of(&empty));
        assert!(a.is_superset_of(&empty));
    }

    // --- FromIterator ---

    // cargo test ipset::tests::test_v4_from_iter_ranges
    #[test]
    fn test_v4_from_iter_ranges() {
        let ranges = vec![
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)),
            IpRange::new(
                Ipv4Addr::new(192, 168, 1, 0),
                Ipv4Addr::new(192, 168, 1, 255),
            ),
        ];
        let builder: IpSetBuilder<Ipv4Addr> = ranges.into_iter().collect();
        let set = builder.build();
        assert_eq!(set.len(), 2);
        assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
    }

    // cargo test ipset::tests::test_v4_from_iter_prefixes
    #[test]
    fn test_v4_from_iter_prefixes() {
        let prefixes = vec![
            IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
            IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
        ];
        let builder: IpSetBuilder<Ipv4Addr> = prefixes.into_iter().collect();
        let set = builder.build();
        assert!(set.contains_ip(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 100)));
        assert!(!set.contains_ip(Ipv4Addr::new(172, 16, 0, 1)));
    }

    // cargo test ipset::tests::test_v4_from_iter_ranges_merges_adjacent
    #[test]
    fn test_v4_from_iter_ranges_merges_adjacent() {
        // Adjacent ranges should be merged during build
        let ranges = vec![
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 127)),
            IpRange::new(Ipv4Addr::new(10, 0, 0, 128), Ipv4Addr::new(10, 0, 0, 255)),
        ];
        let set: IpSetBuilder<Ipv4Addr> = ranges.into_iter().collect();
        let set = set.build();
        assert_eq!(set.len(), 1);
        assert_eq!(set.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(set.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v6_from_iter_prefixes
    #[test]
    fn test_v6_from_iter_prefixes() {
        let prefixes = vec![
            IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap(),
            IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        ];
        let builder: IpSetBuilder<Ipv6Addr> = prefixes.into_iter().collect();
        let set = builder.build();
        assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1)));
        assert!(!set.contains_ip(Ipv6Addr::new(0x2001, 0xdba, 0, 0, 0, 0, 0, 1)));
    }

    // cargo test ipset::tests::test_v6_from_iter_ranges_merges_adjacent
    #[test]
    fn test_v6_from_iter_ranges_merges_adjacent() {
        let ranges = vec![
            IpRange::new(
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x7f),
            ),
            IpRange::new(
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x80),
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0xff),
            ),
        ];
        let set: IpSetBuilder<Ipv6Addr> = ranges.into_iter().collect();
        let set = set.build();
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            set.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0xff)
        );
    }

    // cargo test ipset::tests::test_v6_from_iter_ranges
    #[test]
    fn test_v6_from_iter_ranges() {
        let ranges = vec![IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        )];
        let builder: IpSetBuilder<Ipv6Addr> = ranges.into_iter().collect();
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)));
    }

    // --- IntoIterator ---

    // cargo test ipset::tests::test_v4_into_iter_ref_yields_ranges
    #[test]
    fn test_v4_into_iter_ref_yields_ranges() {
        let set = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let collected: Vec<_> = (&set).into_iter().collect();
        assert_eq!(collected.len(), 1);
        assert_eq!(
            *collected[0],
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255))
        );
    }

    // cargo test ipset::tests::test_v4_for_loop_ref
    #[test]
    fn test_v4_for_loop_ref() {
        let set = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let mut count = 0;
        for _range in &set {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    // cargo test ipset::tests::test_v4_into_iter_consuming_yields_ranges
    #[test]
    fn test_v4_into_iter_consuming_yields_ranges() {
        let set = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let collected: Vec<IpRange<Ipv4Addr>> = set.into_iter().collect();
        assert_eq!(collected.len(), 1);
        assert_eq!(
            collected[0],
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255))
        );
    }

    // cargo test ipset::tests::test_v4_into_iter_empty
    #[test]
    fn test_v4_into_iter_empty() {
        let set = IpSetBuilder::<Ipv4Addr>::new().build();
        assert_eq!((&set).into_iter().count(), 0);
        assert_eq!(set.into_iter().count(), 0);
    }

    // cargo test ipset::tests::test_v4_into_iter_multi_range
    #[test]
    fn test_v4_into_iter_multi_range() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 10),
        ));
        let set = builder.build();
        let starts: Vec<Ipv4Addr> = (&set).into_iter().map(|r| r.start()).collect();
        assert_eq!(
            starts,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(192, 168, 1, 0)]
        );
    }

    // cargo test ipset::tests::test_v4_iter_adapter_chain
    #[test]
    fn test_v4_iter_adapter_chain() {
        // Verifies that &IpSet chains with standard iterator adapters.
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 1, 0),
            Ipv4Addr::new(10, 0, 1, 5),
        ));
        builder.add_range(IpRange::new(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        ));
        let set = builder.build();
        let count = (&set)
            .into_iter()
            .filter(|r| r.start().octets()[0] == 10)
            .count();
        assert_eq!(count, 2);
    }

    // cargo test ipset::tests::test_v6_for_loop_ref
    #[test]
    fn test_v6_for_loop_ref() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let set = builder.build();
        let mut count = 0;
        for _r in &set {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    // cargo test ipset::tests::test_v6_into_iter_consuming_yields_ranges
    #[test]
    fn test_v6_into_iter_consuming_yields_ranges() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        let set = builder.build();
        let ranges: Vec<_> = set.into_iter().collect();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].start(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0));
        assert_eq!(ranges[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10));
    }

    // cargo test ipset::tests::test_v6_into_iter_empty
    #[test]
    fn test_v6_into_iter_empty() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        let ranges: Vec<_> = empty.into_iter().collect();
        assert!(ranges.is_empty());
    }

    // cargo test ipset::tests::test_v6_into_iter_multi_range
    #[test]
    fn test_v6_into_iter_multi_range() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        ));
        let set = builder.build();
        let ranges: Vec<_> = set.into_iter().collect();
        assert_eq!(ranges.len(), 2);
    }

    // cargo test ipset::tests::test_v6_iter_adapter_chain
    #[test]
    fn test_v6_iter_adapter_chain() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 10),
        ));
        let set = builder.build();
        let count = (&set)
            .into_iter()
            .filter(|r| r.start().segments()[0] == 0x2001)
            .count();
        assert_eq!(count, 2);
    }

    // cargo test ipset::tests::test_v6_into_iter_ref
    #[test]
    fn test_v6_into_iter_ref() {
        let range = IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(range);
        let set = builder.build();
        let collected: Vec<_> = (&set).into_iter().collect();
        assert_eq!(collected.len(), 1);
        assert_eq!(*collected[0], range);
    }

    // --- add_ipset / remove_ipset ---

    // cargo test ipset::tests::test_v4_add_ipset_disjoint
    #[test]
    fn test_v4_add_ipset_disjoint() {
        // Adding a disjoint set — both ranges survive unchanged
        let other = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.add_ipset(&other);
        let set = builder.build();
        assert_eq!(set.len(), 2);
        assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));
    }

    // cargo test ipset::tests::test_v4_add_ipset_overlapping
    #[test]
    fn test_v4_add_ipset_overlapping() {
        // Adding an overlapping set — ranges merge into one
        let other = make_v4_set(Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 1, 255));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 200),
        ));
        builder.add_ipset(&other);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(set.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(set.ranges()[0].end(), Ipv4Addr::new(10, 0, 1, 255));
    }

    // cargo test ipset::tests::test_v4_add_ipset_empty
    #[test]
    fn test_v4_add_ipset_empty() {
        // Adding an empty set is a no-op
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.add_ipset(&empty);
        let set = builder.build();
        assert_eq!(set.len(), 1);
    }

    // cargo test ipset::tests::test_v6_add_ipset_overlapping
    #[test]
    fn test_v6_add_ipset_overlapping() {
        let other = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        builder.add_ipset(&other);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            set.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 30)
        );
    }

    // cargo test ipset::tests::test_v6_add_ipset_empty
    #[test]
    fn test_v6_add_ipset_empty() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.add_ipset(&empty);
        assert_eq!(builder.build().len(), 1);
    }

    // cargo test ipset::tests::test_v6_add_ipset
    #[test]
    fn test_v6_add_ipset() {
        let other = make_v6_set(
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 0xff),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff),
        ));
        builder.add_ipset(&other);
        let set = builder.build();
        assert_eq!(set.len(), 2);
        assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1)));
    }

    // cargo test ipset::tests::test_v6_remove_ipset_exact
    #[test]
    fn test_v6_remove_ipset_exact() {
        let to_remove = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_ipset(&to_remove);
        assert!(builder.build().is_empty());
    }

    // cargo test ipset::tests::test_v6_remove_ipset_partial
    #[test]
    fn test_v6_remove_ipset_partial() {
        // Remove first half — right piece survives
        let to_remove = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 11)
        );
        assert_eq!(
            set.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20)
        );
    }

    // cargo test ipset::tests::test_v6_remove_ipset_disjoint
    #[test]
    fn test_v6_remove_ipset_disjoint() {
        // Removing a non-overlapping set is a no-op
        let to_remove = make_v6_set(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        );
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(
            set.ranges()[0].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20)
        );
    }

    // cargo test ipset::tests::test_v6_remove_ipset_empty
    #[test]
    fn test_v6_remove_ipset_empty() {
        let empty = IpSetBuilder::<Ipv6Addr>::new().build();
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
        ));
        builder.remove_ipset(&empty);
        assert_eq!(builder.build().len(), 1);
    }

    // cargo test ipset::tests::test_v6_remove_ipset_multi_range
    #[test]
    fn test_v6_remove_ipset_multi_range() {
        // Removing a multi-range set punches multiple holes
        let mut rb = IpSetBuilder::<Ipv6Addr>::new();
        rb.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 20),
        ));
        rb.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 50),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 60),
        ));
        let to_remove = rb.build();

        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_range(IpRange::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.ranges()[0].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(set.ranges()[0].end(), Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 9));
        assert_eq!(
            set.ranges()[1].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 21)
        );
        assert_eq!(
            set.ranges()[1].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 49)
        );
        assert_eq!(
            set.ranges()[2].start(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 61)
        );
        assert_eq!(
            set.ranges()[2].end(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 100)
        );
    }

    // cargo test ipset::tests::test_v4_remove_ipset_exact
    #[test]
    fn test_v4_remove_ipset_exact() {
        // Removing a set that exactly matches stored ranges — result is empty
        let to_remove = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.remove_ipset(&to_remove);
        assert!(builder.build().is_empty());
    }

    // cargo test ipset::tests::test_v4_remove_ipset_partial
    #[test]
    fn test_v4_remove_ipset_partial() {
        // Removing a set that covers the first half — right piece survives
        let to_remove = make_v4_set(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 127));
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(set.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 128));
        assert_eq!(set.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_remove_ipset_disjoint
    #[test]
    fn test_v4_remove_ipset_disjoint() {
        // Removing a set that doesn't overlap — stored ranges unchanged
        let to_remove = make_v4_set(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
        );
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 1);
        assert_eq!(set.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(set.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 255));
    }

    // cargo test ipset::tests::test_v4_remove_ipset_empty
    #[test]
    fn test_v4_remove_ipset_empty() {
        // Removing an empty set is a no-op
        let empty = IpSetBuilder::<Ipv4Addr>::new().build();
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.remove_ipset(&empty);
        let set = builder.build();
        assert_eq!(set.len(), 1);
    }

    // cargo test ipset::tests::test_v4_remove_ipset_multi_range
    #[test]
    fn test_v4_remove_ipset_multi_range() {
        // Removing a multi-range set punches multiple holes
        let mut rb = IpSetBuilder::<Ipv4Addr>::new();
        rb.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 20),
        ));
        rb.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 50),
            Ipv4Addr::new(10, 0, 0, 60),
        ));
        let to_remove = rb.build();

        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_range(IpRange::new(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 255),
        ));
        builder.remove_ipset(&to_remove);
        let set = builder.build();
        assert_eq!(set.len(), 3);
        assert_eq!(set.ranges()[0].start(), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(set.ranges()[0].end(), Ipv4Addr::new(10, 0, 0, 9));
        assert_eq!(set.ranges()[1].start(), Ipv4Addr::new(10, 0, 0, 21));
        assert_eq!(set.ranges()[1].end(), Ipv4Addr::new(10, 0, 0, 49));
        assert_eq!(set.ranges()[2].start(), Ipv4Addr::new(10, 0, 0, 61));
        assert_eq!(set.ranges()[2].end(), Ipv4Addr::new(10, 0, 0, 255));
    }
    // --- Symmetric difference ---

    fn v4(ranges: &[(u32, u32)]) -> IpSet<Ipv4Addr> {
        ranges
            .iter()
            .map(|&(s, e)| IpRange::new(Ipv4Addr::from_bits(s), Ipv4Addr::from_bits(e)))
            .collect()
    }

    fn v6(ranges: &[(u128, u128)]) -> IpSet<Ipv6Addr> {
        ranges
            .iter()
            .map(|&(s, e)| IpRange::new(Ipv6Addr::from_bits(s), Ipv6Addr::from_bits(e)))
            .collect()
    }

    fn bounds4(set: &IpSet<Ipv4Addr>) -> Vec<(u32, u32)> {
        set.ranges()
            .iter()
            .map(|r| (r.start().to_bits(), r.end().to_bits()))
            .collect()
    }

    fn bounds6(set: &IpSet<Ipv6Addr>) -> Vec<(u128, u128)> {
        set.ranges()
            .iter()
            .map(|r| (r.start().to_bits(), r.end().to_bits()))
            .collect()
    }

    // cargo test ipset::tests::test_v4_symmetric_difference_cases
    #[test]
    fn test_v4_symmetric_difference_cases() {
        type Case = (
            &'static [(u32, u32)],
            &'static [(u32, u32)],
            &'static [(u32, u32)],
        );
        let cases: &[Case] = &[
            // Empty on either side.
            (&[], &[], &[]),
            (&[(10, 20)], &[], &[(10, 20)]),
            (&[], &[(10, 20)], &[(10, 20)]),
            // Disjoint, either order.
            (&[(10, 20)], &[(30, 40)], &[(10, 20), (30, 40)]),
            (&[(30, 40)], &[(10, 20)], &[(10, 20), (30, 40)]),
            // Adjacent inputs merge into one output range.
            (&[(10, 20)], &[(21, 30)], &[(10, 30)]),
            (&[(21, 30)], &[(10, 20)], &[(10, 30)]),
            // Identical: nothing left.
            (&[(10, 20)], &[(10, 20)], &[]),
            // Same start, different ends.
            (&[(10, 20)], &[(10, 30)], &[(21, 30)]),
            (&[(10, 30)], &[(10, 20)], &[(21, 30)]),
            // Same end, different starts.
            (&[(10, 30)], &[(20, 30)], &[(10, 19)]),
            (&[(20, 30)], &[(10, 30)], &[(10, 19)]),
            // Partial overlap.
            (&[(10, 30)], &[(20, 40)], &[(10, 19), (31, 40)]),
            (&[(20, 40)], &[(10, 30)], &[(10, 19), (31, 40)]),
            // Nested: a hole in the middle.
            (&[(10, 40)], &[(20, 30)], &[(10, 19), (31, 40)]),
            (&[(20, 30)], &[(10, 40)], &[(10, 19), (31, 40)]),
            // One range spanning several on the other side.
            (
                &[(0, 100)],
                &[(10, 20), (30, 40), (90, 100)],
                &[(0, 9), (21, 29), (41, 89)],
            ),
            // The trimmed tail of one side touches the next range on the
            // other side: 21..29 from `a`, then 30..30 from `b`, merge.
            (
                &[(10, 29), (31, 40)],
                &[(10, 20), (30, 50)],
                &[(21, 30), (41, 50)],
            ),
            // A piece from `b` sits exactly in a gap of `a` and merges with
            // both neighbours.
            (&[(0, 9), (20, 29)], &[(10, 19)], &[(0, 29)]),
            // Alternating, each touching the next.
            (
                &[(0, 9), (20, 29), (40, 49)],
                &[(10, 19), (30, 39)],
                &[(0, 49)],
            ),
        ];
        for &(a, b, expected) in cases {
            let got = v4(a).symmetric_difference(&v4(b));
            assert_eq!(bounds4(&got), expected, "a={a:?} b={b:?}");
            assert_eq!(
                got,
                v4(a).difference(&v4(b)).union(&v4(b).difference(&v4(a)))
            );
        }
    }

    // cargo test ipset::tests::test_v6_symmetric_difference_cases
    #[test]
    fn test_v6_symmetric_difference_cases() {
        type Case = (
            &'static [(u128, u128)],
            &'static [(u128, u128)],
            &'static [(u128, u128)],
        );
        let cases: &[Case] = &[
            (&[(10, 20)], &[(21, 30)], &[(10, 30)]),
            (&[(10, 30)], &[(20, 40)], &[(10, 19), (31, 40)]),
            (&[(10, 40)], &[(20, 30)], &[(10, 19), (31, 40)]),
            (
                &[(10, 29), (31, 40)],
                &[(10, 20), (30, 50)],
                &[(21, 30), (41, 50)],
            ),
            (&[(0, 9), (20, 29)], &[(10, 19)], &[(0, 29)]),
        ];
        for &(a, b, expected) in cases {
            let got = v6(a).symmetric_difference(&v6(b));
            assert_eq!(bounds6(&got), expected, "a={a:?} b={b:?}");
        }
    }

    // cargo test ipset::tests::test_v4_symmetric_difference_address_space_edges
    #[test]
    fn test_v4_symmetric_difference_address_space_edges() {
        let max = u32::MAX;
        // Touching 0 and the maximum address on both sides.
        let full = v4(&[(0, max)]);
        assert!(full.symmetric_difference(&full).is_empty());
        assert_eq!(bounds4(&full.symmetric_difference(&v4(&[]))), [(0, max)]);
        assert_eq!(
            bounds4(&full.symmetric_difference(&v4(&[(0, 0)]))),
            [(1, max)]
        );
        assert_eq!(
            bounds4(&full.symmetric_difference(&v4(&[(max, max)]))),
            [(0, max - 1)]
        );
        assert_eq!(
            bounds4(&v4(&[(0, 0)]).symmetric_difference(&v4(&[(max, max)]))),
            [(0, 0), (max, max)]
        );
        // Two halves that meet merge into the full space.
        assert_eq!(
            bounds4(&v4(&[(0, 9)]).symmetric_difference(&v4(&[(10, max)]))),
            [(0, max)]
        );
        // Symmetric difference with the full space is the complement.
        let a = v4(&[(0, 5), (100, 200), (max - 3, max)]);
        assert_eq!(a.symmetric_difference(&full), a.complement());
        assert_eq!(full.symmetric_difference(&a), a.complement());
    }

    // cargo test ipset::tests::test_v6_symmetric_difference_address_space_edges
    #[test]
    fn test_v6_symmetric_difference_address_space_edges() {
        let max = u128::MAX;
        let full = v6(&[(0, max)]);
        assert!(full.symmetric_difference(&full).is_empty());
        assert_eq!(
            bounds6(&full.symmetric_difference(&v6(&[(0, 0)]))),
            [(1, max)]
        );
        assert_eq!(
            bounds6(&full.symmetric_difference(&v6(&[(max, max)]))),
            [(0, max - 1)]
        );
        assert_eq!(
            bounds6(&v6(&[(0, 9)]).symmetric_difference(&v6(&[(10, max)]))),
            [(0, max)]
        );
        assert_eq!(
            bounds6(&v6(&[(0, max - 1)]).symmetric_difference(&v6(&[(5, max)]))),
            [(0, 4), (max, max)]
        );
        let a = v6(&[(0, 5), (100, 200), (max - 3, max)]);
        assert_eq!(a.symmetric_difference(&full), a.complement());
    }

    // --- Operators ---

    // cargo test ipset::tests::test_v4_operators_match_methods
    #[test]
    fn test_v4_operators_match_methods() {
        let a = v4(&[(0, 10), (20, 30), (u32::MAX - 5, u32::MAX)]);
        let b = v4(&[(5, 25), (40, 50)]);
        assert_eq!(&a | &b, a.union(&b));
        assert_eq!(&a & &b, a.intersection(&b));
        assert_eq!(&a - &b, a.difference(&b));
        assert_eq!(&b - &a, b.difference(&a));
        assert_eq!(&a ^ &b, a.symmetric_difference(&b));
        assert_eq!(!&a, a.complement());
    }

    // cargo test ipset::tests::test_v6_operators_match_methods
    #[test]
    fn test_v6_operators_match_methods() {
        let a = v6(&[(0, 10), (20, 30), (u128::MAX - 5, u128::MAX)]);
        let b = v6(&[(5, 25), (40, 50)]);
        assert_eq!(&a | &b, a.union(&b));
        assert_eq!(&a & &b, a.intersection(&b));
        assert_eq!(&a - &b, a.difference(&b));
        assert_eq!(&b - &a, b.difference(&a));
        assert_eq!(&a ^ &b, a.symmetric_difference(&b));
        assert_eq!(!&a, a.complement());
    }

    // --- Display, Hash, Default ---

    // cargo test ipset::tests::test_v4_display
    #[test]
    fn test_v4_display() {
        assert_eq!(IpSet::<Ipv4Addr>::default().to_string(), "{}");
        assert_eq!(v4(&[(0, 0)]).to_string(), "{0.0.0.0..0.0.0.0}");
        let set = v4(&[(0x0A00_0000, 0x0A00_00FF), (0xC0A8_0000, 0xC0A8_FFFF)]);
        assert_eq!(
            set.to_string(),
            "{10.0.0.0..10.0.0.255, 192.168.0.0..192.168.255.255}"
        );
        let three = v4(&[(1, 1), (3, 3), (5, 5)]);
        assert_eq!(
            three.to_string(),
            "{0.0.0.1..0.0.0.1, 0.0.0.3..0.0.0.3, 0.0.0.5..0.0.0.5}"
        );
    }

    // cargo test ipset::tests::test_v6_display
    #[test]
    fn test_v6_display() {
        assert_eq!(IpSet::<Ipv6Addr>::default().to_string(), "{}");
        let set = v6(&[(1, 0xff), (0x2001_0db8 << 96, (0x2001_0db8 << 96) + 1)]);
        assert_eq!(set.to_string(), "{::1..::ff, 2001:db8::..2001:db8::1}");
    }

    // cargo test ipset::tests::test_hash_agrees_with_eq
    #[test]
    fn test_hash_agrees_with_eq() {
        use std::collections::HashSet;
        // Built in different ways, the same addresses give one key.
        let a = v4(&[(0, 9), (10, 20)]);
        let b = v4(&[(10, 20), (0, 9)]);
        let c = v4(&[(0, 20), (30, 40)]);
        let sets: HashSet<IpSet<Ipv4Addr>> = [a.clone(), b, c.clone()].into_iter().collect();
        assert_eq!(sets.len(), 2);
        assert!(sets.contains(&a) && sets.contains(&c));

        let x = v6(&[(0, 9), (10, 20)]);
        let y = v6(&[(0, 20)]);
        let sets: HashSet<IpSet<Ipv6Addr>> = [x, y].into_iter().collect();
        assert_eq!(sets.len(), 1);
    }

    // cargo test ipset::tests::test_ipset_default_is_empty
    #[test]
    fn test_ipset_default_is_empty() {
        assert!(IpSet::<Ipv4Addr>::default().is_empty());
        assert!(IpSet::<Ipv6Addr>::default().is_empty());
        assert_eq!(IpSet::<Ipv4Addr>::default(), IpSetBuilder::new().build());
    }

    // --- FromIterator / Extend ---

    // cargo test ipset::tests::test_v4_collect_into_ipset
    #[test]
    fn test_v4_collect_into_ipset() {
        let ranges = [
            IpRange::new(Ipv4Addr::new(10, 0, 1, 0), Ipv4Addr::new(10, 0, 1, 255)),
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)),
            // Invalid: ignored, as by the builder.
            IpRange::new(Ipv4Addr::new(9, 0, 0, 1), Ipv4Addr::new(9, 0, 0, 0)),
        ];
        let set: IpSet<Ipv4Addr> = ranges.into_iter().collect();
        assert_eq!(set, ranges.into_iter().collect::<IpSetBuilder<_>>().build());
        assert_eq!(set.to_string(), "{10.0.0.0..10.0.1.255}");

        let prefixes = [
            IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            IpPrefix::new(Ipv4Addr::new(10, 1, 2, 3), 8).unwrap(),
        ];
        let set: IpSet<Ipv4Addr> = prefixes.into_iter().collect();
        assert_eq!(
            set.to_string(),
            "{10.0.0.0..10.255.255.255, 192.168.0.0..192.168.255.255}"
        );
    }

    // cargo test ipset::tests::test_v6_collect_into_ipset
    #[test]
    fn test_v6_collect_into_ipset() {
        let prefixes = [
            IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0), 64).unwrap(),
            IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 64).unwrap(),
        ];
        let set: IpSet<Ipv6Addr> = prefixes.into_iter().collect();
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.prefixes(),
            [IpPrefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 63).unwrap()]
        );
        let ranges: Vec<IpRange<Ipv6Addr>> = set.ranges().to_vec();
        assert_eq!(ranges.into_iter().collect::<IpSet<_>>(), set);
    }

    // cargo test ipset::tests::test_v4_builder_extend
    #[test]
    fn test_v4_builder_extend() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_ip(Ipv4Addr::new(10, 0, 0, 100));
        builder.remove_ip(Ipv4Addr::new(10, 0, 0, 5));
        builder.extend([
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9)),
            IpRange::new(Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(10, 0, 0, 0)),
        ]);
        builder.extend([IpPrefix::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap()]);
        assert_eq!(
            builder.build().to_string(),
            "{10.0.0.0..10.0.0.4, 10.0.0.6..10.0.0.9, 10.0.0.100..10.0.0.100, 10.0.1.0..10.0.1.255}"
        );
    }

    // cargo test ipset::tests::test_v6_builder_extend
    #[test]
    fn test_v6_builder_extend() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.extend([IpRange::new(Ipv6Addr::from_bits(1), Ipv6Addr::from_bits(5))]);
        builder.extend([IpPrefix::new(Ipv6Addr::from_bits(8), 126).unwrap()]);
        assert_eq!(bounds6(&builder.build()), [(1, 5), (8, 11)]);
    }

    // --- from_sorted_ranges ---

    // cargo test ipset::tests::test_v4_from_sorted_ranges_accepts_normalized
    #[test]
    fn test_v4_from_sorted_ranges_accepts_normalized() {
        let max = u32::MAX;
        for ranges in [
            &[][..],
            &[(0, max)],
            &[(0, 0), (2, 2)],
            &[(0, 0), (max, max)],
            &[(5, 9), (11, 20), (max - 1, max)],
        ] {
            let set = v4(ranges);
            assert_eq!(IpSet::from_sorted_ranges(set.ranges().to_vec()), Ok(set));
        }
    }

    // cargo test ipset::tests::test_v6_from_sorted_ranges_accepts_normalized
    #[test]
    fn test_v6_from_sorted_ranges_accepts_normalized() {
        let max = u128::MAX;
        for ranges in [
            &[][..],
            &[(0, max)],
            &[(0, 0), (2, 2)],
            &[(0, 0), (max, max)],
            &[(5, 9), (11, 20), (max - 1, max)],
        ] {
            let set = v6(ranges);
            assert_eq!(IpSet::from_sorted_ranges(set.ranges().to_vec()), Ok(set));
        }
    }

    // cargo test ipset::tests::test_v4_from_sorted_ranges_rejects
    #[test]
    fn test_v4_from_sorted_ranges_rejects() {
        let r = |s: u32, e: u32| IpRange::new(Ipv4Addr::from_bits(s), Ipv4Addr::from_bits(e));
        let check = |ranges: Vec<IpRange<Ipv4Addr>>, err: NotNormalized| {
            assert_eq!(IpSet::from_sorted_ranges(ranges), Err(err));
        };
        check(vec![r(9, 0)], NotNormalized::InvalidRange { index: 0 });
        check(
            vec![r(0, 0), r(9, 0)],
            NotNormalized::InvalidRange { index: 1 },
        );
        // An invalid range is reported even when it is out of order too.
        check(
            vec![r(10, 20), r(5, 1)],
            NotNormalized::InvalidRange { index: 1 },
        );
        check(
            vec![r(20, 29), r(0, 9)],
            NotNormalized::Unsorted { index: 1 },
        );
        // Starts before the previous start but inside it is still unsorted.
        check(
            vec![r(5, 9), r(4, 20)],
            NotNormalized::Unsorted { index: 1 },
        );
        // Same start is overlap, not disorder.
        check(
            vec![r(0, 9), r(0, 20)],
            NotNormalized::Overlapping { index: 1 },
        );
        check(
            vec![r(0, 9), r(5, 19)],
            NotNormalized::Overlapping { index: 1 },
        );
        // Starts on the previous end.
        check(
            vec![r(0, 9), r(9, 19)],
            NotNormalized::Overlapping { index: 1 },
        );
        check(
            vec![r(0, 9), r(10, 19)],
            NotNormalized::Adjacent { index: 1 },
        );
        check(
            vec![r(0, 0), r(2, 3), r(4, 4)],
            NotNormalized::Adjacent { index: 2 },
        );
        // Duplicates.
        check(
            vec![r(0, 9), r(0, 9)],
            NotNormalized::Overlapping { index: 1 },
        );
        // At the top of the address space.
        check(
            vec![r(0, u32::MAX - 1), r(u32::MAX, u32::MAX)],
            NotNormalized::Adjacent { index: 1 },
        );
    }

    // cargo test ipset::tests::test_v6_from_sorted_ranges_rejects
    #[test]
    fn test_v6_from_sorted_ranges_rejects() {
        let r = |s: u128, e: u128| IpRange::new(Ipv6Addr::from_bits(s), Ipv6Addr::from_bits(e));
        let check = |ranges: Vec<IpRange<Ipv6Addr>>, err: NotNormalized| {
            assert_eq!(IpSet::from_sorted_ranges(ranges), Err(err));
        };
        check(vec![r(9, 0)], NotNormalized::InvalidRange { index: 0 });
        check(
            vec![r(20, 29), r(0, 9)],
            NotNormalized::Unsorted { index: 1 },
        );
        check(
            vec![r(0, 9), r(0, 20)],
            NotNormalized::Overlapping { index: 1 },
        );
        check(
            vec![r(0, 9), r(10, 19)],
            NotNormalized::Adjacent { index: 1 },
        );
        let max = u128::MAX;
        check(
            vec![r(0, max - 1), r(max, max)],
            NotNormalized::Adjacent { index: 1 },
        );
        check(
            vec![r(0, max), r(max, max)],
            NotNormalized::Overlapping { index: 1 },
        );
    }

    // cargo test ipset::tests::test_not_normalized_index_and_display
    #[test]
    fn test_not_normalized_index_and_display() {
        let cases = [
            (
                NotNormalized::InvalidRange { index: 3 },
                "range 3 has start > end",
            ),
            (
                NotNormalized::Unsorted { index: 4 },
                "range 4 starts before the range before it",
            ),
            (
                NotNormalized::Overlapping { index: 5 },
                "range 5 overlaps the range before it",
            ),
            (
                NotNormalized::Adjacent { index: 6 },
                "range 6 is adjacent to the range before it",
            ),
        ];
        for (i, (err, text)) in cases.into_iter().enumerate() {
            assert_eq!(err.index(), i + 3);
            assert_eq!(err.to_string(), text);
        }
        let boxed: Box<dyn std::error::Error> = Box::new(NotNormalized::Adjacent { index: 1 });
        assert!(boxed.source().is_none());
    }
}

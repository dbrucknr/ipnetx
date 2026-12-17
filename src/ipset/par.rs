//! Parallel construction with [rayon](https://docs.rs/rayon): available with
//! the `rayon` feature.

use rayon::prelude::*;

use super::{IpSet, IpSetBuilder};
use crate::{
    interfaces::IpAddress, partition::Partitioner, prefix::IpPrefix, range::IpRange,
    tools::range::normalize,
};

/// Below this many pending ranges (adds plus removes), `par_build` builds
/// serially: splitting the work costs more than it saves.
const PAR_THRESHOLD: usize = 1 << 16;

/// Buckets per worker thread. More buckets than threads lets rayon balance
/// buckets that turn out heavier than the sample suggested.
const BUCKETS_PER_THREAD: usize = 4;

/// Sampled range starts per bucket, to place the bucket boundaries.
const SAMPLES_PER_BUCKET: usize = 64;

impl<A: IpAddress + Send + Sync> IpSetBuilder<A> {
    /// Consumes the builder and returns a normalized [`IpSet`], using all of
    /// rayon's worker threads. Available with the `rayon` feature.
    ///
    /// Returns exactly what [`build`](IpSetBuilder::build) returns. Instead of
    /// one sort over every pending range, `par_build` splits the address
    /// space into a few buckets per thread, cuts every add and remove at the
    /// bucket boundaries, builds each bucket on its own in parallel (removals
    /// included, since a bucket's removals only affect that bucket), and
    /// joins the buckets with
    /// [`IpSet::from_disjoint_parts`](IpSet::from_disjoint_parts).
    ///
    /// The boundaries are quantiles of a sample of the pending range starts,
    /// so buckets hold similar numbers of ranges even when the input is
    /// concentrated in a small part of the address space (one IPv4 `/8`, or
    /// IPv6's `2000::/3`).
    ///
    /// Small builders (under about 65 000 pending ranges) and single-threaded
    /// pools fall back to [`build`](IpSetBuilder::build). While it runs,
    /// `par_build` holds up to about twice the pending ranges in memory.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    ///
    /// let ranges: Vec<IpRange<Ipv4Addr>> = (0..200_000u32)
    ///     .map(|i| {
    ///         let start = i.wrapping_mul(2_654_435_761); // scattered starts
    ///         IpRange::new(Ipv4Addr::from_bits(start), Ipv4Addr::from_bits(start | 0xff))
    ///     })
    ///     .collect();
    ///
    /// let mut builder: IpSetBuilder<Ipv4Addr> = ranges.iter().copied().collect();
    /// builder.remove_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)));
    /// let set = builder.par_build();
    ///
    /// let mut serial: IpSetBuilder<Ipv4Addr> = ranges.into_iter().collect();
    /// serial.remove_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)));
    /// assert_eq!(set, serial.build());
    /// ```
    #[must_use]
    pub fn par_build(self) -> IpSet<A> {
        self.par_build_from(PAR_THRESHOLD)
    }

    /// [`par_build`](IpSetBuilder::par_build), building serially below
    /// `threshold` pending ranges. Tests pass a low threshold to exercise the
    /// parallel path on small inputs.
    pub(crate) fn par_build_from(self, threshold: usize) -> IpSet<A> {
        let pending = self.adds.ranges.len() + self.removes.ranges.len();
        let Some(buckets) = bucket_target(rayon::current_num_threads(), pending, threshold) else {
            return self.build();
        };
        let partitioner = sample_partitioner(&self.adds.ranges, &self.removes.ranges, buckets);
        par_build_with(&partitioner, self.adds.ranges, self.removes.ranges)
    }
}

/// How many buckets to aim for with `threads` workers and `pending` ranges,
/// or `None` to build serially: a single thread gains nothing from
/// partitioning (it measured slower), and below `threshold` ranges the
/// overhead outweighs the gain.
fn bucket_target(threads: usize, pending: usize, threshold: usize) -> Option<usize> {
    (threads >= 2 && pending >= threshold).then(|| threads * BUCKETS_PER_THREAD)
}

/// Builds `adds − removes` bucket by bucket on the rayon pool and joins the
/// buckets. Any partitioner gives the same set; the sampled one only
/// balances the work.
fn par_build_with<A: IpAddress + Send + Sync>(
    partitioner: &Partitioner<A>,
    adds: Vec<IpRange<A>>,
    removes: Vec<IpRange<A>>,
) -> IpSet<A> {
    let (adds, removes) = rayon::join(
        || scatter(partitioner, adds),
        || scatter(partitioner, removes),
    );
    let parts: Vec<IpSet<A>> = adds
        .into_par_iter()
        .zip(removes)
        .map(|(adds, removes)| {
            let adds = IpSet::new(normalize(concat(adds)));
            if removes.is_empty() {
                adds
            } else {
                adds.difference(&IpSet::new(normalize(concat(removes))))
            }
        })
        .collect();
    IpSet::from_disjoint_parts(parts).expect("buckets are disjoint and in address order")
}

/// Returns `i * len / parts`, the start of part `i` when `len` items are cut
/// into `parts` even parts, for `i < parts`.
///
/// The product is computed in `u128`: in `usize` it overflows on 32-bit
/// targets long before either factor is large (1023 samples × 5M pending
/// ranges is past `u32::MAX`). Since `i < parts`, the result is below `len`
/// and fits back in `usize`.
fn scaled_index(i: usize, len: usize, parts: usize) -> usize {
    debug_assert!(i < parts);
    (i as u128 * len as u128 / parts as u128) as usize
}

/// Picks bucket boundaries at quantiles of an evenly strided sample of the
/// starts of `adds` and `removes`, aiming for `buckets` buckets. Repeated
/// starts can make fewer, never more.
fn sample_partitioner<A: IpAddress>(
    adds: &[IpRange<A>],
    removes: &[IpRange<A>],
    buckets: usize,
) -> Partitioner<A> {
    let pending = adds.len() + removes.len();
    let samples = (buckets * SAMPLES_PER_BUCKET).min(pending);
    let mut starts: Vec<A> = (0..samples)
        .map(|i| {
            // Evenly spaced positions over `adds` followed by `removes`.
            let at = scaled_index(i, pending, samples);
            match adds.get(at) {
                Some(range) => range.start(),
                None => removes[at - adds.len()].start(),
            }
        })
        .collect();
    if starts.is_empty() {
        return Partitioner::new([]);
    }
    starts.sort_unstable();
    Partitioner::new((1..buckets).map(|b| starts[scaled_index(b, samples, buckets)]))
}

/// Cuts `ranges` at the partitioner's boundaries, in parallel chunks.
/// Returns, for each bucket, the pieces each chunk routed to it.
fn scatter<A: IpAddress + Send + Sync>(
    partitioner: &Partitioner<A>,
    ranges: Vec<IpRange<A>>,
) -> Vec<Vec<Vec<IpRange<A>>>> {
    let buckets = partitioner.bucket_count();
    let chunk_len = ranges
        .len()
        .div_ceil(rayon::current_num_threads() * 2)
        .max(1 << 12);
    let per_chunk: Vec<Vec<Vec<IpRange<A>>>> = ranges
        .par_chunks(chunk_len)
        .map(|chunk| {
            let mut local = vec![Vec::new(); buckets];
            for &range in chunk {
                for (bucket, piece) in partitioner.split(range) {
                    local[bucket].push(piece);
                }
            }
            local
        })
        .collect();
    // Transpose [chunk][bucket] into [bucket][chunk]; this moves only the
    // vectors' headers, not their ranges.
    let mut per_bucket: Vec<Vec<Vec<IpRange<A>>>> = (0..buckets)
        .map(|_| Vec::with_capacity(per_chunk.len()))
        .collect();
    for chunk in per_chunk {
        for (bucket, pieces) in per_bucket.iter_mut().zip(chunk) {
            bucket.push(pieces);
        }
    }
    per_bucket
}

/// Concatenates the pieces of one bucket into a single vector.
fn concat<A: IpAddress>(pieces: Vec<Vec<IpRange<A>>>) -> Vec<IpRange<A>> {
    let mut all = Vec::with_capacity(pieces.iter().map(Vec::len).sum());
    for piece in pieces {
        all.extend(piece);
    }
    all
}

impl<A: IpAddress + Send + Sync> ParallelExtend<IpRange<A>> for IpSetBuilder<A> {
    /// Adds every range from a parallel iterator, like calling
    /// [`add_range`](IpSetBuilder::add_range) for each one. Available with
    /// the `rayon` feature.
    ///
    /// Each rayon worker fills (and merges) a builder of its own, so ingest
    /// runs on all threads; the workers' pending ranges are then appended to
    /// this builder.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    /// use rayon::prelude::*;
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.par_extend((0..1_000u32).into_par_iter().map(|i| {
    ///     let ip = Ipv4Addr::from_bits(i * 4);
    ///     IpRange::new(ip, ip)
    /// }));
    /// assert_eq!(builder.par_build().len(), 1_000);
    /// ```
    fn par_extend<I>(&mut self, ranges: I)
    where
        I: IntoParallelIterator<Item = IpRange<A>>,
    {
        let workers: Vec<IpSetBuilder<A>> = ranges
            .into_par_iter()
            .fold(IpSetBuilder::new, |mut builder, range| {
                builder.add_range(range);
                builder
            })
            .collect();
        self.append_adds(workers);
    }
}

impl<A: IpAddress + Send + Sync> ParallelExtend<IpPrefix<A>> for IpSetBuilder<A> {
    /// Adds every prefix from a parallel iterator, like calling
    /// [`add_prefix`](IpSetBuilder::add_prefix) for each one. Available with
    /// the `rayon` feature.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::prefix::IpPrefix;
    /// use rayon::prelude::*;
    ///
    /// let lines = vec!["10.0.0.0/8", "192.168.0.0/16", "10.1.0.0/16"];
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.par_extend(lines.par_iter().map(|line| line.parse::<IpPrefix<Ipv4Addr>>().unwrap()));
    /// assert_eq!(builder.par_build().len(), 2);
    /// ```
    fn par_extend<I>(&mut self, prefixes: I)
    where
        I: IntoParallelIterator<Item = IpPrefix<A>>,
    {
        self.par_extend(prefixes.into_par_iter().map(|prefix| prefix.to_range()));
    }
}

impl<A: IpAddress + Send + Sync> FromParallelIterator<IpRange<A>> for IpSetBuilder<A> {
    /// Collects a parallel iterator of ranges into a builder; see
    /// [`par_extend`](IpSetBuilder::par_extend). Available with the `rayon`
    /// feature.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::range::IpRange;
    /// use rayon::prelude::*;
    ///
    /// let builder: IpSetBuilder<Ipv4Addr> = (0..256u32)
    ///     .into_par_iter()
    ///     .map(|i| IpRange::new(Ipv4Addr::from_bits(i), Ipv4Addr::from_bits(i)))
    ///     .collect();
    /// assert_eq!(builder.par_build().len(), 1); // 0.0.0.0 to 0.0.0.255
    /// ```
    fn from_par_iter<I>(ranges: I) -> Self
    where
        I: IntoParallelIterator<Item = IpRange<A>>,
    {
        let mut builder = IpSetBuilder::new();
        builder.par_extend(ranges);
        builder
    }
}

impl<A: IpAddress + Send + Sync> FromParallelIterator<IpPrefix<A>> for IpSetBuilder<A> {
    /// Collects a parallel iterator of prefixes into a builder; see
    /// [`par_extend`](IpSetBuilder::par_extend). Available with the `rayon`
    /// feature.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    /// use ipnetx::prefix::IpPrefix;
    /// use rayon::prelude::*;
    ///
    /// let builder: IpSetBuilder<Ipv4Addr> = ["10.0.0.0/8", "10.0.0.0/16"]
    ///     .par_iter()
    ///     .map(|line| line.parse::<IpPrefix<Ipv4Addr>>().unwrap())
    ///     .collect();
    /// assert_eq!(builder.par_build().len(), 1);
    /// ```
    fn from_par_iter<I>(prefixes: I) -> Self
    where
        I: IntoParallelIterator<Item = IpPrefix<A>>,
    {
        let mut builder = IpSetBuilder::new();
        builder.par_extend(prefixes);
        builder
    }
}

impl<A: IpAddress> IpSetBuilder<A> {
    /// Appends the pending additions of `workers` to this builder's, with
    /// one allocation. The next `add_*` call merges them as usual if the
    /// side has grown past its merge point.
    fn append_adds(&mut self, workers: Vec<IpSetBuilder<A>>) {
        let more: usize = workers.iter().map(|w| w.adds.ranges.len()).sum();
        self.adds.ranges.reserve(more);
        for worker in workers {
            self.adds.ranges.extend(worker.adds.ranges);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Deterministic pseudo-random u64s (xorshift).
    fn random(seed: u64) -> impl Iterator<Item = u64> {
        let mut state = seed;
        std::iter::repeat_with(move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        })
    }

    fn v4_hosts_in(base: u32, host_bits: u32, count: usize) -> Vec<IpRange<Ipv4Addr>> {
        random(7)
            .take(count)
            .map(|r| {
                let ip = Ipv4Addr::from_bits(base | (r & ((1u64 << host_bits) - 1)) as u32);
                IpRange::new(ip, ip)
            })
            .collect()
    }

    fn v6_hosts_in(base: u128, host_bits: u32, count: usize) -> Vec<IpRange<Ipv6Addr>> {
        random(11)
            .take(count)
            .map(|r| {
                let host =
                    ((u128::from(r) << 64) | u128::from(r.rotate_left(17))) >> (128 - host_bits);
                let ip = Ipv6Addr::from_bits(base | host);
                IpRange::new(ip, ip)
            })
            .collect()
    }

    /// Asserts that every bucket of `partitioner` holds between half and
    /// twice its fair share of `ranges`.
    fn assert_balanced<A: IpAddress>(partitioner: &Partitioner<A>, ranges: &[IpRange<A>]) {
        let mut counts = vec![0usize; partitioner.bucket_count()];
        for range in ranges {
            counts[partitioner.bucket(range.start())] += 1;
        }
        let fair = ranges.len() / counts.len();
        for &count in &counts {
            assert!(
                fair / 2 <= count && count <= fair * 2,
                "unbalanced buckets: {counts:?}"
            );
        }
    }

    // cargo test ipset::par::tests::test_bucket_target
    #[test]
    fn test_bucket_target() {
        assert_eq!(bucket_target(1, 1_000_000, 10), None);
        assert_eq!(bucket_target(2, 9, 10), None);
        assert_eq!(bucket_target(2, 10, 10), Some(2 * BUCKETS_PER_THREAD));
        assert_eq!(bucket_target(32, 11, 10), Some(32 * BUCKETS_PER_THREAD));
        assert_eq!(bucket_target(3, 0, 0), Some(3 * BUCKETS_PER_THREAD));
    }

    // cargo test ipset::par::tests::test_scaled_index_does_not_overflow
    #[test]
    fn test_scaled_index_does_not_overflow() {
        // The case from review: past u32::MAX as a product on 32-bit targets.
        assert_eq!(scaled_index(1023, 5_000_000, 1024), 4_995_117);
        // A product past u64::MAX, so a plain usize multiply would overflow
        // on 64-bit hosts too (and panic in debug builds).
        let big = 1usize << (usize::BITS - 24);
        assert_eq!(
            scaled_index(big - 1, usize::MAX, big),
            usize::MAX - usize::MAX / big - 1
        );
        // Exact cases at the edges.
        assert_eq!(scaled_index(0, 10, 3), 0);
        assert_eq!(scaled_index(2, 10, 3), 6);
        assert_eq!(scaled_index(7, 8, 8), 7);
    }

    // cargo test ipset::par::tests::test_v4_sampled_buckets_balance_skewed_input
    #[test]
    fn test_v4_sampled_buckets_balance_skewed_input() {
        // Everything inside 10.0.0.0/8: fixed /8 buckets would put it all in
        // one bucket.
        let ranges = v4_hosts_in(0x0a00_0000, 24, 100_000);
        let partitioner = sample_partitioner(&ranges, &[], 16);
        assert_eq!(partitioner.bucket_count(), 16);
        assert_balanced(&partitioner, &ranges);
    }

    // cargo test ipset::par::tests::test_v6_sampled_buckets_balance_skewed_input
    #[test]
    fn test_v6_sampled_buckets_balance_skewed_input() {
        // Everything inside 2001:db8::/32.
        let ranges = v6_hosts_in(0x2001_0db8 << 96, 96, 100_000);
        let partitioner = sample_partitioner(&ranges, &[], 16);
        assert_eq!(partitioner.bucket_count(), 16);
        assert_balanced(&partitioner, &ranges);
    }

    // cargo test ipset::par::tests::test_v4_sampled_buckets_count_removes
    #[test]
    fn test_v4_sampled_buckets_count_removes() {
        // Adds low, removes high: the boundaries follow both, in proportion.
        let adds = v4_hosts_in(0x0a00_0000, 24, 30_000);
        let removes = v4_hosts_in(0xc0a8_0000, 16, 10_000);
        let partitioner = sample_partitioner(&adds, &removes, 8);
        assert_eq!(partitioner.bucket_count(), 8);
        let all: Vec<_> = adds.iter().chain(&removes).copied().collect();
        assert_balanced(&partitioner, &all);
        let removal_buckets = (0..8)
            .filter(|&b| {
                partitioner.bucket_range(b).unwrap().start() >= Ipv4Addr::new(192, 168, 0, 0)
            })
            .count();
        assert_eq!(removal_buckets, 2);
    }

    // cargo test ipset::par::tests::test_v6_sampled_buckets_count_removes
    #[test]
    fn test_v6_sampled_buckets_count_removes() {
        let adds = v6_hosts_in(0x2001_0db8 << 96, 96, 10_000);
        let removes = v6_hosts_in(0x2a00 << 112, 112, 30_000);
        let partitioner = sample_partitioner(&adds, &removes, 4);
        let all: Vec<_> = adds.iter().chain(&removes).copied().collect();
        assert_balanced(&partitioner, &all);
    }

    // cargo test ipset::par::tests::test_v4_sample_with_fewer_ranges_than_samples
    #[test]
    fn test_v4_sample_with_fewer_ranges_than_samples() {
        let ranges = v4_hosts_in(0, 32, 10);
        let partitioner = sample_partitioner(&ranges, &[], 4);
        assert_eq!(partitioner.bucket_count(), 4);
    }

    // cargo test ipset::par::tests::test_v6_sample_of_nothing_is_one_bucket
    #[test]
    fn test_v6_sample_of_nothing_is_one_bucket() {
        let partitioner = sample_partitioner::<Ipv6Addr>(&[], &[], 16);
        assert_eq!(partitioner.bucket_count(), 1);
    }

    // cargo test ipset::par::tests::test_v4_sample_of_one_start_is_one_bucket
    #[test]
    fn test_v4_sample_of_one_start_is_one_bucket() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let ranges = vec![IpRange::new(ip, ip); 1_000];
        let partitioner = sample_partitioner(&ranges, &[], 16);
        // Every boundary is the same address: two buckets, one of them empty
        // of ranges.
        assert_eq!(partitioner.boundaries(), [ip]);
    }

    /// Fills a serial and a parallel builder with the same adds and a few
    /// removes, above the parallel threshold.
    fn large_v4_builders() -> (IpSetBuilder<Ipv4Addr>, IpSetBuilder<Ipv4Addr>) {
        let ranges: Vec<_> = random(3)
            .take(PAR_THRESHOLD * 2)
            .map(|r| {
                let start = r as u32;
                IpRange::new(
                    Ipv4Addr::from_bits(start),
                    Ipv4Addr::from_bits(start.saturating_add((r >> 40) as u32 & 0xff)),
                )
            })
            .collect();
        let removes = [
            IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
            IpRange::new(Ipv4Addr::new(200, 0, 0, 0), Ipv4Addr::BROADCAST),
        ];
        let mut serial: IpSetBuilder<Ipv4Addr> = ranges.iter().copied().collect();
        let mut parallel: IpSetBuilder<Ipv4Addr> = ranges.into_par_iter().collect();
        for range in removes {
            serial.remove_range(range);
            parallel.remove_range(range);
        }
        (serial, parallel)
    }

    // cargo test ipset::par::tests::test_v4_par_build_above_threshold
    #[test]
    fn test_v4_par_build_above_threshold() {
        let (serial, parallel) = large_v4_builders();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let set = pool.install(|| parallel.par_build());
        assert_eq!(set, serial.build());
        assert!(set.len() > 1_000);
    }

    // cargo test ipset::par::tests::test_v6_par_build_above_threshold
    #[test]
    fn test_v6_par_build_above_threshold() {
        let ranges = v6_hosts_in(0x2001_0db8 << 96, 40, PAR_THRESHOLD * 2);
        let mut serial: IpSetBuilder<Ipv6Addr> = ranges.iter().copied().collect();
        let mut parallel = IpSetBuilder::new();
        parallel.par_extend(ranges.into_par_iter());
        let hole = IpRange::new(
            Ipv6Addr::from_bits((0x2001_0db8 << 96) | (1 << 39)),
            Ipv6Addr::from_bits((0x2001_0db8 << 96) | ((1 << 40) - 1)),
        );
        serial.remove_range(hole);
        parallel.remove_range(hole);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(3)
            .build()
            .unwrap();
        assert_eq!(pool.install(|| parallel.par_build()), serial.build());
    }

    // cargo test ipset::par::tests::test_v4_par_extend_keeps_existing_entries
    #[test]
    fn test_v4_par_extend_keeps_existing_entries() {
        let ip = |last: u8| Ipv4Addr::new(192, 0, 2, last);
        let mut builder = IpSetBuilder::new();
        builder.add_ip(ip(1));
        builder.remove_ip(ip(5));
        builder.par_extend(vec![IpRange::new(ip(3), ip(9))]);
        builder.par_extend(vec![IpPrefix::new(ip(64), 26).unwrap()]);
        let set = builder.par_build();
        assert_eq!(
            set.ranges(),
            [
                IpRange::new(ip(1), ip(1)),
                IpRange::new(ip(3), ip(4)),
                IpRange::new(ip(6), ip(9)),
                IpRange::new(ip(64), ip(127)),
            ]
        );
    }

    // cargo test ipset::par::tests::test_v6_from_par_iter_of_prefixes
    #[test]
    fn test_v6_from_par_iter_of_prefixes() {
        let prefixes = [
            "2001:db8::/48",
            "2001:db8:1::/48",
            "2001:db8::/64",
            "fe80::/10",
        ];
        let builder: IpSetBuilder<Ipv6Addr> = prefixes
            .par_iter()
            .map(|p| p.parse::<IpPrefix<Ipv6Addr>>().unwrap())
            .collect();
        let serial: IpSetBuilder<Ipv6Addr> = prefixes
            .iter()
            .map(|p| p.parse::<IpPrefix<Ipv6Addr>>().unwrap())
            .collect();
        let set = builder.par_build();
        assert_eq!(set, serial.build());
        assert_eq!(set.len(), 2);
    }
}

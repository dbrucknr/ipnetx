//! Benchmarks for `IpSetBuilder::par_build` (the `rayon` feature) against
//! `IpSetBuilder::build`.
//!
//! Run with:
//!   cargo bench --features rayon --bench par_build
//!
//! Inputs are 1M and 10M pseudo-random prefixes (a fixed xorshift seed, so
//! runs are comparable):
//!   v4/uniform — /24 to /32 anywhere in IPv4.
//!   v4/skewed  — /28 to /32, all inside 10.0.0.0/8.
//!   v6/uniform — /32 to /128 anywhere in IPv6.
//!   v6/skewed  — /48 to /128, all inside 2001:db8::/32.
//!
//! The `par_build` group times only the build: each iteration gets a freshly
//! filled builder. The `ingest` group times filling the builder too:
//! `collect()` + `build()` against a parallel `collect()` + `par_build()`.

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use ipnetx::ipset::IpSetBuilder;
use ipnetx::range::IpRange;
use rayon::prelude::*;
use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// `count` ranges for prefixes of a random address under `base/base_len`,
/// with prefix lengths drawn from `min_len..=max_len`.
fn v4_ranges(
    count: usize,
    base: u32,
    base_len: u32,
    min_len: u32,
    max_len: u32,
) -> Vec<IpRange<Ipv4Addr>> {
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    (0..count)
        .map(|_| {
            let r = rng.next();
            let len = min_len + (r >> 32) as u32 % (max_len - min_len + 1);
            let host = if base_len == 0 {
                r as u32
            } else {
                (r as u32) >> base_len
            };
            let ip = base | host;
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            IpRange::new(
                Ipv4Addr::from_bits(ip & mask),
                Ipv4Addr::from_bits(ip | !mask),
            )
        })
        .collect()
}

fn v6_ranges(
    count: usize,
    base: u128,
    base_len: u32,
    min_len: u32,
    max_len: u32,
) -> Vec<IpRange<Ipv6Addr>> {
    let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
    (0..count)
        .map(|_| {
            let r = (u128::from(rng.next()) << 64) | u128::from(rng.next());
            let len = min_len + (rng.next() % u64::from(max_len - min_len + 1)) as u32;
            let host = if base_len == 0 { r } else { r >> base_len };
            let ip = base | host;
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            IpRange::new(
                Ipv6Addr::from_bits(ip & mask),
                Ipv6Addr::from_bits(ip | !mask),
            )
        })
        .collect()
}

fn bench_pair<A>(c: &mut Criterion, name: &str, ranges: &[IpRange<A>])
where
    A: ipnetx::interfaces::IpAddress + Send + Sync,
{
    let mut group = c.benchmark_group("par_build");
    group.sample_size(10);
    let count = ranges.len();
    group.bench_with_input(
        BenchmarkId::new(format!("build/{name}"), count),
        ranges,
        |b, ranges| {
            b.iter_batched(
                || ranges.iter().copied().collect::<IpSetBuilder<A>>(),
                |builder| black_box(builder.build()),
                BatchSize::PerIteration,
            );
        },
    );
    group.bench_with_input(
        BenchmarkId::new(format!("par_build/{name}"), count),
        ranges,
        |b, ranges| {
            b.iter_batched(
                || ranges.iter().copied().collect::<IpSetBuilder<A>>(),
                |builder| black_box(builder.par_build()),
                BatchSize::PerIteration,
            );
        },
    );
    group.finish();
}

fn bench_par_build(c: &mut Criterion) {
    for count in [1_000_000, 10_000_000] {
        bench_pair(c, "v4/uniform", &v4_ranges(count, 0, 0, 24, 32));
        bench_pair(c, "v4/skewed", &v4_ranges(count, 0x0a00_0000, 8, 28, 32));
        bench_pair(c, "v6/uniform", &v6_ranges(count, 0, 0, 32, 128));
        bench_pair(
            c,
            "v6/skewed",
            &v6_ranges(count, 0x2001_0db8 << 96, 32, 48, 128),
        );
    }
}

fn bench_ingest(c: &mut Criterion) {
    let mut group = c.benchmark_group("ingest");
    group.sample_size(10);
    for count in [1_000_000, 10_000_000] {
        let ranges = v4_ranges(count, 0, 0, 24, 32);
        group.bench_with_input(
            BenchmarkId::new("collect+build/v4/uniform", count),
            &ranges,
            |b, ranges| {
                b.iter(|| black_box(ranges.iter().copied().collect::<IpSetBuilder<_>>().build()))
            },
        );
        group.bench_with_input(
            BenchmarkId::new("par_collect+par_build/v4/uniform", count),
            &ranges,
            |b, ranges| {
                b.iter(|| {
                    black_box(
                        ranges
                            .par_iter()
                            .copied()
                            .collect::<IpSetBuilder<_>>()
                            .par_build(),
                    )
                })
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_par_build, bench_ingest);
criterion_main!(benches);

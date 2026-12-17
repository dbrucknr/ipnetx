# ipnetx

IP address range, prefix, and set operations for IPv4 and IPv6.

[![Crates.io](https://img.shields.io/crates/v/ipnetx.svg)](https://crates.io/crates/ipnetx)
[![Docs.rs](https://docs.rs/ipnetx/badge.svg)](https://docs.rs/ipnetx/latest/ipnetx/)
[![Rust 1.86+](https://img.shields.io/badge/rust-1.86%2B-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![codecov](https://codecov.io/gh/dbrucknr/ipnetx/graph/badge.svg)](https://codecov.io/gh/dbrucknr/ipnetx)
[![CI](https://github.com/dbrucknr/ipnetx/actions/workflows/ci.yml/badge.svg)](https://github.com/dbrucknr/ipnetx/actions/workflows/ci.yml)

---

## What is ipnetx?

Working with IP addresses in network programming often means more than checking
whether two addresses are equal. Real questions look like:

- "Is this IP inside the `10.0.0.0/8` corporate network?"
- "Do any of the ranges in this allow-list overlap with the ranges in this block-list?"
- "I have 50,000 IPs in my firewall rules. Can I reduce them to the minimal set of CIDR prefixes?"

`ipnetx` gives you composable building blocks for answering those questions,
for both IPv4 and IPv6, using the address types already in `std::net`:

| Type | What it represents |
|------|--------------------|
| `IpRange<A>` | A contiguous span of addresses: `10.0.0.0 – 10.255.255.255` |
| `IpPrefix<A>` | A CIDR block: `10.0.0.0/8` |
| `IpSet<A>` | An arbitrary collection of addresses built from any mix of ranges and prefixes |
| `PrefixMatch<A>` | A prefix rule with a length window: "inside `10.0.0.0/8`, `/16` to `/24`" |

> **Background: what is a CIDR prefix?**
>
> A CIDR prefix like `192.168.1.0/24` is shorthand for "all addresses whose
> first 24 bits match `192.168.1`". The number after the `/` is the *prefix
> length* (also called the *mask*). `/24` means 24 fixed bits and 8 free bits,
> giving 2⁸ = 256 addresses. `/32` (IPv4) or `/128` (IPv6) is a single host.
> `/0` covers the entire address space.

---

## Why ipnetx?

The Rust ecosystem already has solid building blocks for IP address work:

- **`std::net`** gives you `Ipv4Addr` and `Ipv6Addr` — address types and nothing else.
- **`ipnet`** adds CIDR prefix and subnet handling and is the right choice if that is all you need.

`ipnetx` picks up where those leave off. The gap it fills is **`IpSet` as a proper mathematical set type** — something no mainstream Rust IP crate implements today. When your problem is not just "does this IP belong to this prefix?" but instead involves combining, subtracting, or inverting collections of addresses, you need set algebra:

| Question | Operation |
|---|---|
| Merge two ACLs without duplicating rules | `union` |
| Which IPs appear in both our network and this threat feed? | `intersection` |
| Everything in the allow-list that isn't also in the block-list | `difference` |
| Every IP *not* covered by this ruleset — for deny-by-default logic | `complement` |

These are the kinds of questions that come up in firewall tooling, BGP route analysis, threat intelligence ingestion, and network auditing. Without set algebra you end up writing nested loops and hoping the edge cases are right. `ipnetx` gives you correct, tested, O(m + n) implementations out of the box.

If you only need to check whether an address or prefix falls inside a CIDR block, `ipnet` is a perfectly fine choice and you may not need this crate. If you need to *combine or compare collections of addresses*, `ipnetx` is built for that.

---

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
ipnetx = "0.3"
```

Or: `cargo add ipnetx`

> **A note on error handling in examples**
>
> All code snippets below use `.unwrap()` for brevity. In production code,
> handle errors explicitly — propagate with `?`, match on `Result`/`Option`,
> or use a crate like [`anyhow`](https://docs.rs/anyhow) for ergonomic error
> context. The only fallible constructors in this crate are `IpPrefix::new`
> (rejects out-of-range masks), `PrefixMatch::new` (rejects invalid length
> windows) and `.parse()` on `IpPrefix`/`IpRange` (rejects malformed strings);
> the set operations themselves are infallible.

---

## IpRange — working with address spans

An `IpRange` is the simplest primitive: a start address and an end address,
both inclusive. Any two addresses of the same family form a valid range as long
as `start <= end`.

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

// Create a range covering 10.0.0.0 through 10.0.0.255
let range = IpRange::new(
    Ipv4Addr::new(10, 0, 0, 0),
    Ipv4Addr::new(10, 0, 0, 255),
);

assert!(range.is_valid());
assert_eq!(range.start(), Ipv4Addr::new(10, 0, 0, 0));
assert_eq!(range.end(),   Ipv4Addr::new(10, 0, 0, 255));
```

### Parsing from a string

Use `.parse()` to create an `IpRange` from a string. The separator is `..`
(two dots) — the same token that `Display` produces, so a round-trip always
reconstructs the original string. The separator is unambiguous for IPv6 because
no valid IPv6 address contains consecutive dots.

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
use ipnetx::range::IpRange;

// IPv4 — parse, then verify the round-trip
let r: IpRange<Ipv4Addr> = "10.0.0.0..10.0.0.255".parse().unwrap();
assert_eq!(r.start(), Ipv4Addr::new(10, 0, 0,   0));
assert_eq!(r.end(),   Ipv4Addr::new(10, 0, 0, 255));
assert_eq!(r.to_string(), "10.0.0.0..10.0.0.255");

// IPv6 — works identically
let r6: IpRange<Ipv6Addr> = "2001:db8::1..2001:db8::ff".parse().unwrap();
assert!(r6.is_valid());

// Wrong separator → error
assert!("10.0.0.0-10.0.0.255".parse::<IpRange<Ipv4Addr>>().is_err());
// Bad address → error
assert!("999.0.0.0..10.0.0.255".parse::<IpRange<Ipv4Addr>>().is_err());
```

### Containment

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

let range = IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));

assert!(range.contains(Ipv4Addr::new(10, 0, 0,   1)));  // inside
assert!(range.contains(Ipv4Addr::new(10, 0, 0,   0)));  // start — inclusive
assert!(range.contains(Ipv4Addr::new(10, 0, 0, 255)));  // end — inclusive
assert!(!range.contains(Ipv4Addr::new(10, 0, 1,  0)));  // just outside
```

### Overlap

Two ranges overlap if they share at least one address. Ranges that merely
*touch* at a single boundary point are still considered overlapping.

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

let a = IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 10));
let b = IpRange::new(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 20));
let c = IpRange::new(Ipv4Addr::new(10, 0, 1, 0), Ipv4Addr::new(10, 0, 1, 255));

assert!(a.overlaps(&b));   // share addresses 5–10
assert!(!a.overlaps(&c));  // completely separate
```

### Converting a range to CIDR prefixes

A contiguous range of addresses can always be expressed as one or more CIDR
prefixes. If the range happens to be exactly CIDR-aligned (power-of-two size,
aligned start), it collapses to a single prefix.

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

// Aligned range → exactly one prefix
let aligned = IpRange::new(
    Ipv4Addr::new(192, 168, 1,   0),
    Ipv4Addr::new(192, 168, 1, 255),
);
let prefixes = aligned.prefixes();
assert_eq!(prefixes.len(), 1);
assert_eq!(prefixes[0].mask(), 24);  // 192.168.1.0/24

// Unaligned range → multiple prefixes
let unaligned = IpRange::new(
    Ipv4Addr::new(10, 0, 0,   1),
    Ipv4Addr::new(10, 0, 0, 254),
);
assert!(unaligned.prefixes().len() > 1);
```

Use `prefix()` (singular) when you only want to know *whether* the range is
already a single CIDR block, without allocating the full list:

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

let aligned = IpRange::new(
    Ipv4Addr::new(10, 0, 0, 0),
    Ipv4Addr::new(10, 0, 0, 255),
);
let not_aligned = IpRange::new(
    Ipv4Addr::new(10, 0, 0, 1),
    Ipv4Addr::new(10, 0, 0, 10),
);

assert!(aligned.prefix().is_some());      // 10.0.0.0/24
assert!(not_aligned.prefix().is_none());  // not CIDR-aligned
```

### Invalid ranges

A range where `start > end` is considered invalid. `IpRange::new` always
succeeds — validity is checked lazily by `is_valid()`. Invalid ranges are
treated as empty by all operations.

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;

let bad = IpRange::new(
    Ipv4Addr::new(10, 0, 0, 255),
    Ipv4Addr::new(10, 0, 0,   0),  // end < start
);

assert!(!bad.is_valid());
assert!(!bad.contains(Ipv4Addr::new(10, 0, 0, 1)));
assert!(bad.prefixes().is_empty());
```

### IPv6

Every method works identically for IPv6. Swap `Ipv4Addr` for `Ipv6Addr`:

```rust
use std::net::Ipv6Addr;
use ipnetx::range::IpRange;

let range = IpRange::new(
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0000),
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xffff),
);

assert!(range.is_valid());
assert!(range.contains(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x1234)));
```

---

## IpPrefix — working with CIDR blocks

An `IpPrefix` pairs an IP address with a prefix length. The constructor
validates the mask length but does **not** zero host bits — `192.168.1.100/24`
is a valid prefix. Use `masked()` to get the canonical network address form.

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

// Ok: mask 24 is within [0, 32] for IPv4
let prefix = IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap();

// Err: mask 33 exceeds 32 bits
assert!(IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 33).is_err());
```

### Parsing from a string

Use `.parse()` to create an `IpPrefix` from the standard `"<address>/<length>"`
notation. Host bits in the address are preserved just like `IpPrefix::new` —
`"192.168.1.100/24"` parses successfully. Use `.masked()` on the result if you
need the canonical network-address form.

```rust
use std::net::{Ipv4Addr, Ipv6Addr};
use ipnetx::prefix::IpPrefix;

// IPv4 — parse, then verify the round-trip
let p: IpPrefix<Ipv4Addr> = "192.168.1.0/24".parse().unwrap();
assert_eq!(p.ip(),   Ipv4Addr::new(192, 168, 1, 0));
assert_eq!(p.mask(), 24);
assert_eq!(p.to_string(), "192.168.1.0/24");

// IPv6 — works identically
let p6: IpPrefix<Ipv6Addr> = "2001:db8::/32".parse().unwrap();
assert_eq!(p6.mask(), 32);

// Missing '/' → error
assert!("192.168.1.0".parse::<IpPrefix<Ipv4Addr>>().is_err());
// Mask out of range → error
assert!("192.168.1.0/33".parse::<IpPrefix<Ipv4Addr>>().is_err());
```

### Containment

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let prefix = IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap();

assert!(prefix.contains(Ipv4Addr::new(192, 168, 1,   0)));  // network address
assert!(prefix.contains(Ipv4Addr::new(192, 168, 1, 255)));  // broadcast address
assert!(prefix.contains(Ipv4Addr::new(192, 168, 1,  50)));  // somewhere in the middle
assert!(!prefix.contains(Ipv4Addr::new(192, 168, 2,   0))); // different /24
```

### Converting a prefix to a range

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let prefix = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
let range = prefix.to_range();

assert_eq!(range.start(), Ipv4Addr::new(10,   0, 0,   0));
assert_eq!(range.end(),   Ipv4Addr::new(10, 255, 255, 255));
```

### Masking host bits

If you receive a prefix like `192.168.1.100/24` (a host address with a mask
attached) and want the canonical network address `192.168.1.0/24`, use
`masked()`:

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let sloppy  = IpPrefix::new(Ipv4Addr::new(192, 168, 1, 100), 24).unwrap();
let clean   = sloppy.masked();

assert_eq!(clean.ip(),  Ipv4Addr::new(192, 168, 1, 0));
assert_eq!(clean.mask(), 24);
```

### Checking for a single host

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let host    = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 1), 32).unwrap();
let network = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();

assert!(host.is_single_ip());
assert!(!network.is_single_ip());
```

### Overlap between prefixes

Two CIDR prefixes either nest (one is a sub-prefix of the other) or are
completely disjoint — they cannot partially overlap the way arbitrary ranges can.

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let slash8  = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0),  8).unwrap();
let slash24 = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();
let other   = IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap();

assert!(slash8.overlaps(&slash24));   // /24 is nested inside /8
assert!(slash24.overlaps(&slash8));   // symmetric
assert!(!slash8.overlaps(&other));    // completely separate
```

### IPv6

```rust
use std::net::Ipv6Addr;
use ipnetx::prefix::IpPrefix;

// 2001:db8::/32 — the documentation prefix (RFC 3849)
let prefix = IpPrefix::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32).unwrap();

assert!(prefix.contains(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
assert!(!prefix.contains(Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 0)));
```

### Prefix containment

`contains` asks about one address. `covers` asks whether another prefix lies
entirely inside this one: it must be at least as long and share the leading
bits. A prefix covers itself, and host bits are ignored.

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;

let wide = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
let narrow = IpPrefix::new(Ipv4Addr::new(10, 1, 2, 0), 24).unwrap();

assert!(wide.covers(&narrow));
assert!(!narrow.covers(&wide)); // unlike `overlaps`, direction matters
```

---

## PrefixMatch — a prefix with a length window

`IpSet` answers *address-coverage* questions, and it merges touching ranges to
do so: a set holding `10.0.0.0/25` and `10.0.0.128/25` "covers" `10.0.0.0/24`.
A filter or access rule often asks a different question — *is this block inside
that prefix, and is its length acceptable?* — where the two /25s must **not**
combine into a /24. `PrefixMatch` is that primitive: one prefix plus an
inclusive window of prefix lengths.

```rust
use std::net::Ipv4Addr;
use ipnetx::{prefix::IpPrefix, prefix_match::PrefixMatch};

let ten = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
// Anything inside 10.0.0.0/8 whose length is between /16 and /24.
let entry = PrefixMatch::new(ten, 16, 24).unwrap();

let block = |b, len| IpPrefix::new(Ipv4Addr::new(10, b, 0, 0), len).unwrap();
assert!(entry.matches(block(1, 16)));
assert!(entry.matches(block(1, 24)));
assert!(!entry.matches(block(1, 25)));  // longer than the window
assert!(entry.covers(block(1, 25)));    // …but still inside 10.0.0.0/8
```

* **`covers`** — the candidate is inside the entry's prefix; the window is ignored.
* **`matches`** — covers *and* the candidate's length is within `min_len..=max_len`.

| Constructor | Lengths accepted, for a prefix of length `p` |
|---|---|
| `PrefixMatch::exact(prefix)` | `p` only |
| `PrefixMatch::or_longer(prefix)` | `p` through the address width |
| `PrefixMatch::new(prefix, min, max)` | `min..=max` |

`new` requires `p ≤ min ≤ max ≤ address width` and returns an
[`InvalidLengthRange`](prefix_match::InvalidLengthRange) otherwise. The bounds
are plain numbers; if you are translating from a configuration syntax, mapping
it onto them is up to you.

---

## IpSet — working with sets of addresses

`IpSet` is for when you have an arbitrary collection of ranges and prefixes and
need to answer membership or overlap questions efficiently. You build one through
`IpSetBuilder`, which accepts ranges and prefixes in any order, then call
`build()` to get a normalized, immutable `IpSet`.

Normalization means `build()` sorts all ranges by start address and merges
any that are adjacent or overlapping. The result is always a minimal list of
non-overlapping ranges, which makes binary-search lookups possible.

### Building a set

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::range::IpRange;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();

// Add a /8 block
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());

// Add a separate /16
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap());

// Add an arbitrary range
builder.add_range(IpRange::new(
    Ipv4Addr::new(172, 16, 0, 0),
    Ipv4Addr::new(172, 31, 255, 255),
));

let set = builder.build();
assert_eq!(set.len(), 3); // three disjoint ranges, stored in sorted order
```

### Adding and removing individual IPs

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());

// Punch a hole: remove a single IP from the middle of the range
builder.remove_ip(Ipv4Addr::new(10, 0, 0, 100));

let set = builder.build();

assert!(!set.contains_ip(Ipv4Addr::new(10, 0, 0, 100))); // removed
assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0,  99)));  // still present
assert!(set.contains_ip(Ipv4Addr::new(10, 0, 0, 101)));  // still present
assert_eq!(set.len(), 2); // split into [0..99] and [101..255]
```

### Combining and subtracting whole sets while building

`add_ipset` and `remove_ipset` let you merge or subtract an entire `IpSet` into
a builder in one call. This is useful when you have pre-built sets you want to
compose — for example, starting from a known set of prefixes and then carving
out reserved blocks.

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

// Build the RFC 1918 private address space.
let mut b = IpSetBuilder::<Ipv4Addr>::new();
b.add_prefix(IpPrefix::new(Ipv4Addr::new(10,  0,  0, 0),  8).unwrap());
b.add_prefix(IpPrefix::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap());
b.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap());
let private = b.build();

// Reserve a /24 for infrastructure — build it as its own set.
let mut rb = IpSetBuilder::<Ipv4Addr>::new();
rb.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
let reserved = rb.build();

// Compose: start from all private space, then carve out the reserved block.
let mut pool = IpSetBuilder::<Ipv4Addr>::new();
pool.add_ipset(&private);     // absorbs all three RFC 1918 ranges
pool.remove_ipset(&reserved); // punches out 10.0.0.0/24

let usable = pool.build();
assert!(!usable.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));  // reserved
assert!(usable.contains_ip(Ipv4Addr::new(10, 0, 1, 1)));   // still usable
```

### Membership queries

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::range::IpRange;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
let set = builder.build();

// Single IP lookup — O(log n)
assert!(set.contains_ip(Ipv4Addr::new(10, 42, 0, 1)));
assert!(!set.contains_ip(Ipv4Addr::new(11, 0, 0, 1)));

// Range containment — the entire range must fit inside a single stored range
let inner = IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255));
let outer = IpRange::new(Ipv4Addr::new(9, 0, 0, 0),  Ipv4Addr::new(10, 0, 0, 255));

assert!(set.contains_range(inner));  // fully inside 10/8
assert!(!set.contains_range(outer)); // starts before 10/8 — not contained

// Prefix containment — host bits are ignored; same single-range rule as above
let inside = IpPrefix::new(Ipv4Addr::new(10, 1, 2, 3), 24).unwrap();
let too_wide = IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 7).unwrap();

assert!(set.contains_prefix(inside));     // 10.1.2.0/24 is inside 10/8
assert!(!set.contains_prefix(too_wide));  // 10/7 extends past 10/8
```

### Overlap between two sets

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut allow = IpSetBuilder::<Ipv4Addr>::new();
allow.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
let allow_set = allow.build();

let mut block = IpSetBuilder::<Ipv4Addr>::new();
block.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap()); // inside allow
let block_set = block.build();

let mut clean = IpSetBuilder::<Ipv4Addr>::new();
clean.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()); // outside allow
let clean_set = clean.build();

assert!(allow_set.overlaps_ip_set(&block_set));  // conflict — 10/24 is inside 10/8
assert!(!allow_set.overlaps_ip_set(&clean_set)); // no conflict
```

### Inspecting a set

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap());
let set = builder.build();

// Iterate over the stored ranges
for range in set.ranges() {
    println!("{} – {}", range.start(), range.end());
}

// Decompose back to CIDR prefixes
for prefix in set.prefixes() {
    println!("{}/{}", prefix.ip(), prefix.mask());
}
```

### Iterating over a set

`IpSet` implements `IntoIterator`, so you can use it directly in `for` loops
and chain it with standard iterator adapters — no need to call `.ranges()` first.

```rust
use std::net::Ipv4Addr;
use ipnetx::range::IpRange;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_range(IpRange::new(Ipv4Addr::new(10,  0, 0, 0), Ipv4Addr::new(10,  0, 0, 255)));
builder.add_range(IpRange::new(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(192, 168, 1, 255)));
let set = builder.build();

// Borrow — yields &IpRange<A>, set is still usable afterwards.
for range in &set {
    println!("{} – {}", range.start(), range.end());
}

// Iterator adapters work directly on &set.
let starts: Vec<Ipv4Addr> = (&set).into_iter().map(|r| r.start()).collect();
assert_eq!(starts[0], Ipv4Addr::new(10, 0, 0, 0));
assert_eq!(starts[1], Ipv4Addr::new(192, 168, 1, 0));

// Consuming — moves the set, yields IpRange<A> by value.
let ranges: Vec<IpRange<Ipv4Addr>> = set.into_iter().collect();
assert_eq!(ranges.len(), 2);
```

### Overlapping inputs are merged automatically

You don't need to pre-sort or de-duplicate your inputs — `build()` handles it:

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0),  8).unwrap()); // 10/8
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap()); // 10.0.0/24 — inside 10/8
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 16).unwrap()); // 10.0/16 — also inside 10/8

let set = builder.build();
assert_eq!(set.len(), 1); // all three collapse into a single 10/8 range
```

### IPv6

```rust
use std::net::Ipv6Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv6Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32).unwrap());
let set = builder.build();

assert!(set.contains_ip(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
assert!(!set.contains_ip(Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 0)));
```

### Set algebra

`IpSet` supports four mathematical set operations. All four return a new,
normalized `IpSet` and are infallible — no `unwrap` required on the result.

**Union** — every address in either set:

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
let a = b1.build();

let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
b2.add_prefix(IpPrefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
let b = b2.build();

let u = a.union(&b);
assert!(u.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));       // from a
assert!(u.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));    // from b
assert_eq!(u.len(), 2);                                    // two disjoint ranges
```

**Intersection** — only addresses present in both sets:

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
let a = b1.build(); // 10.0.0.0 – 10.255.255.255

let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
b2.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
let b = b2.build(); // 10.0.0.0 – 10.0.0.255

let inter = a.intersection(&b);
assert!(inter.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));   // in both
assert!(!inter.contains_ip(Ipv4Addr::new(10, 0, 1, 1)));  // only in a
```

**Difference** — addresses in `a` but not in `b`:

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut b1 = IpSetBuilder::<Ipv4Addr>::new();
b1.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
let a = b1.build();

let mut b2 = IpSetBuilder::<Ipv4Addr>::new();
b2.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap());
let b = b2.build();

let diff = a.difference(&b);
assert!(!diff.contains_ip(Ipv4Addr::new(10, 0, 0, 1))); // carved out by b
assert!(diff.contains_ip(Ipv4Addr::new(10, 0, 1, 1)));  // still in a
```

**Complement** — every address *not* in the set. For IPv4 this covers the
entire `0.0.0.0/0` space minus `self`; for IPv6 it covers `::/0` minus `self`.

```rust
use std::net::Ipv4Addr;
use ipnetx::prefix::IpPrefix;
use ipnetx::ipset::IpSetBuilder;

let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix(IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap());
let a = builder.build();

let c = a.complement();
assert!(!c.contains_ip(Ipv4Addr::new(10, 0, 0, 1)));    // was in a
assert!(c.contains_ip(Ipv4Addr::new(192, 168, 1, 1)));  // not in a

// a and its complement are disjoint and together cover the whole space
assert!(a.intersection(&c).is_empty());
assert_eq!(a.union(&c).len(), 1); // merges into 0.0.0.0/0
```

### Cardinality and subset tests

**`count()`** returns the total number of individual IP addresses in the set
as a `u128` (large enough to represent an entire IPv6 address space exactly):

```rust
use std::net::Ipv4Addr;
use ipnetx::ipset::IpSetBuilder;
use ipnetx::range::IpRange;

let mut b = IpSetBuilder::<Ipv4Addr>::new();
b.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 9)));   // 10
b.add_range(IpRange::new(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(192, 168, 1, 4))); // 5
let set = b.build();

assert_eq!(set.count(), 15);
assert_eq!(set.len(), 2);  // two ranges, but 15 addresses total
```

**`is_subset_of`** and **`is_superset_of`** — test containment between sets.
An empty set is a subset of every set:

```rust
use std::net::Ipv4Addr;
use ipnetx::ipset::IpSetBuilder;
use ipnetx::range::IpRange;

let mut ba = IpSetBuilder::<Ipv4Addr>::new();
ba.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 0, 255)));
let a = ba.build(); // wider range

let mut bb = IpSetBuilder::<Ipv4Addr>::new();
bb.add_range(IpRange::new(Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 0, 0, 100)));
let b = bb.build(); // narrower range, fully inside a

assert!(b.is_subset_of(&a));    // b ⊆ a
assert!(a.is_superset_of(&b));  // a ⊇ b
assert!(!a.is_subset_of(&b));   // a is strictly larger
```

### Collecting from iterators

`IpSetBuilder` implements `FromIterator` for both `IpRange` and `IpPrefix`,
so you can build a set from any iterator using `.collect()`:

```rust
use std::net::Ipv4Addr;
use ipnetx::ipset::IpSetBuilder;
use ipnetx::prefix::IpPrefix;
use ipnetx::range::IpRange;

// From a Vec of ranges
let ranges = vec![
    IpRange::new(Ipv4Addr::new(10, 0, 0, 0),    Ipv4Addr::new(10, 0, 0, 255)),
    IpRange::new(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(192, 168, 1, 255)),
];
let set = ranges.into_iter().collect::<IpSetBuilder<Ipv4Addr>>().build();
assert_eq!(set.len(), 2);

// From a Vec of prefixes — useful when loading CIDR lists from config
let prefixes = vec![
    IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
    IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
];
let set = prefixes.into_iter().collect::<IpSetBuilder<Ipv4Addr>>().build();
assert!(set.contains_ip(Ipv4Addr::new(10, 1, 2, 3)));
assert!(set.contains_ip(Ipv4Addr::new(192, 168, 1, 100)));
```

### Combining many sets at once

`IpSet::union_all` merges any number of sets in O(N log k) — a balanced tree
of pairwise merges — where folding with `union` costs O(k·N) because it
rewrites the growing result once per set:

```rust
use std::net::Ipv4Addr;
use ipnetx::ipset::{IpSet, IpSetBuilder};
use ipnetx::prefix::IpPrefix;

let set = |s: &str| -> IpSet<Ipv4Addr> {
    [s.parse::<IpPrefix<Ipv4Addr>>().unwrap()].into_iter().collect::<IpSetBuilder<_>>().build()
};
let feeds = vec![set("10.0.0.0/24"), set("10.0.1.0/24"), set("192.168.0.0/16")];
let all = IpSet::union_all(&feeds);
assert_eq!(all.len(), 2); // 10.0.0.0/23 and 192.168.0.0/16
```

When the sets are already in address order and don't overlap — for example,
one per slice of the address space — `IpSet::from_disjoint_parts` joins them in
O(N), merging only where one part ends right before the next begins. It
returns a `DisjointPartsError` if a part starts at or before the end of the
part before it.

### Partitioning the address space

A `Partitioner` cuts the address space into contiguous buckets at boundary
addresses. `split` cuts a range at the boundaries it crosses, so you can route
every input range to its bucket, build each bucket independently (on separate
threads, processes or machines), and join the results with
`from_disjoint_parts`. The result is the same set a single builder produces:

```rust
use std::net::Ipv4Addr;
use ipnetx::ipset::{IpSet, IpSetBuilder};
use ipnetx::partition::Partitioner;
use ipnetx::range::IpRange;

let inputs = [
    IpRange::new(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
    IpRange::new(Ipv4Addr::new(100, 0, 0, 0), Ipv4Addr::new(200, 0, 0, 0)), // crosses 128.0.0.0
];

let partitioner = Partitioner::new([Ipv4Addr::new(64, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)]);
assert_eq!(partitioner.bucket_count(), 3);

let mut buckets: Vec<IpSetBuilder<Ipv4Addr>> =
    (0..partitioner.bucket_count()).map(|_| IpSetBuilder::new()).collect();
for range in inputs {
    for (bucket, piece) in partitioner.split(range) {
        buckets[bucket].add_range(piece);
    }
}
let joined = IpSet::from_disjoint_parts(buckets.into_iter().map(IpSetBuilder::build)).unwrap();

assert_eq!(joined, inputs.into_iter().collect::<IpSetBuilder<_>>().build());
```

Removals work the same way: split them with the same partitioner and queue
each piece on its bucket's builder.

### Building large sets on all cores (`rayon` feature)

With the optional `rayon` feature, `IpSetBuilder` can ingest from a parallel
iterator and build on every core:

```toml
[dependencies]
ipnetx = { version = "0.3", features = ["rayon"] }
```

- `par_extend` / `collect()` from a rayon `ParallelIterator` of `IpRange`s or
  `IpPrefix`es fills one builder per worker, so parsing and the builder's
  merge-as-it-grows work run in parallel.
- `par_build()` returns exactly what `build()` returns. It samples the pending
  ranges to pick bucket boundaries (so data concentrated in `10.0.0.0/8` or
  `2000::/3` still spreads evenly), splits every add and remove at those
  boundaries, builds the buckets in parallel and joins them with
  `IpSet::from_disjoint_parts`. Below about 65 000 pending ranges, or on a
  single-threaded pool, it simply calls `build()`.

```rust,ignore
use std::net::Ipv4Addr;
use ipnetx::ipset::IpSetBuilder;
use ipnetx::prefix::IpPrefix;
use rayon::prelude::*;

let lines: Vec<String> = load_feed(); // millions of "a.b.c.d/len" lines
let mut builder: IpSetBuilder<Ipv4Addr> = lines
    .par_iter()
    .filter_map(|line| line.parse::<IpPrefix<Ipv4Addr>>().ok())
    .collect();
builder.remove_prefix("10.0.0.0/8".parse().unwrap()); // removals still win
let set = builder.par_build();
```

For 10 million random IPv4 prefixes on a 32-core machine, a parallel
`collect()` plus `par_build()` was about 4–5× faster than `collect()` plus
`build()` (about 100 ms against 490 ms on a quiet run). Below about a million
ranges, or with only a couple of threads, the gain is smaller; see
`benchmarks/par_build.rs` to measure on your own hardware.

---

## Performance

All operations are designed to scale predictably. The table below shows measured
times across three set sizes so the scaling behaviour is visible, not just a
single snapshot. Every benchmark set holds exactly 100, 1 000 or 10 000 *stored*
ranges: ranges are separated by gaps so normalization cannot merge them, and the
benchmark harness asserts the stored-range count.

| Operation | Complexity | 100 ranges | 1 000 ranges | 10 000 ranges | Takeaway |
|---|---|---|---|---|---|
| `contains_ip` | O(log n) | ~5.5 ns | ~8.9 ns | ~14.2 ns | ~1.6× per 10× more ranges — the log growth is visible but tiny |
| `contains_prefix` (IPv4) | O(log n) | ~6.8 ns | ~10.1 ns | ~15.8 ns | Same binary search as `contains_ip`, plus one prefix → range conversion |
| `contains_prefix` (IPv6) | O(log n) | ~18 ns | ~21 ns | ~27 ns | 128-bit comparisons cost more than IPv4, same growth shape |
| `build` (adds only) | O(n log n) | ~580 ns | ~3.3 µs | ~30 µs | ~5–9× per 10× more ranges (input is reverse-sorted, so real sort work) |
| `build` (with removals) | O((n+k) log(n+k)) | ~1.3 µs | ~7.0 µs | ~63 µs | ~2× over adds-only for a 50% removal rate; removals are O(1) at call time |
| `union` | O(m + n) | ~520 ns | ~4.3 µs | ~45 µs | Linear: ~10× per 10× more ranges |
| `intersection` | O(m + n) | ~420 ns | ~2.6 µs | ~25 µs | Linear two-pointer walk |
| `difference` | O(m + n) | ~390 ns | ~1.9 µs | ~18 µs | Linear two-pointer walk |
| `complement` | O(n) | ~350 ns | ~1.3 µs | ~13 µs | Single pass over stored ranges |
| `count` | O(n) | ~125 ns | ~1.2 µs | ~12 µs | Single summation pass |

`contains_prefix` is a clarity-oriented convenience over
`contains_range(prefix.to_range())`; the two benchmark identically, so choose
whichever reads better at the call site.

**`prefixes()` — alignment sensitivity**

`prefixes()` decomposes each stored range into the minimal covering set of CIDR
prefixes. An aligned range (power-of-two size, aligned start) produces exactly
one prefix; a maximally unaligned range like `*.1..*.254` fans out to 14. That
fan-out makes alignment the dominant factor in cost:

| Case | 1 range | 100 ranges | 1 000 ranges | 10 000 ranges |
|---|---|---|---|---|
| aligned (1 prefix per range) | ~27 ns | ~4.0 µs | ~36 µs | ~350 µs |
| unaligned (14 prefixes per range) | ~143 ns | ~16.5 µs | ~158 µs | ~1.6 ms |

Cost is linear in the number of stored ranges for both cases. Unaligned data
costs roughly 4–5× the aligned case — the 14× prefix fan-out is partly offset by
the fixed per-range overhead (allocation and iteration) that both cases pay.

> Measurements taken on a MacBook Pro M2 Max, release profile, with the `IpSet`
> code first released in `ipnetx v0.3.1`.
> Times reflect data that fits comfortably in CPU cache — a realistic scenario
> for most workloads. At BGP-table scale (~900k routes) the bottleneck shifts
> to memory bandwidth rather than compute.
>
> *Correction:* figures published up to v0.3.0 showed `union`, `intersection`,
> `difference` and `complement` as flat across set sizes. Those benchmarks built
> their input from back-to-back /24 blocks, which `build()` merges into a single
> stored range, so they were measuring a one-element set. The numbers above come
> from sets with gaps and are the ones to trust.

To run the benchmarks on your own hardware:

```sh
cargo bench
```

The full criterion report (including per-run history and regression detection)
lands at `target/criterion/report/index.html`. Benchmark source is in
[`benchmarks/ipset.rs`](benchmarks/ipset.rs).

---

## Ecosystem

`ipnetx` reasons about *regions* of IP address space as mathematical sets —
union, intersection, difference, complement. Once you have a set, a natural
next question is: **given a single IP address, which prefix in this set matches
it most specifically?**

That is the job of [`routemap`](https://crates.io/crates/routemap) — an
in-memory longest-prefix-match table that uses `IpPrefix<A>` from `ipnetx` as
its key type. The two crates are designed to compose: use `ipnetx` to aggregate
and normalise your prefix data, then load the result into a `RouteMap` for
per-address classification at speed.

```rust,ignore
use std::net::Ipv4Addr;
use ipnetx::ipset::IpSetBuilder;
use ipnetx::prefix::IpPrefix;
use routemap::RouteMap;

// Use ipnetx to aggregate raw prefixes into a minimal covering set.
// The /16 is redundant — ipnetx deduplicates it during build().
let mut builder = IpSetBuilder::<Ipv4Addr>::new();
builder.add_prefix("10.0.0.0/8".parse::<IpPrefix<Ipv4Addr>>().unwrap());
builder.add_prefix("10.20.0.0/16".parse::<IpPrefix<Ipv4Addr>>().unwrap());
let set = builder.build();
assert_eq!(set.len(), 1); // collapsed to a single 10/8

// Load the aggregated prefixes into routemap for LPM classification.
let table: RouteMap<Ipv4Addr, &str> = set
    .prefixes()
    .into_iter()
    .map(|p| (p, "datacenter"))
    .collect();

assert_eq!(
    table.longest_match("10.20.5.1".parse().unwrap()),
    Some(&"datacenter")
);
```

---

## API reference

Full documentation is available on [docs.rs/ipnetx](https://docs.rs/ipnetx).

---

## License

MIT — see [LICENSE](LICENSE).

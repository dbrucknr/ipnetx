//! A compact, canonical, versioned binary encoding for [`IpSet`].
//!
//! Use it to move sets between processes and machines, or to cache them on
//! disk. Union is associative, commutative and idempotent, so encoded sets
//! can be combined map-reduce style: workers build partial sets, encode them,
//! and a reducer decodes and unions them in any order, retrying freely.
//!
//! This is not a Serde format and has no dependencies. It is a fixed,
//! documented byte layout that any language can read and write.
//!
//! # API
//!
//! | Method | Purpose |
//! |---|---|
//! | [`IpSet::encode`] | Encode into a new `Vec<u8>` |
//! | [`IpSet::encode_into`] | Encode into any [`Write`] |
//! | [`IpSet::encoded_len`] | Exact encoded size, without encoding |
//! | [`IpSet::decode`] | Decode a complete byte slice |
//! | [`IpSet::decode_from`] | Decode one set from any [`Read`] |
//!
//! ```
//! use std::net::Ipv4Addr;
//! use ipnetx::ipset::{IpSet, IpSetBuilder};
//! use ipnetx::prefix::IpPrefix;
//!
//! let mut builder = IpSetBuilder::<Ipv4Addr>::new();
//! builder.add_prefix("10.0.0.0/8".parse::<IpPrefix<Ipv4Addr>>().unwrap());
//! builder.add_prefix("192.168.0.0/16".parse::<IpPrefix<Ipv4Addr>>().unwrap());
//! let set = builder.build();
//!
//! let bytes = set.encode();
//! assert_eq!(bytes.len(), set.encoded_len());
//! assert_eq!(IpSet::<Ipv4Addr>::decode(&bytes).unwrap(), set);
//! ```
//!
//! # Format, version 1
//!
//! Integers are unsigned [LEB128] varints unless stated otherwise: seven
//! value bits per byte, least significant group first, high bit set on every
//! byte but the last.
//!
//! | Field | Size | Value |
//! |---|---|---|
//! | magic | 4 bytes | `49 50 4E 58` (ASCII `IPNX`) |
//! | version | 1 byte | `01` |
//! | family | 1 byte | `04` for IPv4, `06` for IPv6 |
//! | count | varint, at most 64 bits | number of ranges |
//! | ranges | `count` × 2 values | each range in address order, in the family's layout |
//!
//! **The per-range layout depends on the family byte.** IPv4 stores each
//! range as two plain varints. IPv6 stores two values in a trailing-zero
//! form, because IPv6 data is mostly aligned prefixes whose sizes and gaps
//! are large powers of two, which plain varints store in up to 19 bytes.
//!
//! ## IPv4 ranges (family `04`)
//!
//! Each range `[start, end]` is two varints of at most 32 bits:
//!
//! - `gap`: for the first range, `start` itself. For every later range,
//!   `start − (previous end + 2)`. Ranges in an `IpSet` never touch, so a
//!   later range starts at least two past the previous end, and `gap` is the
//!   number of addresses beyond that minimum.
//! - `span`: `end − start`, the range's length minus one.
//!
//! ## IPv6 ranges (family `06`)
//!
//! Each range `[start, end]` is two values:
//!
//! - `gap`: for the first range, `start` itself (0 or more). For every later
//!   range, `start − (previous end + 1)`, the number of addresses between the
//!   two ranges, which is at least 1 because ranges never touch.
//! - `length`: `end − start + 1`, from 1 to 2¹²⁸.
//!
//! Using the gap and the length themselves rather than "minus one" forms
//! keeps aligned prefixes as powers of two: a /48 has length 2⁸⁰, and the
//! gap between two aligned prefixes is a multiple of the smaller one's size.
//!
//! A value `v` from 0 to 2¹²⁸ is written as one byte `tz` followed by a
//! varint `mantissa`:
//!
//! | `v` | `tz` | `mantissa` | Bytes |
//! |---|---|---|---|
//! | 0 | 0 | 0 | `00 00` |
//! | 1 to 2¹²⁸ − 1 | trailing zero bits of `v`, 0 to 127 | `v >> tz`, odd, below 2¹²⁸⁻ᵗᶻ | 1 + 1 to 19 |
//! | 2¹²⁸ (only the length of the full space) | 128 | 1 | `80 01` |
//!
//! `tz` is a single byte, not a varint: it is at most 128, so it always
//! fits, a varint would never be shorter (and would take two bytes for 128),
//! and a fixed byte keeps the canonical rule to a range check. Any aligned
//! prefix length or power-of-two gap costs two bytes: `tz`, then mantissa
//! `01`. A single unaligned address costs one byte more than as an IPv4
//! varint would (`00 01` for length 1).
//!
//! A decoder rejects `tz` above 128, an even mantissa other than the `00 00`
//! zero, a `tz` of 128 with a mantissa other than 1, a mantissa of
//! `128 − tz` bits or more, a zero length, and a zero gap anywhere but the
//! first range.
//!
//! ## Golden examples
//!
//! `{10.0.0.0/24, 10.0.2.0/24}` encodes to 17 bytes:
//!
//! ```text
//! 49 50 4E 58  01  04  02          magic, version 1, IPv4, 2 ranges
//! 80 80 80 50  FF 01               gap 167772160 (10.0.0.0), span 255
//! FF 01        FF 01               gap 255 (10.0.2.0 − 10.0.1.1), span 255
//! ```
//!
//! `{2001:db8:1::/48, 2001:db8:3::/48}` encodes to 21 bytes:
//!
//! ```text
//! 49 50 4E 58  01  06  02          magic, version 1, IPv6, 2 ranges
//! 50 81 80 E0 ED 90 80 08          gap 0x2001_0db8_0001 << 80: tz 80, mantissa 0x2001_0db8_0001
//! 50 01                            length 2⁸⁰: tz 80, mantissa 1
//! 50 01        50 01               gap 2⁸⁰, length 2⁸⁰
//! ```
//!
//! ## Size
//!
//! The header is 7 bytes for a set of up to 127 ranges and never more than
//! 16. In memory a range is 8 bytes (IPv4) or 32 bytes (IPv6).
//!
//! - IPv4: 2 to 10 bytes per range (each varint holds at most 32 bits, so
//!   at most 5 bytes). A run of /24s with /24 gaps costs 4 bytes per range.
//! - IPv6: 4 to 40 bytes per range (each value is at most a `tz` byte and a
//!   19-byte mantissa). An aligned prefix after another at a power-of-two
//!   distance costs 4 bytes; unaligned ranges cost about what their
//!   significant bits need, plus 2.
//!
//! # Canonical form
//!
//! Every set has exactly one encoding, and the decoder accepts only that
//! encoding. Each range's two numbers are determined by the set, each
//! number has one representation (a minimal varint for IPv4; for IPv6 the
//! trailing-zero count of a nonzero value is fixed, which fixes an odd
//! mantissa, and 0 and 2¹²⁸ have one reserved form each), and the decoder
//! rejects overlong varints (a final `00` byte after the first), every other
//! representation listed above, and trailing bytes after the last range. So
//! for sets `a` and `b` of the same family, `a.encode() == b.encode()` if and
//! only if `a == b`, and encoded bytes can be hashed, compared or
//! deduplicated directly.
//!
//! # Safety on untrusted input
//!
//! [`IpSet::decode`] never panics. It reports malformed input as a
//! [`DecodeError`], most variants with the byte offset of the problem. It
//! never allocates based on the declared count alone: every range takes at
//! least two bytes, so the up-front allocation is capped at half the bytes
//! that remain (and at a fixed size for [`IpSet::decode_from`], which cannot
//! see the end of its input).
//!
//! Every successfully decoded set satisfies the `IpSet` invariant (sorted,
//! non-overlapping, non-adjacent) by construction:
//!
//! - IPv4: `span ≥ 0` gives `end ≥ start`, and each later range starts at
//!   `previous end + 2 + gap`, at least two past the previous end.
//! - IPv6: a zero length is rejected, so `end = start + length − 1 ≥ start`;
//!   a zero gap after the first range is rejected, so each later range
//!   starts at `previous end + 1 + gap`, at least two past the previous end.
//!
//! The decoder checks with overflow-safe arithmetic that each `start` and
//! `end` stays within the family's maximum address, so no input can wrap
//! around.
//!
//! [LEB128]: https://en.wikipedia.org/wiki/LEB128

use std::fmt;
use std::io::{self, Read, Write};

use crate::interfaces::IpAddress;
use crate::ipset::IpSet;
use crate::range::IpRange;

/// The four bytes every encoding starts with: ASCII `IPNX`.
pub const MAGIC: [u8; 4] = *b"IPNX";

/// The format version this crate writes, and the only one it reads.
pub const VERSION: u8 = 1;

/// The most ranges [`IpSet::decode_from`] allocates room for before it has
/// read them. Beyond this the vector grows as ranges actually arrive.
const READER_CAPACITY_LIMIT: usize = 4096;

/// Encoded ranges are written to a [`Write`] through a buffer of this size.
const WRITE_BUFFER: usize = 8192;

/// The longest varint the format can contain: 128 bits in 7-bit groups.
const MAX_VARINT_LEN: usize = 19;

/// The longest encoded range: two IPv6 values of a trailing-zero byte and a
/// varint each.
const MAX_RANGE_LEN: usize = 2 * (1 + MAX_VARINT_LEN);

/// Why [`IpSet::decode`] rejected its input.
///
/// Offsets count bytes from the start of the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended in the middle of the encoding.
    UnexpectedEnd {
        /// Where the missing byte would have been: the input's length.
        offset: usize,
    },
    /// The input does not start with [`MAGIC`].
    BadMagic,
    /// The format version is not one this crate reads.
    UnsupportedVersion {
        /// The version byte found.
        version: u8,
    },
    /// The encoding holds a different address family than the one asked
    /// for, or an unknown one.
    WrongFamily {
        /// The family byte for the requested type: 4 or 6.
        expected: u8,
        /// The family byte found.
        found: u8,
    },
    /// A varint has more bytes than its value needs. Only the shortest
    /// encoding is accepted, so that each set has exactly one encoding.
    OverlongVarint {
        /// Where the varint starts.
        offset: usize,
    },
    /// A varint holds a value wider than its field: 64 bits for the count,
    /// 32 bits for an IPv4 gap or span, and `128 − tz` bits for the mantissa
    /// of an IPv6 value with `tz` trailing zeros.
    VarintOverflow {
        /// Where the varint starts.
        offset: usize,
    },
    /// An IPv6 value is not in its one canonical trailing-zero form: the
    /// trailing-zero byte is above 128, the mantissa is even (other than the
    /// `00 00` form of zero), or the trailing-zero byte is 128 and the
    /// mantissa is not 1.
    NonCanonicalValue {
        /// Where the value's trailing-zero byte is.
        offset: usize,
    },
    /// An IPv6 range has length zero, or a later range has a gap of zero
    /// (which would make it adjacent to the one before).
    ZeroValue {
        /// Where the value's trailing-zero byte is.
        offset: usize,
    },
    /// A range would start or end past the family's highest address.
    AddressOverflow {
        /// Where the range's first byte is.
        offset: usize,
    },
    /// Bytes remain after the last range.
    TrailingBytes {
        /// Where the first extra byte is.
        offset: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            DecodeError::UnexpectedEnd { offset } => {
                write!(f, "encoded IpSet ends unexpectedly at byte {offset}")
            }
            DecodeError::BadMagic => f.write_str("not an encoded IpSet: bad magic bytes"),
            DecodeError::UnsupportedVersion { version } => {
                write!(f, "unsupported IpSet encoding version {version}")
            }
            DecodeError::WrongFamily { expected, found } => write!(
                f,
                "encoded IpSet has address family {found}, expected IPv{expected}"
            ),
            DecodeError::OverlongVarint { offset } => {
                write!(f, "overlong varint at byte {offset}")
            }
            DecodeError::VarintOverflow { offset } => {
                write!(f, "varint too large for its field at byte {offset}")
            }
            DecodeError::NonCanonicalValue { offset } => {
                write!(f, "non-canonical IPv6 value at byte {offset}")
            }
            DecodeError::ZeroValue { offset } => {
                write!(f, "zero IPv6 gap or length at byte {offset}")
            }
            DecodeError::AddressOverflow { offset } => {
                write!(f, "range past the highest address at byte {offset}")
            }
            DecodeError::TrailingBytes { offset } => {
                write!(f, "trailing bytes after the encoded IpSet at byte {offset}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

impl From<DecodeError> for io::Error {
    /// Truncation becomes [`io::ErrorKind::UnexpectedEof`]; everything else
    /// is [`io::ErrorKind::InvalidData`]. The [`DecodeError`] is kept as the
    /// error's inner value.
    fn from(err: DecodeError) -> Self {
        let kind = match err {
            DecodeError::UnexpectedEnd { .. } => io::ErrorKind::UnexpectedEof,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, err)
    }
}

/// The family byte for `A`: 4 or 6.
fn family<A: IpAddress>() -> u8 {
    if A::BITS == 32 { 4 } else { 6 }
}

/// The highest address of `A`, as a `u128`.
fn max_address<A: IpAddress>() -> u128 {
    u128::MAX >> (128 - u32::from(A::BITS))
}

/// The number of bytes in the varint encoding of `value`.
fn varint_len(value: u128) -> usize {
    // One byte per started group of 7 significant bits, and one for zero.
    let bits = 128 - value.leading_zeros() as usize;
    bits.div_ceil(7).max(1)
}

/// Appends the varint encoding of `value` to `out`.
fn put_varint(out: &mut Vec<u8>, mut value: u128) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// An IPv6 value `v` in `0..=2¹²⁸`, passed around as `v − 1`, or `None`
/// for zero, so that 2¹²⁸ fits in a `u128`.
type Pow2Value = Option<u128>;

/// The two bytes of the IPv6 value zero.
const POW2_ZERO: [u8; 2] = [0, 0];

/// The two bytes of the IPv6 value 2¹²⁸: 128 trailing zeros, mantissa 1.
const POW2_FULL: [u8; 2] = [128, 1];

/// The trailing-zero count and odd mantissa of a nonzero value below
/// 2¹²⁸, given as `v − 1`.
fn pow2_parts(v_minus_one: u128) -> (u8, u128) {
    let v = v_minus_one + 1;
    let tz = v.trailing_zeros();
    (tz as u8, v >> tz)
}

/// Appends the IPv6 trailing-zero encoding of a value to `out`.
fn put_pow2(out: &mut Vec<u8>, value: Pow2Value) {
    match value {
        None => out.extend_from_slice(&POW2_ZERO),
        Some(u128::MAX) => out.extend_from_slice(&POW2_FULL),
        Some(v_minus_one) => {
            let (tz, mantissa) = pow2_parts(v_minus_one);
            out.push(tz);
            put_varint(out, mantissa);
        }
    }
}

/// The number of bytes `put_pow2` writes for `value`.
fn pow2_len(value: Pow2Value) -> usize {
    match value {
        None | Some(u128::MAX) => 2,
        Some(v_minus_one) => 1 + varint_len(pow2_parts(v_minus_one).1),
    }
}

/// The stored IPv6 gap of a range: `start` for the first range, and
/// `start − (previous end + 1)` (at least 1) after that. `gap` is the IPv4
/// gap, `start − next`.
fn v6_gap(first: bool, gap: u128) -> Pow2Value {
    if first { gap.checked_sub(1) } else { Some(gap) }
}

/// Whether `A` stores ranges in the IPv6 layout.
fn is_v6<A: IpAddress>() -> bool {
    A::BITS == 128
}

/// Appends one range in `A`'s layout.
fn put_range<A: IpAddress>(out: &mut Vec<u8>, first: bool, gap: u128, span: u128) {
    if is_v6::<A>() {
        put_pow2(out, v6_gap(first, gap));
        put_pow2(out, Some(span));
    } else {
        put_varint(out, gap);
        put_varint(out, span);
    }
}

/// The number of bytes `put_range` writes.
fn range_len<A: IpAddress>(first: bool, gap: u128, span: u128) -> usize {
    if is_v6::<A>() {
        pow2_len(v6_gap(first, gap)) + pow2_len(Some(span))
    } else {
        varint_len(gap) + varint_len(span)
    }
}

impl<A: IpAddress> IpSet<A> {
    /// Each range as `(first, gap, span)`: whether it is the first range,
    /// `start − next` where `next` is the lowest start the range may have
    /// (0, or the previous end + 2), and `end − start`.
    fn encoded_fields(&self) -> impl Iterator<Item = (bool, u128, u128)> + '_ {
        let mut next = 0u128;
        self.ranges().iter().enumerate().map(move |(i, range)| {
            let (start, end) = (range.start().to_u128(), range.end().to_u128());
            let gap = start - next;
            // Wraps only when `end` is within one of `u128::MAX`, and then
            // no range can follow.
            next = end.wrapping_add(2);
            (i == 0, gap, end - start)
        })
    }

    /// Encodes the set in the [binary format](crate::encoding).
    ///
    /// The result is exactly [`encoded_len`](IpSet::encoded_len) bytes, and
    /// two sets encode to the same bytes only if they are equal.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let set = IpSetBuilder::<Ipv4Addr>::new().build();
    /// assert_eq!(set.encode(), b"IPNX\x01\x04\x00");
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.put_header(&mut out);
        for (first, gap, span) in self.encoded_fields() {
            put_range::<A>(&mut out, first, gap, span);
        }
        out
    }

    fn put_header(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(family::<A>());
        put_varint(out, self.len() as u128);
    }

    /// Encodes the set in the [binary format](crate::encoding) into `writer`.
    ///
    /// Writes go through an internal buffer of a few kilobytes, so an
    /// unbuffered writer such as a [`File`](std::fs::File) is fine.
    ///
    /// # Errors
    ///
    /// Returns any error from `writer`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv6Addr;
    /// use ipnetx::ipset::{IpSet, IpSetBuilder};
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let mut builder = IpSetBuilder::<Ipv6Addr>::new();
    /// builder.add_prefix("2001:db8::/32".parse::<IpPrefix<Ipv6Addr>>().unwrap());
    /// let set = builder.build();
    ///
    /// let mut file = Vec::new();
    /// set.encode_into(&mut file).unwrap();
    /// assert_eq!(file, set.encode());
    /// ```
    pub fn encode_into<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.encode_chunks(|chunk| writer.write_all(chunk))
    }

    /// Encodes the set and passes it to `emit` in chunks of at most
    /// [`WRITE_BUFFER`] bytes, each but the last too full for another
    /// range.
    fn encode_chunks(&self, mut emit: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let mut buf = Vec::with_capacity(WRITE_BUFFER);
        self.put_header(&mut buf);
        for (first, gap, span) in self.encoded_fields() {
            if buf.len() + MAX_RANGE_LEN > WRITE_BUFFER {
                emit(&buf)?;
                buf.clear();
            }
            put_range::<A>(&mut buf, first, gap, span);
        }
        emit(&buf)
    }

    /// The exact length of [`encode`](IpSet::encode)'s output, computed in
    /// one pass over the ranges without allocating.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let header = MAGIC.len() + 2 + varint_len(self.len() as u128);
        self.encoded_fields()
            .map(|(first, gap, span)| range_len::<A>(first, gap, span))
            .sum::<usize>()
            + header
    }

    /// Decodes a set from the [binary format](crate::encoding).
    ///
    /// `bytes` must hold exactly one encoded set of this address family and
    /// nothing else. The input may be untrusted: this never panics, and the
    /// result always satisfies the `IpSet` invariant.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if `bytes` is not exactly the canonical
    /// encoding of an `IpSet<A>`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::{Ipv4Addr, Ipv6Addr};
    /// use ipnetx::encoding::DecodeError;
    /// use ipnetx::ipset::IpSet;
    ///
    /// // 10.0.0.0/24 and 10.0.2.0/24
    /// let bytes = [
    ///     0x49, 0x50, 0x4E, 0x58, 0x01, 0x04, 0x02,
    ///     0x80, 0x80, 0x80, 0x50, 0xFF, 0x01,
    ///     0xFF, 0x01, 0xFF, 0x01,
    /// ];
    /// let set = IpSet::<Ipv4Addr>::decode(&bytes).unwrap();
    /// assert_eq!(set.len(), 2);
    /// assert!(set.contains_ip(Ipv4Addr::new(10, 0, 2, 7)));
    /// assert!(!set.contains_ip(Ipv4Addr::new(10, 0, 1, 7)));
    ///
    /// // The same bytes are not an IPv6 set.
    /// assert_eq!(
    ///     IpSet::<Ipv6Addr>::decode(&bytes),
    ///     Err(DecodeError::WrongFamily { expected: 6, found: 4 }),
    /// );
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut source = SliceSource { bytes, pos: 0 };
        let set = decode_set(&mut source)?;
        if source.pos < bytes.len() {
            return Err(DecodeError::TrailingBytes { offset: source.pos });
        }
        Ok(set)
    }

    /// Decodes one set in the [binary format](crate::encoding) from
    /// `reader`.
    ///
    /// Reads exactly the bytes of one encoded set and no further, so several
    /// sets written back to back can be read one after another. Reads are
    /// one byte at a time; wrap an unbuffered reader such as a
    /// [`File`](std::fs::File) in a [`BufReader`](std::io::BufReader).
    ///
    /// # Errors
    ///
    /// Returns any error from `reader`. Malformed input is reported as an
    /// [`io::Error`] whose inner value is the [`DecodeError`]: of kind
    /// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof) if the input ends
    /// early, and [`InvalidData`](io::ErrorKind::InvalidData) otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ipset::{IpSet, IpSetBuilder};
    /// use ipnetx::prefix::IpPrefix;
    ///
    /// let a = IpSetBuilder::<Ipv4Addr>::from_iter(["10.0.0.0/8".parse::<IpPrefix<_>>().unwrap()]).build();
    /// let b = IpSetBuilder::<Ipv4Addr>::from_iter(["10.1.0.0/16".parse::<IpPrefix<_>>().unwrap()]).build();
    ///
    /// // Two partial results, written back to back...
    /// let mut stream = Vec::new();
    /// a.encode_into(&mut stream).unwrap();
    /// b.encode_into(&mut stream).unwrap();
    ///
    /// // ...read back and reduced.
    /// let mut reader = &stream[..];
    /// let first = IpSet::<Ipv4Addr>::decode_from(&mut reader).unwrap();
    /// let second = IpSet::<Ipv4Addr>::decode_from(&mut reader).unwrap();
    /// assert!(reader.is_empty());
    /// assert_eq!(first.union(&second), a);
    /// ```
    pub fn decode_from<R: Read>(reader: R) -> io::Result<Self> {
        decode_set(&mut ReaderSource { reader, pos: 0 })
    }
}

/// Where the decoder gets its bytes.
trait Source {
    type Error: From<DecodeError>;

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Self::Error>;

    /// How many bytes have been read.
    fn offset(&self) -> usize;

    /// The most ranges to allocate room for before reading them.
    fn capacity_limit(&self) -> usize;
}

struct SliceSource<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Source for SliceSource<'_> {
    type Error = DecodeError;

    fn byte(&mut self) -> Result<u8, DecodeError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or(DecodeError::UnexpectedEnd { offset: self.pos })?;
        self.pos += 1;
        Ok(byte)
    }

    fn offset(&self) -> usize {
        self.pos
    }

    fn capacity_limit(&self) -> usize {
        // Every range takes at least two bytes.
        (self.bytes.len() - self.pos) / 2
    }
}

struct ReaderSource<R> {
    reader: R,
    pos: usize,
}

impl<R: Read> Source for ReaderSource<R> {
    type Error = io::Error;

    fn byte(&mut self) -> io::Result<u8> {
        let mut byte = [0u8];
        match self.reader.read_exact(&mut byte) {
            Ok(()) => {
                self.pos += 1;
                Ok(byte[0])
            }
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                Err(DecodeError::UnexpectedEnd { offset: self.pos }.into())
            }
            Err(err) => Err(err),
        }
    }

    fn offset(&self) -> usize {
        self.pos
    }

    fn capacity_limit(&self) -> usize {
        READER_CAPACITY_LIMIT
    }
}

/// Reads one canonical varint of at most `bits` bits.
fn read_varint<S: Source>(source: &mut S, bits: u32) -> Result<u128, S::Error> {
    let offset = source.offset();
    let mut value = 0u128;
    let mut shift = 0u32;
    loop {
        let byte = source.byte()?;
        let group = u128::from(byte & 0x7f);
        // The group must fit in the bits still free below the field's width.
        if shift >= bits || (bits - shift < 7 && group >> (bits - shift) != 0) {
            return Err(DecodeError::VarintOverflow { offset }.into());
        }
        value |= group << shift;
        if byte & 0x80 == 0 {
            // A final zero group after the first byte adds nothing: the
            // shorter encoding without it is the canonical one.
            if byte == 0 && shift > 0 {
                return Err(DecodeError::OverlongVarint { offset }.into());
            }
            return Ok(value);
        }
        shift += 7;
    }
}

/// Reads one IPv6 value in its canonical trailing-zero form.
fn read_pow2<S: Source>(source: &mut S) -> Result<Pow2Value, S::Error> {
    let offset = source.offset();
    let non_canonical = DecodeError::NonCanonicalValue { offset };
    let tz = u32::from(source.byte()?);
    if tz > 128 {
        return Err(non_canonical.into());
    }
    if tz == 128 {
        // Only 2¹²⁸ itself has 128 trailing zeros.
        return match read_varint(source, 1)? {
            1 => Ok(Some(u128::MAX)),
            _ => Err(non_canonical.into()),
        };
    }
    let mantissa = read_varint(source, 128 - tz)?;
    if mantissa == 0 && tz == 0 {
        return Ok(None);
    }
    if mantissa & 1 == 0 {
        return Err(non_canonical.into());
    }
    // `mantissa < 2^(128 − tz)` (checked by `read_varint`), so this is
    // exact, and the value is nonzero.
    Ok(Some((mantissa << tz) - 1))
}

/// Reads one range's `gap` (`start − next`, as for IPv4) and `span`.
fn read_range<A: IpAddress, S: Source>(
    source: &mut S,
    first: bool,
) -> Result<(u128, u128), S::Error> {
    if !is_v6::<A>() {
        let bits = u32::from(A::BITS);
        let gap = read_varint(source, bits)?;
        return Ok((gap, read_varint(source, bits)?));
    }
    let gap_offset = source.offset();
    let gap = read_pow2(source)?;
    let span_offset = source.offset();
    let span = read_pow2(source)?.ok_or(DecodeError::ZeroValue {
        offset: span_offset,
    })?;
    let gap = match (first, gap) {
        // The first range stores `start` itself; `next` is 0.
        (true, None) => 0,
        // A start of 2¹²⁸ is past every address.
        (true, Some(v_minus_one)) => v_minus_one
            .checked_add(1)
            .ok_or(DecodeError::AddressOverflow { offset: gap_offset })?,
        // A later range stores `start − (previous end + 1)`, which is
        // `gap + 1`.
        (false, Some(v_minus_one)) => v_minus_one,
        (false, None) => {
            return Err(DecodeError::ZeroValue { offset: gap_offset }.into());
        }
    };
    Ok((gap, span))
}

/// Decodes the header and ranges of one set, leaving `source` just after
/// the last range.
fn decode_set<A: IpAddress, S: Source>(source: &mut S) -> Result<IpSet<A>, S::Error> {
    let mut magic = [0u8; 4];
    for byte in &mut magic {
        *byte = source.byte()?;
    }
    if magic != MAGIC {
        return Err(DecodeError::BadMagic.into());
    }
    let version = source.byte()?;
    if version != VERSION {
        return Err(DecodeError::UnsupportedVersion { version }.into());
    }
    let found = source.byte()?;
    let expected = family::<A>();
    if found != expected {
        return Err(DecodeError::WrongFamily { expected, found }.into());
    }

    let count = read_varint(source, 64)?;
    let capacity = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(source.capacity_limit());
    let mut ranges = Vec::with_capacity(capacity);

    let max = max_address::<A>();
    // The lowest address the next range may start at, or `None` once the
    // previous range ends too close to the top for another to follow.
    let mut next = Some(0u128);
    for _ in 0..count {
        let offset = source.offset();
        let (gap, span) = read_range::<A, S>(source, ranges.is_empty())?;
        let overflow = DecodeError::AddressOverflow { offset };
        let start = next
            .and_then(|n| n.checked_add(gap))
            .filter(|&s| s <= max)
            .ok_or(overflow)?;
        let end = start
            .checked_add(span)
            .filter(|&e| e <= max)
            .ok_or(overflow)?;
        next = end.checked_add(2);
        ranges.push(IpRange::new(A::from_u128(start), A::from_u128(end)));
    }
    Ok(IpSet::new(ranges))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipset::IpSetBuilder;
    use crate::prefix::IpPrefix;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4_set(ranges: &[(u32, u32)]) -> IpSet<Ipv4Addr> {
        ranges
            .iter()
            .map(|&(s, e)| IpRange::new(Ipv4Addr::from_bits(s), Ipv4Addr::from_bits(e)))
            .collect::<IpSetBuilder<_>>()
            .build()
    }

    fn v6_set(ranges: &[(u128, u128)]) -> IpSet<Ipv6Addr> {
        ranges
            .iter()
            .map(|&(s, e)| IpRange::new(Ipv6Addr::from_bits(s), Ipv6Addr::from_bits(e)))
            .collect::<IpSetBuilder<_>>()
            .build()
    }

    fn v6_prefixes(prefixes: &[&str]) -> IpSet<Ipv6Addr> {
        prefixes
            .iter()
            .map(|p| p.parse::<IpPrefix<Ipv6Addr>>().unwrap())
            .collect::<IpSetBuilder<_>>()
            .build()
    }

    /// Encodes, checks `encoded_len`, `encode_into` and both decoders, and
    /// returns the bytes.
    fn round_trip<A: IpAddress>(set: &IpSet<A>) -> Vec<u8> {
        let bytes = set.encode();
        assert_eq!(bytes.len(), set.encoded_len());
        let mut written = Vec::new();
        set.encode_into(&mut written).unwrap();
        assert_eq!(written, bytes);
        assert_eq!(&IpSet::<A>::decode(&bytes).unwrap(), set);
        assert_eq!(&IpSet::<A>::decode_from(&bytes[..]).unwrap(), set);
        bytes
    }

    fn header(family: u8, count: u8) -> Vec<u8> {
        vec![0x49, 0x50, 0x4E, 0x58, 0x01, family, count]
    }

    fn with(mut head: Vec<u8>, body: &[u8]) -> Vec<u8> {
        head.extend_from_slice(body);
        head
    }

    const FF18: [u8; 18] = [0xFF; 18];

    // --- Round trips and golden bytes ---

    // cargo test encoding::tests::test_v4_empty
    #[test]
    fn test_v4_empty() {
        assert_eq!(round_trip(&v4_set(&[])), header(4, 0));
    }

    // cargo test encoding::tests::test_v6_empty
    #[test]
    fn test_v6_empty() {
        assert_eq!(round_trip(&v6_set(&[])), header(6, 0));
    }

    // cargo test encoding::tests::test_v4_single_address_at_zero
    #[test]
    fn test_v4_single_address_at_zero() {
        assert_eq!(round_trip(&v4_set(&[(0, 0)])), with(header(4, 1), &[0, 0]));
    }

    // cargo test encoding::tests::test_v6_single_address_at_zero
    #[test]
    fn test_v6_single_address_at_zero() {
        // Gap: the zero form `00 00`. Length 1: no trailing zeros, mantissa 1.
        let bytes = round_trip(&v6_set(&[(0, 0)]));
        assert_eq!(bytes, with(header(6, 1), &[0, 0, 0, 1]));
    }

    // cargo test encoding::tests::test_v4_single_address_at_max
    #[test]
    fn test_v4_single_address_at_max() {
        let bytes = round_trip(&v4_set(&[(u32::MAX, u32::MAX)]));
        assert_eq!(
            bytes,
            with(header(4, 1), &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0])
        );
    }

    // cargo test encoding::tests::test_v6_single_address_at_max
    #[test]
    fn test_v6_single_address_at_max() {
        // Gap u128::MAX is odd: tz 0 and a 19-byte mantissa. Length 1.
        let bytes = round_trip(&v6_set(&[(u128::MAX, u128::MAX)]));
        let body = [&[0x00][..], &FF18, &[0x03, 0x00, 0x01]].concat();
        assert_eq!(bytes, with(header(6, 1), &body));
    }

    // cargo test encoding::tests::test_v4_full_space
    #[test]
    fn test_v4_full_space() {
        let bytes = round_trip(&v4_set(&[(0, u32::MAX)]));
        assert_eq!(
            bytes,
            with(header(4, 1), &[0, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F])
        );
    }

    // cargo test encoding::tests::test_v6_full_space
    #[test]
    fn test_v6_full_space() {
        // Gap zero; length 2¹²⁸ in its reserved form: tz 128, mantissa 1.
        let bytes = round_trip(&v6_set(&[(0, u128::MAX)]));
        assert_eq!(bytes, with(header(6, 1), &[0x00, 0x00, 0x80, 0x01]));
    }

    // cargo test encoding::tests::test_v4_touching_both_ends
    #[test]
    fn test_v4_touching_both_ends() {
        let set = v4_set(&[(0, 0), (u32::MAX, u32::MAX)]);
        // Second gap: u32::MAX − (0 + 2).
        let bytes = round_trip(&set);
        assert_eq!(
            bytes,
            with(header(4, 2), &[0, 0, 0xFD, 0xFF, 0xFF, 0xFF, 0x0F, 0])
        );
    }

    // cargo test encoding::tests::test_v6_touching_both_ends
    #[test]
    fn test_v6_touching_both_ends() {
        let set = v6_set(&[(0, 1), (u128::MAX - 1, u128::MAX)]);
        // First: gap 0, length 2 (tz 1, mantissa 1). Second: gap
        // (u128::MAX − 1) − (1 + 1) = u128::MAX − 3, which is 4 × (2¹²⁶ − 1):
        // tz 2 and a 126-bit mantissa; then length 2.
        let bytes = round_trip(&set);
        let body = [
            &[0x00, 0x00, 0x01, 0x01, 0x02][..],
            &FF18[1..],
            &[0x7F, 0x01, 0x01],
        ]
        .concat();
        assert_eq!(bytes, with(header(6, 2), &body));
    }

    // cargo test encoding::tests::test_v4_golden_two_blocks
    #[test]
    fn test_v4_golden_two_blocks() {
        let set = ["10.0.0.0/24", "10.0.2.0/24"]
            .iter()
            .map(|p| p.parse::<IpPrefix<Ipv4Addr>>().unwrap())
            .collect::<IpSetBuilder<_>>()
            .build();
        let body = [0x80, 0x80, 0x80, 0x50, 0xFF, 0x01, 0xFF, 0x01, 0xFF, 0x01];
        assert_eq!(round_trip(&set), with(header(4, 2), &body));
    }

    // cargo test encoding::tests::test_v6_golden_two_blocks
    #[test]
    fn test_v6_golden_two_blocks() {
        // 2001:db8::/127 and 2001:db8::3, one address apart.
        let base = 0x2001_0db8u128 << 96;
        let set = v6_set(&[(base, base + 1), (base + 3, base + 3)]);
        // Gap 0x2001_0db8 << 99 → tz 99 (0x63), mantissa 0x2001_0db8 >> 3;
        // length 2 → tz 1, mantissa 1; then gap 1, length 1.
        let body = [
            0x63, 0xB7, 0xC3, 0x80, 0x20, 0x01, 0x01, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(round_trip(&set), with(header(6, 2), &body));
    }

    // cargo test encoding::tests::test_v6_golden_aligned_48
    #[test]
    fn test_v6_golden_aligned_48() {
        let set = v6_prefixes(&["2001:db8:1::/48"]);
        // Start 0x2001_0db8_0001 << 80: tz 80 (0x50), odd mantissa; length
        // 2⁸⁰: tz 80, mantissa 1.
        let body = [0x50, 0x81, 0x80, 0xE0, 0xED, 0x90, 0x80, 0x08, 0x50, 0x01];
        assert_eq!(round_trip(&set), with(header(6, 1), &body));
    }

    // cargo test encoding::tests::test_v6_golden_aligned_48_pair
    #[test]
    fn test_v6_golden_aligned_48_pair() {
        let set = v6_prefixes(&["2001:db8:1::/48", "2001:db8:3::/48"]);
        // The second /48 costs 4 bytes: gap 2⁸⁰ and length 2⁸⁰.
        let body = [
            0x50, 0x81, 0x80, 0xE0, 0xED, 0x90, 0x80, 0x08, 0x50, 0x01, 0x50, 0x01, 0x50, 0x01,
        ];
        assert_eq!(round_trip(&set), with(header(6, 2), &body));
    }

    // cargo test encoding::tests::test_v6_golden_aligned_64
    #[test]
    fn test_v6_golden_aligned_64() {
        let set = v6_prefixes(&["2001:db8:0:1::/64"]);
        let body = [
            0x40, 0x81, 0x80, 0x80, 0x80, 0x80, 0xB7, 0xC3, 0x80, 0x20, 0x40, 0x01,
        ];
        assert_eq!(round_trip(&set), with(header(6, 1), &body));
    }

    // cargo test encoding::tests::test_v6_aligned_prefixes_cost_four_bytes
    #[test]
    fn test_v6_aligned_prefixes_cost_four_bytes() {
        // After the first, every aligned prefix whose gap is a power of two
        // costs 4 bytes, whatever its length.
        for len in [32u32, 48, 56, 64, 96, 127] {
            let size = 1u128 << (128 - len);
            let ranges: Vec<(u128, u128)> = (1..=100u128)
                .map(|i| (2 * i * size, (2 * i + 1) * size - 1))
                .collect();
            let set = v6_set(&ranges);
            let first = set.encoded_len() - 99 * 4;
            assert_eq!(round_trip(&set).len(), first + 99 * 4);
            assert!(first <= 7 + 6, "/{len}: first range costs {}", first - 7);
        }
    }

    // cargo test encoding::tests::test_v4_count_takes_two_bytes
    #[test]
    fn test_v4_count_takes_two_bytes() {
        let ranges: Vec<(u32, u32)> = (0..128u32).map(|i| (i * 4, i * 4)).collect();
        let bytes = round_trip(&v4_set(&ranges));
        assert_eq!(&bytes[6..8], &[0x80, 0x01]);
        // First range: gap 0, span 0; every later one: gap 2, span 0.
        assert_eq!(bytes.len(), 8 + 2 * 128);
        assert_eq!(&bytes[8..12], &[0, 0, 2, 0]);
    }

    // cargo test encoding::tests::test_v6_count_takes_two_bytes
    #[test]
    fn test_v6_count_takes_two_bytes() {
        let ranges: Vec<(u128, u128)> = (0..128u128).map(|i| (i * 4, i * 4)).collect();
        let bytes = round_trip(&v6_set(&ranges));
        assert_eq!(&bytes[6..8], &[0x80, 0x01]);
        // First range: gap 0, length 1; every later one: gap 3, length 1.
        assert_eq!(bytes.len(), 8 + 4 * 128);
        assert_eq!(&bytes[8..16], &[0, 0, 0, 1, 0, 3, 0, 1]);
    }

    // cargo test encoding::tests::test_v4_encode_into_large_set_spans_buffers
    #[test]
    fn test_v4_encode_into_large_set_spans_buffers() {
        let ranges: Vec<(u32, u32)> = (0..10_000u32).map(|i| (i * 1000, i * 1000 + 7)).collect();
        let bytes = round_trip(&v4_set(&ranges));
        assert!(bytes.len() > 2 * WRITE_BUFFER);
    }

    // cargo test encoding::tests::test_v6_encode_into_large_set_spans_buffers
    #[test]
    fn test_v6_encode_into_large_set_spans_buffers() {
        let ranges: Vec<(u128, u128)> = (0..10_000u128)
            .map(|i| (i << 100, (i << 100) + (1 << 90)))
            .collect();
        let bytes = round_trip(&v6_set(&ranges));
        assert!(bytes.len() > 2 * WRITE_BUFFER);
    }

    // cargo test encoding::tests::test_v4_encode_into_reports_writer_errors
    #[test]
    fn test_v4_encode_into_reports_writer_errors() {
        // A byte slice refuses writes past its end with `WriteZero`.
        let full = |set: &IpSet<Ipv4Addr>, room: usize| {
            let mut out = vec![0u8; room];
            set.encode_into(&mut out[..]).unwrap_err().kind()
        };
        assert_eq!(full(&v4_set(&[]), 6), io::ErrorKind::WriteZero);
        let big: Vec<(u32, u32)> = (0..10_000u32).map(|i| (i * 1000, i * 1000)).collect();
        let big = v4_set(&big);
        // Fails at the first chunk, and at the last.
        assert_eq!(full(&big, 100), io::ErrorKind::WriteZero);
        assert_eq!(full(&big, big.encoded_len() - 1), io::ErrorKind::WriteZero);
        // Exactly enough room succeeds.
        let mut out = vec![0u8; big.encoded_len()];
        big.encode_into(&mut out[..]).unwrap();
        assert_eq!(out, big.encode());
    }

    // cargo test encoding::tests::test_v6_decode_from_leaves_following_bytes
    #[test]
    fn test_v6_decode_from_leaves_following_bytes() {
        let set = v6_set(&[(5, 9)]);
        let mut stream = set.encode();
        stream.extend_from_slice(b"rest");
        let mut reader = &stream[..];
        assert_eq!(IpSet::<Ipv6Addr>::decode_from(&mut reader).unwrap(), set);
        assert_eq!(reader, b"rest");
    }

    // cargo test encoding::tests::test_varint_len_matches_put_varint
    #[test]
    fn test_varint_len_matches_put_varint() {
        for shift in 0..128 {
            for value in [1u128 << shift, (1u128 << shift) - 1, u128::MAX >> shift] {
                let mut out = Vec::new();
                put_varint(&mut out, value);
                assert_eq!(out.len(), varint_len(value), "value {value}");
            }
        }
    }

    // --- Errors ---

    // cargo test encoding::tests::test_v4_error_unexpected_end
    #[test]
    fn test_v4_error_unexpected_end() {
        let bytes = v4_set(&[(1, 2)]).encode();
        for len in 0..bytes.len() {
            assert_eq!(
                IpSet::<Ipv4Addr>::decode(&bytes[..len]),
                Err(DecodeError::UnexpectedEnd { offset: len })
            );
            let err = IpSet::<Ipv4Addr>::decode_from(&bytes[..len]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(
                err.get_ref().unwrap().downcast_ref::<DecodeError>(),
                Some(&DecodeError::UnexpectedEnd { offset: len })
            );
        }
    }

    // cargo test encoding::tests::test_v6_error_unexpected_end_in_long_varint
    #[test]
    fn test_v6_error_unexpected_end_in_long_varint() {
        let bytes = with(header(6, 1), &[&[0x00][..], &FF18].concat());
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::UnexpectedEnd { offset: 26 })
        );
        // Ends right after a trailing-zero byte.
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&with(header(6, 1), &[0x05])),
            Err(DecodeError::UnexpectedEnd { offset: 8 })
        );
    }

    // cargo test encoding::tests::test_v4_error_count_larger_than_input
    #[test]
    fn test_v4_error_count_larger_than_input() {
        // Claims u64::MAX ranges with none present: must fail without
        // trying to allocate for them.
        let mut bytes = vec![0x49, 0x50, 0x4E, 0x58, 0x01, 0x04];
        put_varint(&mut bytes, u128::from(u64::MAX));
        let len = bytes.len();
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::UnexpectedEnd { offset: len })
        );
        let err = IpSet::<Ipv4Addr>::decode_from(&bytes[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    // cargo test encoding::tests::test_v6_error_count_larger_than_input
    #[test]
    fn test_v6_error_count_larger_than_input() {
        let bytes = with(header(6, 3), &[0, 0, 0, 1, 0, 1, 0, 1]);
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::UnexpectedEnd { offset: 15 })
        );
    }

    // cargo test encoding::tests::test_v4_error_bad_magic
    #[test]
    fn test_v4_error_bad_magic() {
        let mut bytes = header(4, 0);
        for i in 0..4 {
            bytes[i] ^= 0x20;
            assert_eq!(
                IpSet::<Ipv4Addr>::decode(&bytes),
                Err(DecodeError::BadMagic)
            );
            bytes[i] ^= 0x20;
        }
        assert!(IpSet::<Ipv4Addr>::decode(&bytes).is_ok());
    }

    // cargo test encoding::tests::test_v6_error_bad_magic
    #[test]
    fn test_v6_error_bad_magic() {
        let err = IpSet::<Ipv6Addr>::decode_from(&b"ipnx\x01\x06\x00"[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref().unwrap().downcast_ref::<DecodeError>(),
            Some(&DecodeError::BadMagic)
        );
    }

    // cargo test encoding::tests::test_v4_error_unsupported_version
    #[test]
    fn test_v4_error_unsupported_version() {
        for version in [0, 2, 255] {
            let mut bytes = header(4, 0);
            bytes[4] = version;
            assert_eq!(
                IpSet::<Ipv4Addr>::decode(&bytes),
                Err(DecodeError::UnsupportedVersion { version })
            );
        }
    }

    // cargo test encoding::tests::test_v6_error_unsupported_version
    #[test]
    fn test_v6_error_unsupported_version() {
        let mut bytes = header(6, 0);
        bytes[4] = 2;
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::UnsupportedVersion { version: 2 })
        );
    }

    // cargo test encoding::tests::test_v4_error_wrong_family
    #[test]
    fn test_v4_error_wrong_family() {
        for found in [0, 6, 32] {
            assert_eq!(
                IpSet::<Ipv4Addr>::decode(&header(found, 0)),
                Err(DecodeError::WrongFamily { expected: 4, found })
            );
        }
    }

    // cargo test encoding::tests::test_v6_error_wrong_family
    #[test]
    fn test_v6_error_wrong_family() {
        let bytes = v4_set(&[(1, 1)]).encode();
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::WrongFamily {
                expected: 6,
                found: 4
            })
        );
    }

    // cargo test encoding::tests::test_v4_error_overlong_varint
    #[test]
    fn test_v4_error_overlong_varint() {
        // Gap 0 written as two bytes.
        let bytes = with(header(4, 1), &[0x80, 0x00, 0x00]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::OverlongVarint { offset: 7 })
        );
        // Span 1 written as two bytes.
        let bytes = with(header(4, 1), &[0x00, 0x81, 0x00]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::OverlongVarint { offset: 8 })
        );
        // The count 0 written as two bytes.
        let mut bytes = header(4, 0x80);
        bytes.push(0);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::OverlongVarint { offset: 6 })
        );
    }

    // cargo test encoding::tests::test_v6_error_overlong_varint
    #[test]
    fn test_v6_error_overlong_varint() {
        // Mantissa 1 written as two bytes.
        let bytes = with(header(6, 1), &[0x00, 0x81, 0x00, 0x00, 0x01]);
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::OverlongVarint { offset: 8 })
        );
        // Zero written with a two-byte mantissa.
        let bytes = with(header(6, 1), &[0x00, 0x80, 0x00, 0x00, 0x01]);
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::OverlongVarint { offset: 8 })
        );
    }

    // cargo test encoding::tests::test_v4_error_varint_overflow
    #[test]
    fn test_v4_error_varint_overflow() {
        // 2^32: one bit too wide for an IPv4 field.
        let bytes = with(header(4, 1), &[0x80, 0x80, 0x80, 0x80, 0x10, 0x00]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::VarintOverflow { offset: 7 })
        );
        // Six bytes, even with a zero final group.
        let bytes = with(header(4, 1), &[0x00, 0x8F, 0x80, 0x80, 0x80, 0x80, 0x00]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::VarintOverflow { offset: 8 })
        );
        // A count of 2^64.
        let mut bytes = vec![0x49, 0x50, 0x4E, 0x58, 0x01, 0x04];
        bytes.extend_from_slice(&[0x80; 9]);
        bytes.push(0x02);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::VarintOverflow { offset: 6 })
        );
    }

    // cargo test encoding::tests::test_v6_error_varint_overflow
    #[test]
    fn test_v6_error_varint_overflow() {
        let overflows = |value: &[u8]| {
            let bytes = with(header(6, 1), &[value, &[0x00, 0x01]].concat());
            assert_eq!(
                IpSet::<Ipv6Addr>::decode(&bytes),
                Err(DecodeError::VarintOverflow { offset: 8 }),
                "{value:02X?}"
            );
        };
        // tz 0, mantissa 2¹²⁸ + 1.
        overflows(&[&[0x00, 0x81][..], &[0x80; 17], &[0x04]].concat());
        // tz 1, mantissa 2¹²⁸ − 1: one bit too wide for 127 bits.
        overflows(&[&[0x01][..], &FF18, &[0x03]].concat());
        // tz 127, mantissa 3.
        overflows(&[0x7F, 0x03]);
        // tz 128, mantissa 3.
        overflows(&[0x80, 0x03]);
        // u128::MAX is the widest value that fits.
        let body = [&[0x00][..], &FF18, &[0x03, 0x00, 0x01]].concat();
        assert!(IpSet::<Ipv6Addr>::decode(&with(header(6, 1), &body)).is_ok());
    }

    // cargo test encoding::tests::test_v6_error_non_canonical_value
    #[test]
    fn test_v6_error_non_canonical_value() {
        let rejects = |body: &[u8], offset: usize| {
            assert_eq!(
                IpSet::<Ipv6Addr>::decode(&with(header(6, 1), body)),
                Err(DecodeError::NonCanonicalValue { offset }),
                "{body:02X?}"
            );
        };
        // tz above 128.
        rejects(&[0x81, 0x01, 0x00, 0x01], 7);
        rejects(&[0xFF, 0x01, 0x00, 0x01], 7);
        // Even mantissas: 4 = tz 2, mantissa 1, not tz 1, mantissa 2.
        rejects(&[0x01, 0x02, 0x00, 0x01], 7);
        rejects(&[0x00, 0x02, 0x00, 0x01], 7);
        // Zero other than `00 00`.
        rejects(&[0x03, 0x00, 0x00, 0x01], 7);
        rejects(&[0x80, 0x00, 0x00, 0x01], 7);
        // The same in the length.
        rejects(&[0x00, 0x00, 0x00, 0x02], 9);
        rejects(&[0x00, 0x00, 0x82, 0x01], 9);
        // The canonical forms of those values are accepted.
        for body in [[0x02, 0x01, 0x00, 0x01], [0x00, 0x00, 0x01, 0x01]] {
            assert!(IpSet::<Ipv6Addr>::decode(&with(header(6, 1), &body)).is_ok());
        }
    }

    // cargo test encoding::tests::test_v6_error_zero_value
    #[test]
    fn test_v6_error_zero_value() {
        // A range of length zero.
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&with(header(6, 1), &[0x00, 0x00, 0x00, 0x00])),
            Err(DecodeError::ZeroValue { offset: 9 })
        );
        // A second range adjacent to the first.
        let bytes = with(
            header(6, 2),
            &[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01],
        );
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::ZeroValue { offset: 11 })
        );
        // A gap of one is the smallest allowed.
        let bytes = with(
            header(6, 2),
            &[0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01],
        );
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes).unwrap(),
            v6_set(&[(0, 0), (2, 2)])
        );
    }

    // cargo test encoding::tests::test_v4_error_address_overflow
    #[test]
    fn test_v4_error_address_overflow() {
        // start u32::MAX, span 1.
        let bytes = with(header(4, 1), &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0x01]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::AddressOverflow { offset: 7 })
        );
        // [0, u32::MAX − 2] then a range at the lowest start that may
        // follow, u32::MAX: allowed. One further is past the end.
        let ok = with(header(4, 2), &[0, 0xFD, 0xFF, 0xFF, 0xFF, 0x0F, 0, 0]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&ok).unwrap(),
            v4_set(&[(0, u32::MAX - 2), (u32::MAX, u32::MAX)])
        );
        let bad = with(header(4, 2), &[0, 0xFD, 0xFF, 0xFF, 0xFF, 0x0F, 1, 0]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bad),
            Err(DecodeError::AddressOverflow { offset: 13 })
        );
        // After a range ending at u32::MAX − 1, no range fits.
        let bad = with(header(4, 2), &[0, 0xFE, 0xFF, 0xFF, 0xFF, 0x0F, 0, 0]);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bad),
            Err(DecodeError::AddressOverflow { offset: 13 })
        );
    }

    // cargo test encoding::tests::test_v6_error_address_overflow
    #[test]
    fn test_v6_error_address_overflow() {
        let rejects = |count: u8, body: &[u8], offset: usize| {
            assert_eq!(
                IpSet::<Ipv6Addr>::decode(&with(header(6, count), body)),
                Err(DecodeError::AddressOverflow { offset }),
                "{body:02X?}"
            );
        };
        // A first start of 2¹²⁸.
        rejects(1, &[0x80, 0x01, 0x00, 0x01], 7);
        // Start 1, length 2¹²⁸: the end wraps.
        rejects(1, &[0x00, 0x01, 0x80, 0x01], 7);
        // [0, u128::MAX − 1], then any range: no room is left.
        let first = [&[0x00, 0x00, 0x00][..], &FF18, &[0x03]].concat();
        rejects(2, &[&first[..], &[0x00, 0x01, 0x00, 0x01]].concat(), 29);
        // The full space, then any range.
        rejects(2, &[0x00, 0x00, 0x80, 0x01, 0x00, 0x01, 0x00, 0x01], 11);
        // [0, 0], then a gap of 2¹²⁸.
        rejects(2, &[0x00, 0x00, 0x00, 0x01, 0x80, 0x01, 0x00, 0x01], 11);
        // [0, 0], then a gap that puts the start one past u128::MAX.
        let gap = [&[0x00][..], &FF18[1..], &[0xFF, 0x03]].concat();
        let body = [&[0x00, 0x00, 0x00, 0x01][..], &gap, &[0x00, 0x01]].concat();
        assert_eq!(gap.len(), 20);
        rejects(2, &body, 11);
    }

    // cargo test encoding::tests::test_v4_error_trailing_bytes
    #[test]
    fn test_v4_error_trailing_bytes() {
        let mut bytes = v4_set(&[(1, 2)]).encode();
        let len = bytes.len();
        bytes.push(0);
        assert_eq!(
            IpSet::<Ipv4Addr>::decode(&bytes),
            Err(DecodeError::TrailingBytes { offset: len })
        );
    }

    // cargo test encoding::tests::test_v6_error_trailing_bytes
    #[test]
    fn test_v6_error_trailing_bytes() {
        let mut bytes = v6_set(&[]).encode();
        bytes.extend_from_slice(&v6_set(&[]).encode());
        assert_eq!(
            IpSet::<Ipv6Addr>::decode(&bytes),
            Err(DecodeError::TrailingBytes { offset: 7 })
        );
    }

    // cargo test encoding::tests::test_decode_error_display
    #[test]
    fn test_decode_error_display() {
        let cases = [
            (
                DecodeError::UnexpectedEnd { offset: 3 },
                "encoded IpSet ends unexpectedly at byte 3",
            ),
            (
                DecodeError::BadMagic,
                "not an encoded IpSet: bad magic bytes",
            ),
            (
                DecodeError::UnsupportedVersion { version: 9 },
                "unsupported IpSet encoding version 9",
            ),
            (
                DecodeError::WrongFamily {
                    expected: 4,
                    found: 6,
                },
                "encoded IpSet has address family 6, expected IPv4",
            ),
            (
                DecodeError::OverlongVarint { offset: 7 },
                "overlong varint at byte 7",
            ),
            (
                DecodeError::VarintOverflow { offset: 8 },
                "varint too large for its field at byte 8",
            ),
            (
                DecodeError::NonCanonicalValue { offset: 11 },
                "non-canonical IPv6 value at byte 11",
            ),
            (
                DecodeError::ZeroValue { offset: 12 },
                "zero IPv6 gap or length at byte 12",
            ),
            (
                DecodeError::AddressOverflow { offset: 9 },
                "range past the highest address at byte 9",
            ),
            (
                DecodeError::TrailingBytes { offset: 10 },
                "trailing bytes after the encoded IpSet at byte 10",
            ),
        ];
        for (err, text) in cases {
            assert_eq!(err.to_string(), text);
        }
    }

    // cargo test encoding::tests::test_io_error_kinds
    #[test]
    fn test_io_error_kinds() {
        let eof: io::Error = DecodeError::UnexpectedEnd { offset: 0 }.into();
        assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
        let bad: io::Error = DecodeError::TrailingBytes { offset: 0 }.into();
        assert_eq!(bad.kind(), io::ErrorKind::InvalidData);
    }

    // cargo test encoding::tests::test_v6_encode_into_writes_full_buffers
    #[test]
    fn test_v6_encode_into_writes_full_buffers() {
        // 36 bytes per range (odd gaps and lengths of about 2¹¹⁶) after a
        // first range of varying size, so the buffer fills to every
        // possible length across the cases.
        for start_bits in 0..100 {
            for length_bits in [0, 7, 14, 21, 28, 35, 42] {
                let start = (1u128 << start_bits) | 1;
                let mut ranges = vec![(start, start + (1u128 << length_bits))];
                ranges.extend((1..1000u128).map(|i| ((i << 117) + 1, (i << 117) + (1 << 116) + 1)));
                let set = v6_set(&ranges);
                let mut sizes = Vec::new();
                set.encode_chunks(|chunk| {
                    sizes.push(chunk.len());
                    Ok(())
                })
                .unwrap();
                assert_eq!(sizes.iter().sum::<usize>(), set.encoded_len());
                let (last, full) = sizes.split_last().unwrap();
                assert!(*last <= WRITE_BUFFER);
                assert!(full.len() >= 2);
                for &len in full {
                    // Flushed only once another range might not fit.
                    assert!(len <= WRITE_BUFFER, "write of {len} bytes");
                    assert!(len > WRITE_BUFFER - MAX_RANGE_LEN, "write of {len} bytes");
                }
            }
        }
    }

    // cargo test encoding::tests::test_v6_longest_range
    #[test]
    fn test_v6_longest_range() {
        // An odd start and an odd length of 127 bits each: two values of a
        // trailing-zero byte and a 19-byte mantissa. No range is longer.
        let start = (1u128 << 126) | 1;
        let set = v6_set(&[(start, start + (1 << 126))]);
        assert_eq!(round_trip(&set).len(), 7 + MAX_RANGE_LEN);
        assert_eq!(MAX_RANGE_LEN, 40);
        // IPv4's longest range is shorter.
        let set = v4_set(&[(1 << 28, 1 << 29)]);
        assert_eq!(set.encoded_len(), 7 + 2 * 5);
    }

    // cargo test encoding::tests::test_capacity_limits
    #[test]
    fn test_capacity_limits() {
        // A slice can hold at most one range per two remaining bytes.
        let bytes = [0u8; 11];
        assert_eq!(
            SliceSource {
                bytes: &bytes,
                pos: 0
            }
            .capacity_limit(),
            5
        );
        assert_eq!(
            SliceSource {
                bytes: &bytes,
                pos: 4
            }
            .capacity_limit(),
            3
        );
        assert_eq!(
            SliceSource {
                bytes: &bytes,
                pos: 11
            }
            .capacity_limit(),
            0
        );
        // A reader's end is unknown, so its limit is fixed.
        let reader = ReaderSource {
            reader: &bytes[..],
            pos: 0,
        };
        assert_eq!(reader.capacity_limit(), READER_CAPACITY_LIMIT);
    }

    // cargo test encoding::tests::test_v4_decode_from_error_offsets
    #[test]
    fn test_v4_decode_from_error_offsets() {
        for (bytes, expected) in [
            (
                with(header(4, 1), &[0x00, 0x81, 0x00]),
                DecodeError::OverlongVarint { offset: 8 },
            ),
            (
                with(header(4, 2), &[0, 0xFE, 0xFF, 0xFF, 0xFF, 0x0F, 0, 0]),
                DecodeError::AddressOverflow { offset: 13 },
            ),
        ] {
            let err = IpSet::<Ipv4Addr>::decode_from(&bytes[..]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                err.get_ref().unwrap().downcast_ref::<DecodeError>(),
                Some(&expected)
            );
        }
    }

    // cargo test encoding::tests::test_decode_from_passes_reader_errors
    #[test]
    fn test_decode_from_passes_reader_errors() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "nope"))
            }
        }
        let err = IpSet::<Ipv4Addr>::decode_from(Broken).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

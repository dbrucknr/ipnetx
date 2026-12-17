//! Streaming ingest: build an [`IpSet`] straight from line-oriented text.
//!
//! [`IpSetBuilder::extend_from_reader`] reads any [`BufRead`] (a file, stdin,
//! a decompressed stream) one line at a time into the builder, reusing a
//! single buffer, so memory follows the distinct ranges in the output, not
//! the size of the input: the builder merges as it grows. [`read_set`] does
//! the same into a fresh builder and returns the built set.
//!
//! # Format
//!
//! One entry per line, in any order:
//!
//! | Line | Meaning |
//! |---|---|
//! | `10.0.0.0/8` | A CIDR prefix, as [`IpPrefix`] parses it (host bits allowed) |
//! | `10.0.0.1..10.0.0.9` | An inclusive range, as [`IpRange`] parses and prints it |
//! | `10.0.0.1` | A single address (a `/32` or `/128` host prefix) |
//! | `10.0.0.1-10.0.0.9` | A dash range, only with [`ReadOptions::dash_ranges`] |
//! | blank, or `# note` | Skipped |
//!
//! Surrounding whitespace and line endings (`\n` or `\r\n`) are ignored, as
//! is everything from a `#` to the end of the line (also `;`, with
//! [`ReadOptions::semicolon_comments`]); neither character occurs in an
//! address. A final line needs no newline, and a UTF-8 byte order mark on the
//! first line is ignored.
//!
//! Stricter than parsing each line yourself:
//!
//! - An inverted range (`10.0.0.9..10.0.0.1`) is an error,
//!   [`InvalidKind::InvertedRange`], where [`IpRange::from_str`] returns it
//!   and the builder would silently drop it.
//! - An address of the other family (IPv6 in an IPv4 set, or the reverse) is
//!   [`InvalidKind::OtherFamily`], not a generic parse failure, and can be
//!   skipped with [`ReadOptions::skip_other_family`].
//!
//! # Errors
//!
//! By default reading stops at the first invalid line, returning a
//! [`ReadError::Invalid`] that names the line number and text. With
//! [`ReadOptions::skip_invalid`] invalid lines are counted in [`ReadStats`]
//! instead, and the first few kept. I/O errors always stop reading.
//!
//! # Examples
//!
//! ```
//! use std::io::Cursor;
//! use std::net::Ipv4Addr;
//! use ipnetx::ingest::{self, ReadOptions};
//!
//! let feed = "\
//! ## blocklist
//! 192.0.2.0/24
//! 198.51.100.7          # one host
//! 203.0.113.10..203.0.113.20
//! ";
//! let (set, stats) =
//!     ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &ReadOptions::new()).unwrap();
//! assert_eq!(set.len(), 3);
//! assert_eq!(set.count(), 256 + 1 + 11);
//! assert_eq!(stats.entries, 3);
//! assert_eq!(stats.skipped, 1);
//! ```
//!
//! [`IpRange::from_str`]: std::str::FromStr::from_str

use std::io::BufRead;
use std::net::{AddrParseError, IpAddr};

use crate::{
    interfaces::IpAddress,
    ipset::{IpSet, IpSetBuilder},
    prefix::{IpPrefix, ParsePrefixError},
    range::{IpRange, ParseRangeError},
};

/// How much of a line is read; the rest of a longer line is discarded.
///
/// The longest entry, an IPv6 range, is under 100 bytes. A line of this
/// many bytes or more, not counting its newline, is still accepted if a
/// comment starts within the part read, since the rest is ignored anyway;
/// otherwise it is [`InvalidKind::TooLong`].
/// Bounding the line keeps memory bounded even on input with no newlines.
pub const MAX_LINE_LEN: usize = 1024;

/// The most bytes of an invalid line kept in [`InvalidLine::text`].
const MAX_TEXT_LEN: usize = 64;

/// How invalid errors are kept with [`ReadOptions::skip_invalid`], unless
/// [`ReadOptions::keep_errors`] says otherwise.
const DEFAULT_KEEP_ERRORS: usize = 10;

/// Options for [`IpSetBuilder::extend_from_reader`] and [`read_set`].
///
/// [`ReadOptions::new`] (or [`Default`]) is strict: `..` ranges, prefixes and
/// addresses only, `#` comments, and stop at the first invalid line.
///
/// # Examples
///
/// ```
/// use ipnetx::ingest::ReadOptions;
///
/// // A lenient reader for a threat feed of mixed IPv4 and IPv6.
/// let opts = ReadOptions::new()
///     .dash_ranges(true)
///     .semicolon_comments(true)
///     .skip_other_family(true)
///     .skip_invalid(true);
/// # let _ = opts;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ReadOptions {
    dash_ranges: bool,
    semicolon_comments: bool,
    skip_invalid: bool,
    skip_other_family: bool,
    keep_errors: usize,
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadOptions {
    /// The strict defaults: every option off, keeping the first 10 errors
    /// if [`skip_invalid`](ReadOptions::skip_invalid) is turned on.
    ///
    /// # Examples
    ///
    /// ```
    /// use ipnetx::ingest::ReadOptions;
    ///
    /// assert_eq!(ReadOptions::new(), ReadOptions::default());
    /// ```
    pub const fn new() -> Self {
        Self {
            dash_ranges: false,
            semicolon_comments: false,
            skip_invalid: false,
            skip_other_family: false,
            keep_errors: DEFAULT_KEEP_ERRORS,
        }
    }

    /// Accept `start-end` ranges, the form common in threat feeds and
    /// firewall exports, with optional spaces around the dash. Off by
    /// default, when such a line is [`InvalidKind::DashRange`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let line = "10.0.0.1 - 10.0.0.4";
    /// let strict = ingest::read_set::<Ipv4Addr, _>(Cursor::new(line), &ReadOptions::new());
    /// assert!(strict.is_err());
    ///
    /// let opts = ReadOptions::new().dash_ranges(true);
    /// let (set, _) = ingest::read_set::<Ipv4Addr, _>(Cursor::new(line), &opts).unwrap();
    /// assert_eq!(set.count(), 4);
    /// ```
    pub const fn dash_ranges(mut self, yes: bool) -> Self {
        self.dash_ranges = yes;
        self
    }

    /// Also treat `;` as starting a comment, as some exports (DROP lists,
    /// for one) do. `#` always does.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let feed = "; header\n192.0.2.0/24 ; SBL123\n";
    /// let opts = ReadOptions::new().semicolon_comments(true);
    /// let (set, _) = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &opts).unwrap();
    /// assert_eq!(set.count(), 256);
    /// ```
    pub const fn semicolon_comments(mut self, yes: bool) -> Self {
        self.semicolon_comments = yes;
        self
    }

    /// Skip invalid lines, counting them in [`ReadStats::invalid`] and
    /// keeping the first few in [`ReadStats::errors`], instead of stopping
    /// at the first one. I/O errors still stop reading.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let feed = "192.0.2.1\nnot an address\n192.0.2.2\n";
    /// let opts = ReadOptions::new().skip_invalid(true);
    /// let (set, stats) = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &opts).unwrap();
    /// assert_eq!(set.count(), 2);
    /// assert_eq!(stats.invalid, 1);
    /// assert_eq!(stats.errors[0].line(), 2);
    /// ```
    pub const fn skip_invalid(mut self, yes: bool) -> Self {
        self.skip_invalid = yes;
        self
    }

    /// Skip entries of the other address family, counting them in
    /// [`ReadStats::other_family`], instead of treating them as
    /// [`InvalidKind::OtherFamily`]. Useful to split a mixed feed by reading
    /// it once per family.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv6Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let feed = "192.0.2.0/24\n2001:db8::/32\n";
    /// let opts = ReadOptions::new().skip_other_family(true);
    /// let (set, stats) = ingest::read_set::<Ipv6Addr, _>(Cursor::new(feed), &opts).unwrap();
    /// assert_eq!(set.len(), 1);
    /// assert_eq!(stats.other_family, 1);
    /// ```
    pub const fn skip_other_family(mut self, yes: bool) -> Self {
        self.skip_other_family = yes;
        self
    }

    /// How many invalid lines [`skip_invalid`](ReadOptions::skip_invalid)
    /// keeps in [`ReadStats::errors`]; the rest are only counted. 10 by
    /// default.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let feed = "x\ny\nz\n";
    /// let opts = ReadOptions::new().skip_invalid(true).keep_errors(2);
    /// let (_, stats) = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &opts).unwrap();
    /// assert_eq!(stats.invalid, 3);
    /// assert_eq!(stats.errors.len(), 2);
    /// ```
    pub const fn keep_errors(mut self, count: usize) -> Self {
        self.keep_errors = count;
        self
    }
}

/// What a read did, returned by [`IpSetBuilder::extend_from_reader`] and
/// [`read_set`].
///
/// Every line is counted once: `lines == entries + skipped + other_family
/// + invalid`.
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
/// use std::net::Ipv4Addr;
/// use ipnetx::ingest::{self, ReadOptions};
///
/// let feed = "# hosts\n\n192.0.2.1\n192.0.2.1\n";
/// let (_, stats) =
///     ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &ReadOptions::new()).unwrap();
/// assert_eq!((stats.lines, stats.entries, stats.skipped), (4, 2, 2));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadStats {
    /// Lines read, including a final line with no newline.
    pub lines: usize,
    /// Entries added to the builder, duplicates included.
    pub entries: usize,
    /// Blank and comment-only lines.
    pub skipped: usize,
    /// Entries of the other family, skipped by
    /// [`ReadOptions::skip_other_family`].
    pub other_family: usize,
    /// Invalid lines, skipped by [`ReadOptions::skip_invalid`].
    pub invalid: usize,
    /// The first [`ReadOptions::keep_errors`] invalid lines, in order.
    pub errors: Vec<InvalidLine>,
}

/// Why a line is invalid: the kind of an [`InvalidLine`].
///
/// Kinds that wrap a parse error return it from
/// [`Error::source`](std::error::Error::source) on [`InvalidLine`] and
/// [`ReadError`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidKind {
    /// A line with a `/` that is not a valid prefix.
    Prefix(ParsePrefixError),
    /// A line with `..` (or a dash, with [`ReadOptions::dash_ranges`]) that
    /// is not a valid range.
    Range(ParseRangeError),
    /// A line that is not a valid address of either family.
    Address(AddrParseError),
    /// A range whose start is after its end.
    InvertedRange,
    /// A valid entry of the other address family.
    OtherFamily,
    /// A dash range, while [`ReadOptions::dash_ranges`] is off.
    DashRange,
    /// An entry that is not valid UTF-8 (comments need not be).
    NotUtf8,
    /// A line of [`MAX_LINE_LEN`] bytes or more with no comment within them.
    TooLong,
}

impl std::fmt::Display for InvalidKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Kinds that wrap an error leave the detail to `source`.
        f.write_str(match self {
            Self::Prefix(_) => "invalid prefix",
            Self::Range(_) => "invalid range",
            Self::Address(_) => "invalid address",
            Self::InvertedRange => "range start is after its end",
            Self::OtherFamily => "address of the other IP family",
            Self::DashRange => "dash range, and dash ranges are not enabled",
            Self::NotUtf8 => "entry is not valid UTF-8",
            Self::TooLong => "line is too long",
        })
    }
}

/// An invalid line: its number, its text, and why.
///
/// # Examples
///
/// ```
/// use std::error::Error;
/// use std::io::Cursor;
/// use std::net::Ipv4Addr;
/// use ipnetx::ingest::{self, InvalidKind, ReadError, ReadOptions};
///
/// let feed = "192.0.2.0/24\n192.0.2.0/33\n";
/// let err = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &ReadOptions::new()).unwrap_err();
/// let ReadError::Invalid(line) = &err else { panic!() };
/// assert_eq!(line.line(), 2);
/// assert_eq!(line.text(), "192.0.2.0/33");
/// assert!(matches!(line.kind(), InvalidKind::Prefix(_)));
/// assert_eq!(err.to_string(), r#"line 2: invalid prefix: "192.0.2.0/33""#);
/// assert_eq!(err.source().unwrap().to_string(), "invalid prefix length");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidLine {
    line: usize,
    text: String,
    kind: InvalidKind,
}

impl InvalidLine {
    fn new(line: usize, text: &str, kind: InvalidKind) -> Self {
        Self {
            line,
            text: truncate(text),
            kind,
        }
    }

    /// The 1-based line number.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let err = ingest::read_set::<Ipv4Addr, _>(Cursor::new("\n\nbad\n"), &ReadOptions::new())
    ///     .unwrap_err();
    /// assert_eq!(err.line(), 3);
    /// ```
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The entry, without whitespace and comments, cut to 64 bytes with
    /// `…` appended if it was longer. A line that is not UTF-8 is shown
    /// with replacement characters.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadError, ReadOptions};
    ///
    /// let feed = "  bad  # note\n";
    /// let err = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &ReadOptions::new())
    ///     .unwrap_err();
    /// let ReadError::Invalid(line) = err else { panic!() };
    /// assert_eq!(line.text(), "bad");
    /// ```
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Why the line is invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, InvalidKind, ReadError, ReadOptions};
    ///
    /// let feed = "10.0.0.9..10.0.0.1\n";
    /// let err = ingest::read_set::<Ipv4Addr, _>(Cursor::new(feed), &ReadOptions::new())
    ///     .unwrap_err();
    /// let ReadError::Invalid(line) = err else { panic!() };
    /// assert_eq!(line.kind(), &InvalidKind::InvertedRange);
    /// ```
    #[must_use]
    pub fn kind(&self) -> &InvalidKind {
        &self.kind
    }
}

impl std::fmt::Display for InvalidLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}: {:?}", self.line, self.kind, self.text)
    }
}

impl std::error::Error for InvalidLine {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            InvalidKind::Prefix(err) => Some(err),
            InvalidKind::Range(err) => Some(err),
            InvalidKind::Address(err) => Some(err),
            _ => None,
        }
    }
}

/// An error from [`IpSetBuilder::extend_from_reader`] or [`read_set`].
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
/// use std::net::Ipv4Addr;
/// use ipnetx::ingest::{self, ReadError, ReadOptions};
///
/// match ingest::read_set::<Ipv4Addr, _>(Cursor::new("2001:db8::1\n"), &ReadOptions::new()) {
///     Ok(_) => unreachable!(),
///     Err(ReadError::Invalid(line)) => println!("skipping feed: {line}"),
///     Err(ReadError::Io { line, source }) => println!("read failed at line {line}: {source}"),
///     Err(other) => println!("{other}"),
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// Reading failed; the source is the I/O error.
    Io {
        /// The 1-based number of the line being read.
        line: usize,
        /// The error from the reader.
        source: std::io::Error,
    },
    /// A line is invalid, and [`ReadOptions::skip_invalid`] is off. The
    /// source is the line's parse error, if it has one.
    Invalid(InvalidLine),
}

impl ReadError {
    /// The 1-based number of the line the error is on.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::{self, ReadOptions};
    ///
    /// let err = ingest::read_set::<Ipv4Addr, _>(Cursor::new("# ok\nbad"), &ReadOptions::new())
    ///     .unwrap_err();
    /// assert_eq!(err.line(), 2);
    /// ```
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Io { line, .. } => *line,
            Self::Invalid(invalid) => invalid.line,
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { line, .. } => write!(f, "I/O error reading line {line}"),
            Self::Invalid(invalid) => invalid.fmt(f),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Invalid(invalid) => invalid.source(),
        }
    }
}

/// Reads a set from `reader`, one entry per line: [`IpSetBuilder::new`],
/// then [`extend_from_reader`](IpSetBuilder::extend_from_reader), then
/// [`build`](IpSetBuilder::build).
///
/// # Errors
///
/// See [`IpSetBuilder::extend_from_reader`].
///
/// # Examples
///
/// ```no_run
/// use std::fs::File;
/// use std::io::BufReader;
/// use std::net::Ipv4Addr;
/// use ipnetx::ingest::{self, ReadOptions};
///
/// let file = BufReader::new(File::open("blocklist.txt")?);
/// let (set, stats) = ingest::read_set::<Ipv4Addr, _>(file, &ReadOptions::new())?;
/// println!("{} entries -> {} ranges", stats.entries, set.len());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn read_set<A: IpAddress, R: BufRead>(
    reader: R,
    opts: &ReadOptions,
) -> Result<(IpSet<A>, ReadStats), ReadError> {
    let mut builder = IpSetBuilder::new();
    let stats = builder.extend_from_reader(reader, opts)?;
    Ok((builder.build(), stats))
}

impl<A: IpAddress> IpSetBuilder<A> {
    /// Adds every entry in `reader`, one per line, in the
    /// [format](crate::ingest#format) of the [`ingest`](crate::ingest)
    /// module.
    ///
    /// Lines are parsed in the reader's own buffer where they fit (else
    /// copied into one reused buffer), never collected, and each entry is
    /// added as it is read, so with the builder's merging, memory
    /// follows the distinct ranges rather than the input. Wrap a file in a
    /// [`BufReader`](std::io::BufReader).
    ///
    /// # Errors
    ///
    /// [`ReadError::Io`] if reading fails, and [`ReadError::Invalid`] at the
    /// first invalid line unless [`ReadOptions::skip_invalid`] is on. The
    /// entries before the error stay added.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::io::Cursor;
    /// use std::net::Ipv4Addr;
    /// use ipnetx::ingest::ReadOptions;
    /// use ipnetx::ipset::IpSetBuilder;
    ///
    /// let mut builder = IpSetBuilder::<Ipv4Addr>::new();
    /// builder.add_ip(Ipv4Addr::new(192, 0, 2, 1));
    /// let stats = builder
    ///     .extend_from_reader(Cursor::new("192.0.2.2\r\n192.0.2.3"), &ReadOptions::new())
    ///     .unwrap();
    /// assert_eq!(stats.entries, 2);
    /// assert_eq!(builder.build().count(), 3);
    /// ```
    pub fn extend_from_reader<R: BufRead>(
        &mut self,
        mut reader: R,
        opts: &ReadOptions,
    ) -> Result<ReadStats, ReadError> {
        let mut stats = ReadStats::default();
        let mut buf = Vec::new();
        loop {
            let line = stats.lines + 1;
            let io = |source| ReadError::Io { line, source };
            // A line wholly in the reader's buffer is parsed in place. This
            // is only faster (about 8% on short lines), never different: the
            // copying path below reads the same lines the same way.
            let fast = match reader.fill_buf() {
                Ok(available) => match available.iter().position(|&b| b == b'\n') {
                    Some(end) if end < MAX_LINE_LEN => Some((
                        parse_line(skip_bom(&available[..end], line), false, opts),
                        end + 1,
                    )),
                    _ => None,
                },
                // `read_until` below retries.
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => None,
                Err(err) => return Err(io(err)),
            };
            let outcome = if let Some((outcome, used)) = fast {
                reader.consume(used);
                outcome
            } else {
                // The line spans buffer refills, is the last, or is too long.
                buf.clear();
                let read = std::io::Read::take(&mut reader, MAX_LINE_LEN as u64)
                    .read_until(b'\n', &mut buf)
                    .map_err(io)?;
                if read == 0 {
                    return Ok(stats);
                }
                let cut = buf.last() != Some(&b'\n') && read == MAX_LINE_LEN;
                if cut {
                    reader.skip_until(b'\n').map_err(io)?;
                }
                parse_line(skip_bom(&buf, line), cut, opts)
            };
            stats.lines = line;
            match outcome {
                Ok(Some(range)) => {
                    self.add_range(range);
                    stats.entries += 1;
                }
                Ok(None) => stats.skipped += 1,
                Err((_, InvalidKind::OtherFamily)) if opts.skip_other_family => {
                    stats.other_family += 1;
                }
                Err((text, kind)) => {
                    let invalid = InvalidLine::new(line, &text, kind);
                    if !opts.skip_invalid {
                        return Err(ReadError::Invalid(invalid));
                    }
                    stats.invalid += 1;
                    if stats.errors.len() < opts.keep_errors {
                        stats.errors.push(invalid);
                    }
                }
            }
        }
    }
}

/// `bytes` without the UTF-8 byte order mark that may start line 1.
fn skip_bom(bytes: &[u8], line: usize) -> &[u8] {
    if line == 1 {
        bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
    } else {
        bytes
    }
}

/// Parses one line: `Ok(None)` for a blank or comment line, or else the
/// entry, or its text and why it is invalid. `cut` says the line was too
/// long and only its start was read.
///
/// Comments are cut before decoding, so a comment need not be UTF-8: `#`
/// and `;` never occur inside a multi-byte UTF-8 sequence.
fn parse_line<A: IpAddress>(
    line: &[u8],
    cut: bool,
    opts: &ReadOptions,
) -> Result<Option<IpRange<A>>, (String, InvalidKind)> {
    let comment = line
        .iter()
        .position(|&b| b == b'#' || (opts.semicolon_comments && b == b';'));
    let entry = &line[..comment.unwrap_or(line.len())];
    let Ok(entry) = std::str::from_utf8(entry) else {
        let text = String::from_utf8_lossy(entry);
        return Err((text.trim().into(), InvalidKind::NotUtf8));
    };
    let entry = entry.trim();
    if cut && comment.is_none() {
        return Err((entry.into(), InvalidKind::TooLong));
    }
    if entry.is_empty() {
        return Ok(None);
    }
    parse_entry(entry, opts)
        .map(Some)
        .map_err(|kind| (entry.into(), kind))
}

/// Parses a trimmed, non-empty entry.
fn parse_entry<A: IpAddress>(entry: &str, opts: &ReadOptions) -> Result<IpRange<A>, InvalidKind> {
    if let Some((addr, _)) = entry.split_once('/') {
        return entry
            .parse::<IpPrefix<A>>()
            .map(|p| p.to_range())
            .map_err(|err| {
                if err == ParsePrefixError::InvalidAddress && is_other_family::<A>(addr) {
                    InvalidKind::OtherFamily
                } else {
                    InvalidKind::Prefix(err)
                }
            });
    }
    let (range, start, end) = if let Some((start, end)) = entry.split_once("..") {
        (entry.parse::<IpRange<A>>(), start, end)
    } else if let Some((start, end)) = entry.split_once('-') {
        let (start, end) = (start.trim(), end.trim());
        if opts.dash_ranges {
            (parse_dash_range(start, end), start, end)
        } else if start.parse::<IpAddr>().is_ok() && end.parse::<IpAddr>().is_ok() {
            return Err(InvalidKind::DashRange);
        } else {
            return Err(parse_address::<A>(entry).unwrap_err());
        }
    } else {
        return parse_address(entry);
    };
    match range {
        Ok(range) if range.is_valid() => Ok(range),
        Ok(_) => Err(InvalidKind::InvertedRange),
        // A range is of the other family only if both ends are, so that a
        // mixed range is never skipped as the other family.
        Err(_) if is_other_family::<A>(start) && is_other_family::<A>(end) => {
            Err(InvalidKind::OtherFamily)
        }
        Err(err) => Err(InvalidKind::Range(err)),
    }
}

/// Parses a single address as a host range.
fn parse_address<A: IpAddress>(entry: &str) -> Result<IpRange<A>, InvalidKind> {
    match A::parse_addr(entry) {
        Some(ip) => Ok(IpRange::new(ip, ip)),
        None => Err(match entry.parse::<IpAddr>() {
            Ok(_) => InvalidKind::OtherFamily,
            Err(err) => InvalidKind::Address(err),
        }),
    }
}

/// Parses a dash range from its trimmed start and end, with the errors of
/// [`IpRange::from_str`](std::str::FromStr::from_str).
fn parse_dash_range<A: IpAddress>(start: &str, end: &str) -> Result<IpRange<A>, ParseRangeError> {
    let start = A::parse_addr(start).ok_or(ParseRangeError::InvalidStart)?;
    let end = A::parse_addr(end).ok_or(ParseRangeError::InvalidEnd)?;
    Ok(IpRange::new(start, end))
}

/// Whether `addr` is an address of the other family than `A`.
fn is_other_family<A: IpAddress>(addr: &str) -> bool {
    A::parse_addr(addr).is_none() && addr.parse::<IpAddr>().is_ok()
}

/// `text` cut to [`MAX_TEXT_LEN`] bytes at a character boundary, with `…`
/// appended if anything was cut.
fn truncate(text: &str) -> String {
    if text.len() <= MAX_TEXT_LEN {
        return text.into();
    }
    let mut end = MAX_TEXT_LEN;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::io::{self, Cursor, Read};
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Reads `text` from a `Cursor`, which holds it all in its buffer, so
    /// that every line but an unterminated last one is parsed in place, and
    /// checks that a reader with a 3-byte buffer, which copies every line,
    /// reads the same.
    fn read<A: IpAddress>(
        text: &str,
        opts: &ReadOptions,
    ) -> Result<(IpSet<A>, ReadStats), ReadError> {
        let whole = read_set(Cursor::new(text), opts);
        let tiny = read_set::<A, _>(io::BufReader::with_capacity(3, text.as_bytes()), opts);
        assert_eq!(format!("{whole:?}"), format!("{tiny:?}"));
        whole
    }

    fn strict<A: IpAddress>(text: &str) -> Result<(IpSet<A>, ReadStats), ReadError> {
        read(text, &ReadOptions::new())
    }

    /// The invalid line `err` reports, or `None` for an I/O error.
    fn as_invalid(err: &ReadError) -> Option<&InvalidLine> {
        match err {
            ReadError::Invalid(invalid) => Some(invalid),
            ReadError::Io { .. } => None,
        }
    }

    fn invalid<A: IpAddress>(text: &str, opts: &ReadOptions) -> InvalidLine {
        let err = read::<A>(text, opts).unwrap_err();
        as_invalid(&err).expect("an invalid line").clone()
    }

    fn set<A: IpAddress>(entries: &[&str]) -> IpSet<A> {
        let mut builder = IpSetBuilder::new();
        for entry in entries {
            match entry.parse::<IpPrefix<A>>() {
                Ok(prefix) => builder.add_prefix(prefix),
                Err(_) => builder.add_range(entry.parse().unwrap()),
            }
        }
        builder.build()
    }

    /// A reader that yields `data`, then fails.
    struct FailAfter {
        data: Cursor<Vec<u8>>,
    }

    impl Read for FailAfter {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.data.read(out)? {
                0 => Err(io::Error::other("disk on fire")),
                n => Ok(n),
            }
        }
    }

    fn failing(data: &str) -> io::BufReader<FailAfter> {
        io::BufReader::with_capacity(
            4,
            FailAfter {
                data: Cursor::new(data.as_bytes().to_vec()),
            },
        )
    }

    // --- Entries and layout ---

    // cargo test ingest::tests::test_v4_entry_forms
    #[test]
    fn test_v4_entry_forms() {
        let (got, stats) =
            strict::<Ipv4Addr>("10.0.0.0/8\n192.0.2.1\n198.51.100.1..198.51.100.9\n").unwrap();
        let want = set(&["10.0.0.0/8", "192.0.2.1/32", "198.51.100.1..198.51.100.9"]);
        assert_eq!(got, want);
        assert_eq!(stats.lines, 3);
        assert_eq!(stats.entries, 3);
        assert_eq!(stats.skipped, 0);
    }

    // cargo test ingest::tests::test_v6_entry_forms
    #[test]
    fn test_v6_entry_forms() {
        let (got, stats) = strict::<Ipv6Addr>("2001:db8::/32\n::1\nfe80::1..fe80::9\n").unwrap();
        let want = set(&["2001:db8::/32", "::1/128", "fe80::1..fe80::9"]);
        assert_eq!(got, want);
        assert_eq!(stats.entries, 3);
    }

    // cargo test ingest::tests::test_v4_prefix_with_host_bits
    #[test]
    fn test_v4_prefix_with_host_bits() {
        let (got, _) = strict::<Ipv4Addr>("10.1.2.3/8\n").unwrap();
        assert_eq!(got, set(&["10.0.0.0/8"]));
    }

    // cargo test ingest::tests::test_v6_prefix_with_host_bits
    #[test]
    fn test_v6_prefix_with_host_bits() {
        let (got, _) = strict::<Ipv6Addr>("2001:db8::1/32\n").unwrap();
        assert_eq!(got, set(&["2001:db8::/32"]));
    }

    // cargo test ingest::tests::test_v4_comments_and_blank_lines
    #[test]
    fn test_v4_comments_and_blank_lines() {
        let text = "# header\n\n   \n\t\n10.0.0.1 # trailing\n10.0.0.2#tight\n  # indented\n";
        let (got, stats) = strict::<Ipv4Addr>(text).unwrap();
        assert_eq!(got, set(&["10.0.0.1..10.0.0.2"]));
        assert_eq!(stats.lines, 7);
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.skipped, 5);
    }

    // cargo test ingest::tests::test_v6_comments_and_blank_lines
    #[test]
    fn test_v6_comments_and_blank_lines() {
        let text = "# header\n\n::1 # loopback\n  # indented\n";
        let (got, stats) = strict::<Ipv6Addr>(text).unwrap();
        assert_eq!(got, set(&["::1/128"]));
        assert_eq!((stats.lines, stats.entries, stats.skipped), (4, 1, 3));
    }

    // cargo test ingest::tests::test_v4_semicolon_comments
    #[test]
    fn test_v4_semicolon_comments() {
        let text = "; header\n10.0.0.0/8 ; SBL1\n";
        let opts = ReadOptions::new().semicolon_comments(true);
        let (got, stats) = read::<Ipv4Addr>(text, &opts).unwrap();
        assert_eq!(got, set(&["10.0.0.0/8"]));
        assert_eq!(stats.skipped, 1);
        // Off by default: `;` is part of the entry.
        let err = invalid::<Ipv4Addr>(text, &ReadOptions::new());
        assert_eq!(err.line(), 1);
        assert_eq!(err.text(), "; header");
    }

    // cargo test ingest::tests::test_v6_semicolon_comments
    #[test]
    fn test_v6_semicolon_comments() {
        let opts = ReadOptions::new().semicolon_comments(true);
        let (got, _) = read::<Ipv6Addr>("2001:db8::/32;x\n", &opts).unwrap();
        assert_eq!(got, set(&["2001:db8::/32"]));
        assert!(strict::<Ipv6Addr>("2001:db8::/32;x\n").is_err());
    }

    // cargo test ingest::tests::test_v4_crlf_and_whitespace
    #[test]
    fn test_v4_crlf_and_whitespace() {
        let text = "  10.0.0.1  \r\n\t10.0.0.3\t\r\n\r\n10.0.0.0/31 \r\n";
        let (got, stats) = strict::<Ipv4Addr>(text).unwrap();
        assert_eq!(got, set(&["10.0.0.0..10.0.0.1", "10.0.0.3/32"]));
        assert_eq!((stats.lines, stats.entries, stats.skipped), (4, 3, 1));
    }

    // cargo test ingest::tests::test_v6_crlf_and_whitespace
    #[test]
    fn test_v6_crlf_and_whitespace() {
        let (got, _) = strict::<Ipv6Addr>(" ::1 \r\n\t::2\r\n").unwrap();
        assert_eq!(got, set(&["::1..::2"]));
    }

    // cargo test ingest::tests::test_v4_missing_final_newline
    #[test]
    fn test_v4_missing_final_newline() {
        let (got, stats) = strict::<Ipv4Addr>("10.0.0.1\n10.0.0.2").unwrap();
        assert_eq!(got, set(&["10.0.0.1..10.0.0.2"]));
        assert_eq!(stats.lines, 2);
    }

    // cargo test ingest::tests::test_v6_missing_final_newline
    #[test]
    fn test_v6_missing_final_newline() {
        let (got, stats) = strict::<Ipv6Addr>("::1\n::2").unwrap();
        assert_eq!(got, set(&["::1..::2"]));
        assert_eq!(stats.lines, 2);
    }

    // cargo test ingest::tests::test_v4_empty_input
    #[test]
    fn test_v4_empty_input() {
        let (got, stats) = strict::<Ipv4Addr>("").unwrap();
        assert!(got.is_empty());
        assert_eq!(stats, ReadStats::default());
    }

    // cargo test ingest::tests::test_v6_empty_input
    #[test]
    fn test_v6_empty_input() {
        let (got, stats) = strict::<Ipv6Addr>("").unwrap();
        assert!(got.is_empty());
        assert_eq!(stats, ReadStats::default());
    }

    // cargo test ingest::tests::test_v4_byte_order_mark
    #[test]
    fn test_v4_byte_order_mark() {
        let (got, _) = strict::<Ipv4Addr>("\u{feff}10.0.0.1\n").unwrap();
        assert_eq!(got, set(&["10.0.0.1/32"]));
        // Only at the start of the input.
        assert_eq!(
            invalid::<Ipv4Addr>("10.0.0.1\n\u{feff}10.0.0.2\n", &ReadOptions::new()).line(),
            2
        );
    }

    // cargo test ingest::tests::test_v6_byte_order_mark
    #[test]
    fn test_v6_byte_order_mark() {
        let (got, _) = strict::<Ipv6Addr>("\u{feff}::1\n").unwrap();
        assert_eq!(got, set(&["::1/128"]));
    }

    // cargo test ingest::tests::test_v4_extends_existing_builder
    #[test]
    fn test_v4_extends_existing_builder() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        builder.add_ip(Ipv4Addr::new(10, 0, 0, 1));
        builder.remove_ip(Ipv4Addr::new(10, 0, 0, 3));
        let stats = builder
            .extend_from_reader(Cursor::new("10.0.0.2..10.0.0.4\n"), &ReadOptions::new())
            .unwrap();
        assert_eq!(stats.entries, 1);
        assert_eq!(builder.build(), set(&["10.0.0.1..10.0.0.2", "10.0.0.4/32"]));
    }

    // cargo test ingest::tests::test_v6_extends_existing_builder
    #[test]
    fn test_v6_extends_existing_builder() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        builder.add_ip("::1".parse().unwrap());
        builder
            .extend_from_reader(Cursor::new("::2\n"), &ReadOptions::new())
            .unwrap();
        assert_eq!(builder.build(), set(&["::1..::2"]));
    }

    // --- Invalid lines ---

    // cargo test ingest::tests::test_v4_bad_line_numbers
    #[test]
    fn test_v4_bad_line_numbers() {
        let text = "# c\n10.0.0.1\n\n10.0.0.0/33  # oops\n10.0.0.2\n";
        let err = invalid::<Ipv4Addr>(text, &ReadOptions::new());
        assert_eq!(err.line(), 4);
        assert_eq!(err.text(), "10.0.0.0/33");
        assert_eq!(
            err.kind(),
            &InvalidKind::Prefix(ParsePrefixError::InvalidMask)
        );
    }

    // cargo test ingest::tests::test_v6_bad_line_numbers
    #[test]
    fn test_v6_bad_line_numbers() {
        let err = invalid::<Ipv6Addr>("::1\r\n::1..zz\r\n", &ReadOptions::new());
        assert_eq!(err.line(), 2);
        assert_eq!(err.text(), "::1..zz");
        assert_eq!(err.kind(), &InvalidKind::Range(ParseRangeError::InvalidEnd));
    }

    // cargo test ingest::tests::test_v4_stop_keeps_earlier_entries
    #[test]
    fn test_v4_stop_keeps_earlier_entries() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        let err = builder
            .extend_from_reader(
                Cursor::new("10.0.0.1\nbad\n10.0.0.2\n"),
                &ReadOptions::new(),
            )
            .unwrap_err();
        assert_eq!(err.line(), 2);
        assert_eq!(builder.build(), set(&["10.0.0.1/32"]));
    }

    // cargo test ingest::tests::test_v6_stop_keeps_earlier_entries
    #[test]
    fn test_v6_stop_keeps_earlier_entries() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        let err = builder
            .extend_from_reader(Cursor::new("::1\nbad\n::2\n"), &ReadOptions::new())
            .unwrap_err();
        assert_eq!(err.line(), 2);
        assert_eq!(builder.build(), set(&["::1/128"]));
    }

    // cargo test ingest::tests::test_v4_invalid_kinds
    #[test]
    fn test_v4_invalid_kinds() {
        let kind = |text: &str| {
            invalid::<Ipv4Addr>(text, &ReadOptions::new())
                .kind()
                .clone()
        };
        assert_eq!(
            kind("10.0.0.0/x"),
            InvalidKind::Prefix(ParsePrefixError::InvalidMask)
        );
        assert_eq!(
            kind("10.0.0/8"),
            InvalidKind::Prefix(ParsePrefixError::InvalidAddress)
        );
        assert_eq!(
            kind("10.0.0.x..10.0.0.1"),
            InvalidKind::Range(ParseRangeError::InvalidStart)
        );
        assert_eq!(
            kind("10.0.0.1..10.0.0.x"),
            InvalidKind::Range(ParseRangeError::InvalidEnd)
        );
        assert!(matches!(kind("10.0.0.256"), InvalidKind::Address(_)));
        assert!(matches!(kind("hello-world"), InvalidKind::Address(_)));
        // `..` ranges follow `IpRange::from_str`: no spaces.
        assert_eq!(
            kind("10.0.0.1 .. 10.0.0.2"),
            InvalidKind::Range(ParseRangeError::InvalidStart)
        );
    }

    // cargo test ingest::tests::test_v6_invalid_kinds
    #[test]
    fn test_v6_invalid_kinds() {
        let kind = |text: &str| {
            invalid::<Ipv6Addr>(text, &ReadOptions::new())
                .kind()
                .clone()
        };
        assert_eq!(
            kind("::/129"),
            InvalidKind::Prefix(ParsePrefixError::InvalidMask)
        );
        assert_eq!(
            kind(":::/8"),
            InvalidKind::Prefix(ParsePrefixError::InvalidAddress)
        );
        assert_eq!(
            kind("::x..::1"),
            InvalidKind::Range(ParseRangeError::InvalidStart)
        );
        assert!(matches!(kind("::g"), InvalidKind::Address(_)));
    }

    // cargo test ingest::tests::test_v4_inverted_range
    #[test]
    fn test_v4_inverted_range() {
        let err = invalid::<Ipv4Addr>("10.0.0.1\n10.0.0.9..10.0.0.1\n", &ReadOptions::new());
        assert_eq!((err.line(), err.kind()), (2, &InvalidKind::InvertedRange));
        // A one-address range is not inverted.
        let (got, _) = strict::<Ipv4Addr>("10.0.0.5..10.0.0.5\n").unwrap();
        assert_eq!(got, set(&["10.0.0.5/32"]));
    }

    // cargo test ingest::tests::test_v6_inverted_range
    #[test]
    fn test_v6_inverted_range() {
        let err = invalid::<Ipv6Addr>("::9..::1\n", &ReadOptions::new());
        assert_eq!(err.kind(), &InvalidKind::InvertedRange);
        let (got, _) = strict::<Ipv6Addr>("::5..::5\n").unwrap();
        assert_eq!(got, set(&["::5/128"]));
    }

    // cargo test ingest::tests::test_v4_inverted_dash_range
    #[test]
    fn test_v4_inverted_dash_range() {
        let opts = ReadOptions::new().dash_ranges(true);
        assert_eq!(
            invalid::<Ipv4Addr>("10.0.0.9-10.0.0.1", &opts).kind(),
            &InvalidKind::InvertedRange
        );
    }

    // cargo test ingest::tests::test_v6_inverted_dash_range
    #[test]
    fn test_v6_inverted_dash_range() {
        let opts = ReadOptions::new().dash_ranges(true);
        assert_eq!(
            invalid::<Ipv6Addr>("::9-::1", &opts).kind(),
            &InvalidKind::InvertedRange
        );
    }

    // cargo test ingest::tests::test_v4_skip_invalid
    #[test]
    fn test_v4_skip_invalid() {
        let text = "bad1\n10.0.0.1\n10.0.0.9..10.0.0.1\n\n10.0.0.2\nbad2\n";
        let opts = ReadOptions::new().skip_invalid(true);
        let (got, stats) = read::<Ipv4Addr>(text, &opts).unwrap();
        assert_eq!(got, set(&["10.0.0.1..10.0.0.2"]));
        assert_eq!(stats.lines, 6);
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.invalid, 3);
        let lines: Vec<usize> = stats.errors.iter().map(InvalidLine::line).collect();
        assert_eq!(lines, [1, 3, 6]);
        assert_eq!(stats.errors[1].kind(), &InvalidKind::InvertedRange);
    }

    // cargo test ingest::tests::test_v6_skip_invalid
    #[test]
    fn test_v6_skip_invalid() {
        let opts = ReadOptions::new().skip_invalid(true);
        let (got, stats) = read::<Ipv6Addr>("::1\n::x\n::2\n", &opts).unwrap();
        assert_eq!(got, set(&["::1..::2"]));
        assert_eq!(stats.invalid, 1);
        assert_eq!(stats.errors[0].text(), "::x");
    }

    // cargo test ingest::tests::test_v4_keep_errors_limits_kept_errors
    #[test]
    fn test_v4_keep_errors_limits_kept_errors() {
        let text = "x\n".repeat(25);
        let (_, stats) = read::<Ipv4Addr>(&text, &ReadOptions::new().skip_invalid(true)).unwrap();
        assert_eq!(stats.invalid, 25);
        assert_eq!(stats.errors.len(), DEFAULT_KEEP_ERRORS);
        let opts = ReadOptions::new().skip_invalid(true).keep_errors(0);
        let (_, stats) = read::<Ipv4Addr>(&text, &opts).unwrap();
        assert_eq!(stats.invalid, 25);
        assert!(stats.errors.is_empty());
        let opts = ReadOptions::new().skip_invalid(true).keep_errors(3);
        let (_, stats) = read::<Ipv4Addr>(&text, &opts).unwrap();
        assert_eq!(stats.errors.len(), 3);
        assert_eq!(stats.errors[2].line(), 3);
    }

    // cargo test ingest::tests::test_v6_keep_errors_limits_kept_errors
    #[test]
    fn test_v6_keep_errors_limits_kept_errors() {
        let opts = ReadOptions::new().skip_invalid(true).keep_errors(1);
        let (_, stats) = read::<Ipv6Addr>("x\n::1\ny\n", &opts).unwrap();
        assert_eq!(stats.invalid, 2);
        assert_eq!(stats.errors.len(), 1);
        assert_eq!(stats.errors[0].line(), 1);
    }

    // --- Address families ---

    // cargo test ingest::tests::test_v4_other_family
    #[test]
    fn test_v4_other_family() {
        for text in [
            "2001:db8::1",
            "2001:db8::/32",
            "::1..::2",
            "::ffff:10.0.0.1",
        ] {
            let err = invalid::<Ipv4Addr>(text, &ReadOptions::new());
            assert_eq!(err.kind(), &InvalidKind::OtherFamily, "{text}");
        }
        let opts = ReadOptions::new().skip_other_family(true);
        let (got, stats) = read::<Ipv4Addr>("2001:db8::/32\n10.0.0.1\n::1..::2\n", &opts).unwrap();
        assert_eq!(got, set(&["10.0.0.1/32"]));
        assert_eq!((stats.lines, stats.entries, stats.other_family), (3, 1, 2));
        assert_eq!(stats.invalid, 0);
    }

    // cargo test ingest::tests::test_v6_other_family
    #[test]
    fn test_v6_other_family() {
        for text in ["10.0.0.1", "10.0.0.0/8", "10.0.0.1..10.0.0.2"] {
            let err = invalid::<Ipv6Addr>(text, &ReadOptions::new());
            assert_eq!(err.kind(), &InvalidKind::OtherFamily, "{text}");
        }
        let opts = ReadOptions::new().skip_other_family(true).dash_ranges(true);
        let (got, stats) = read::<Ipv6Addr>("10.0.0.1-10.0.0.2\n::1\n", &opts).unwrap();
        assert_eq!(got, set(&["::1/128"]));
        assert_eq!(stats.other_family, 1);
    }

    // cargo test ingest::tests::test_v4_mixed_family_range_is_invalid
    #[test]
    fn test_v4_mixed_family_range_is_invalid() {
        // A range with one end of each family is invalid, never skipped.
        let opts = ReadOptions::new().skip_other_family(true);
        let err = invalid::<Ipv4Addr>("10.0.0.1..::1", &opts);
        assert_eq!(err.kind(), &InvalidKind::Range(ParseRangeError::InvalidEnd));
        let err = invalid::<Ipv4Addr>("::1..10.0.0.1", &opts);
        assert_eq!(
            err.kind(),
            &InvalidKind::Range(ParseRangeError::InvalidStart)
        );
    }

    // cargo test ingest::tests::test_v6_mixed_family_range_is_invalid
    #[test]
    fn test_v6_mixed_family_range_is_invalid() {
        let opts = ReadOptions::new().skip_other_family(true).dash_ranges(true);
        let err = invalid::<Ipv6Addr>("::1-10.0.0.1", &opts);
        assert_eq!(err.kind(), &InvalidKind::Range(ParseRangeError::InvalidEnd));
        let err = invalid::<Ipv6Addr>("10.0.0.1..::1", &opts);
        assert_eq!(
            err.kind(),
            &InvalidKind::Range(ParseRangeError::InvalidStart)
        );
    }

    // cargo test ingest::tests::test_v4_skip_invalid_counts_other_family_as_invalid
    #[test]
    fn test_v4_skip_invalid_counts_other_family_as_invalid() {
        let opts = ReadOptions::new().skip_invalid(true);
        let (_, stats) = read::<Ipv4Addr>("::1\n", &opts).unwrap();
        assert_eq!((stats.invalid, stats.other_family), (1, 0));
        assert_eq!(stats.errors[0].kind(), &InvalidKind::OtherFamily);
    }

    // cargo test ingest::tests::test_v6_skip_invalid_counts_other_family_as_invalid
    #[test]
    fn test_v6_skip_invalid_counts_other_family_as_invalid() {
        let opts = ReadOptions::new().skip_invalid(true);
        let (_, stats) = read::<Ipv6Addr>("10.0.0.1\n", &opts).unwrap();
        assert_eq!((stats.invalid, stats.other_family), (1, 0));
    }

    // --- Dash ranges ---

    // cargo test ingest::tests::test_v4_dash_ranges
    #[test]
    fn test_v4_dash_ranges() {
        let text = "10.0.0.1-10.0.0.4\n10.0.1.0 - 10.0.1.255\n10.0.2.0\t-10.0.2.1 # c\n";
        let err = invalid::<Ipv4Addr>(text, &ReadOptions::new());
        assert_eq!((err.line(), err.kind()), (1, &InvalidKind::DashRange));
        let opts = ReadOptions::new().dash_ranges(true);
        let (got, stats) = read::<Ipv4Addr>(text, &opts).unwrap();
        assert_eq!(
            got,
            set(&["10.0.0.1..10.0.0.4", "10.0.1.0/24", "10.0.2.0..10.0.2.1"])
        );
        assert_eq!(stats.entries, 3);
    }

    // cargo test ingest::tests::test_v6_dash_ranges
    #[test]
    fn test_v6_dash_ranges() {
        let err = invalid::<Ipv6Addr>("::1-::4", &ReadOptions::new());
        assert_eq!(err.kind(), &InvalidKind::DashRange);
        let opts = ReadOptions::new().dash_ranges(true);
        let (got, _) = read::<Ipv6Addr>("::1 - ::4\n", &opts).unwrap();
        assert_eq!(got, set(&["::1..::4"]));
    }

    // cargo test ingest::tests::test_v4_bad_dash_ranges
    #[test]
    fn test_v4_bad_dash_ranges() {
        let on = ReadOptions::new().dash_ranges(true);
        let kind = |text: &str, opts: &ReadOptions| invalid::<Ipv4Addr>(text, opts).kind().clone();
        assert_eq!(
            kind("x-10.0.0.1", &on),
            InvalidKind::Range(ParseRangeError::InvalidStart)
        );
        assert_eq!(
            kind("10.0.0.1-x", &on),
            InvalidKind::Range(ParseRangeError::InvalidEnd)
        );
        assert_eq!(
            kind("10.0.0.1-", &on),
            InvalidKind::Range(ParseRangeError::InvalidEnd)
        );
        // Off, a dash is only blamed when both sides are addresses.
        let off = ReadOptions::new();
        assert!(matches!(kind("x-10.0.0.1", &off), InvalidKind::Address(_)));
        assert!(matches!(kind("10.0.0.1-x", &off), InvalidKind::Address(_)));
        assert_eq!(kind("::1-10.0.0.1", &off), InvalidKind::DashRange);
    }

    // cargo test ingest::tests::test_v6_bad_dash_ranges
    #[test]
    fn test_v6_bad_dash_ranges() {
        let on = ReadOptions::new().dash_ranges(true);
        let kind = |text: &str| invalid::<Ipv6Addr>(text, &on).kind().clone();
        assert_eq!(
            kind("::x-::1"),
            InvalidKind::Range(ParseRangeError::InvalidStart)
        );
        assert_eq!(
            kind("::1-::x"),
            InvalidKind::Range(ParseRangeError::InvalidEnd)
        );
    }

    // --- Bytes ---

    // cargo test ingest::tests::test_v4_not_utf8
    #[test]
    fn test_v4_not_utf8() {
        let bytes = b"10.0.0.1\n10.0.0.\xff\n10.0.0.2 # caf\xe9\n".to_vec();
        let err = read_set::<Ipv4Addr, _>(Cursor::new(&bytes), &ReadOptions::new()).unwrap_err();
        let err = as_invalid(&err).expect("an invalid line");
        assert_eq!((err.line(), err.kind()), (2, &InvalidKind::NotUtf8));
        assert_eq!(err.text(), "10.0.0.\u{fffd}");
        // A comment need not be UTF-8.
        let opts = ReadOptions::new().skip_invalid(true);
        let (got, stats) = read_set::<Ipv4Addr, _>(Cursor::new(&bytes), &opts).unwrap();
        assert_eq!(got, set(&["10.0.0.1..10.0.0.2"]));
        assert_eq!(stats.invalid, 1);
    }

    // cargo test ingest::tests::test_v6_not_utf8
    #[test]
    fn test_v6_not_utf8() {
        let bytes = b"::\xff\n".to_vec();
        let opts = ReadOptions::new().skip_invalid(true);
        let (_, stats) = read_set::<Ipv6Addr, _>(Cursor::new(bytes), &opts).unwrap();
        assert_eq!(stats.errors[0].kind(), &InvalidKind::NotUtf8);
    }

    // cargo test ingest::tests::test_v4_long_lines
    #[test]
    fn test_v4_long_lines() {
        let pad = " ".repeat(MAX_LINE_LEN);
        // A long comment is fine, as long as it starts within the limit.
        let text = format!("10.0.0.1 # {pad}\n10.0.0.2\n");
        let (got, stats) = strict::<Ipv4Addr>(&text).unwrap();
        assert_eq!(got, set(&["10.0.0.1..10.0.0.2"]));
        assert_eq!(stats.lines, 2);
        // Without one the line is too long, and the next line is still line 2.
        let text = format!("10.0.0.1{pad}# c\n10.0.0.2\nbad\n");
        let opts = ReadOptions::new().skip_invalid(true);
        let (got, stats) = read::<Ipv4Addr>(&text, &opts).unwrap();
        assert_eq!(got, set(&["10.0.0.2/32"]));
        assert_eq!(stats.errors[0].kind(), &InvalidKind::TooLong);
        assert_eq!(stats.errors[0].line(), 1);
        assert_eq!(stats.errors[1].line(), 3);
        assert_eq!(stats.lines, 3);
    }

    // cargo test ingest::tests::test_v6_long_lines
    #[test]
    fn test_v6_long_lines() {
        // Just under the limit is read whole; at the limit it is cut.
        let entry = "::1";
        let under = format!("{entry}{}\n", " ".repeat(MAX_LINE_LEN - 1 - entry.len()));
        assert_eq!(strict::<Ipv6Addr>(&under).unwrap().1.entries, 1);
        let at = format!("{entry}{}\n", " ".repeat(MAX_LINE_LEN - entry.len()));
        let err = invalid::<Ipv6Addr>(&at, &ReadOptions::new());
        assert_eq!(err.kind(), &InvalidKind::TooLong);
        // With no newline at all, memory stays bounded and the line is cut.
        let endless = "1".repeat(MAX_LINE_LEN * 8);
        let err = invalid::<Ipv6Addr>(&endless, &ReadOptions::new());
        assert_eq!((err.line(), err.kind()), (1, &InvalidKind::TooLong));
    }

    // cargo test ingest::tests::test_text_is_truncated
    #[test]
    fn test_text_is_truncated() {
        assert_eq!(truncate("short"), "short");
        let exact = "a".repeat(MAX_TEXT_LEN);
        assert_eq!(truncate(&exact), exact);
        let long = "a".repeat(MAX_TEXT_LEN + 1);
        assert_eq!(truncate(&long), format!("{exact}…"));
        // Cut at a character boundary: `é` is two bytes, straddling the limit.
        let wide = format!("{}é", "a".repeat(MAX_TEXT_LEN - 1));
        assert_eq!(
            truncate(&wide),
            format!("{}…", "a".repeat(MAX_TEXT_LEN - 1))
        );
        let err = invalid::<Ipv4Addr>(&long, &ReadOptions::new());
        assert_eq!(err.text(), format!("{exact}…"));
    }

    // --- I/O errors ---

    // cargo test ingest::tests::test_v4_io_error_mid_stream
    #[test]
    fn test_v4_io_error_mid_stream() {
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        let err = builder
            .extend_from_reader(failing("10.0.0.1\n10.0.0.2\n10.0"), &ReadOptions::new())
            .unwrap_err();
        assert!(
            matches!(&err, ReadError::Io { line: 3, source } if source.to_string() == "disk on fire")
        );
        assert!(as_invalid(&err).is_none());
        assert_eq!(err.line(), 3);
        assert_eq!(err.to_string(), "I/O error reading line 3");
        assert_eq!(err.source().unwrap().to_string(), "disk on fire");
        assert_eq!(builder.build(), set(&["10.0.0.1..10.0.0.2"]));
    }

    // cargo test ingest::tests::test_v6_io_error_mid_stream
    #[test]
    fn test_v6_io_error_mid_stream() {
        // I/O errors stop reading even when skipping invalid lines.
        let opts = ReadOptions::new().skip_invalid(true);
        let err = read_set::<Ipv6Addr, _>(failing("::1\n"), &opts).unwrap_err();
        assert!(matches!(err, ReadError::Io { line: 2, .. }));
    }

    // cargo test ingest::tests::test_interrupted_reads_are_retried
    #[test]
    fn test_interrupted_reads_are_retried() {
        /// A reader that is interrupted before every successful read.
        struct Flaky<'a> {
            data: &'a [u8],
            interrupt: bool,
        }
        impl Read for Flaky<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.interrupt = !self.interrupt;
                if self.interrupt {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.data.read(out)
            }
        }
        for capacity in [4, 64] {
            let flaky = Flaky {
                data: b"10.0.0.1\n10.0.0.2\n# c\n10.0.0.3",
                interrupt: false,
            };
            let reader = io::BufReader::with_capacity(capacity, flaky);
            let (got, stats) = read_set::<Ipv4Addr, _>(reader, &ReadOptions::new()).unwrap();
            assert_eq!(got, set(&["10.0.0.1..10.0.0.3"]));
            assert_eq!(stats.lines, 4);
        }
    }

    // cargo test ingest::tests::test_transient_io_error_is_reported
    #[test]
    fn test_transient_io_error_is_reported() {
        /// A reader that fails once, then reads normally: the failure must
        /// be reported, not retried away, and reading can then resume.
        struct FailOnce<'a> {
            data: &'a [u8],
            failed: bool,
        }
        impl Read for FailOnce<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if !self.failed {
                    self.failed = true;
                    return Err(io::Error::other("blip"));
                }
                self.data.read(out)
            }
        }
        let mut reader = io::BufReader::new(FailOnce {
            data: b"10.0.0.1\n",
            failed: false,
        });
        let mut builder = IpSetBuilder::<Ipv4Addr>::new();
        let err = builder
            .extend_from_reader(&mut reader, &ReadOptions::new())
            .unwrap_err();
        assert!(matches!(err, ReadError::Io { line: 1, .. }));
        let stats = builder
            .extend_from_reader(&mut reader, &ReadOptions::new())
            .unwrap();
        assert_eq!(stats.entries, 1);
        assert_eq!(builder.build(), set(&["10.0.0.1/32"]));
    }

    // cargo test ingest::tests::test_io_error_while_discarding_long_line
    #[test]
    fn test_io_error_while_discarding_long_line() {
        let text = "1".repeat(MAX_LINE_LEN + 1);
        let err = read_set::<Ipv4Addr, _>(failing(&text), &ReadOptions::new()).unwrap_err();
        assert!(matches!(err, ReadError::Io { line: 1, .. }));
    }

    // --- Errors ---

    // cargo test ingest::tests::test_error_display_and_source
    #[test]
    fn test_error_display_and_source() {
        let cases: [(&str, &str, Option<&str>); 6] = [
            (
                "10.0.0.0/33",
                r#"line 1: invalid prefix: "10.0.0.0/33""#,
                Some("invalid prefix length"),
            ),
            (
                "10.0.0.1..x",
                r#"line 1: invalid range: "10.0.0.1..x""#,
                Some("invalid end address"),
            ),
            (
                "x",
                r#"line 1: invalid address: "x""#,
                Some("invalid IP address syntax"),
            ),
            (
                "10.0.0.2..10.0.0.1",
                r#"line 1: range start is after its end: "10.0.0.2..10.0.0.1""#,
                None,
            ),
            (
                "::1",
                r#"line 1: address of the other IP family: "::1""#,
                None,
            ),
            (
                "10.0.0.1-10.0.0.2",
                r#"line 1: dash range, and dash ranges are not enabled: "10.0.0.1-10.0.0.2""#,
                None,
            ),
        ];
        for (text, display, source) in cases {
            let err = strict::<Ipv4Addr>(text).unwrap_err();
            assert_eq!(err.to_string(), display);
            assert_eq!(err.source().map(ToString::to_string).as_deref(), source);
            let line = as_invalid(&err).expect("an invalid line");
            assert_eq!(line.to_string(), display);
            assert_eq!(line.source().map(ToString::to_string).as_deref(), source);
        }
        assert_eq!(InvalidKind::NotUtf8.to_string(), "entry is not valid UTF-8");
        assert_eq!(InvalidKind::TooLong.to_string(), "line is too long");
    }

    // cargo test ingest::tests::test_default_options
    #[test]
    fn test_default_options() {
        let opts = ReadOptions::default();
        assert_eq!(opts, ReadOptions::new());
        assert!(!opts.dash_ranges);
        assert!(!opts.semicolon_comments);
        assert!(!opts.skip_invalid);
        assert!(!opts.skip_other_family);
        assert_eq!(opts.keep_errors, DEFAULT_KEEP_ERRORS);
    }

    // --- Memory ---

    // cargo test ingest::tests::test_v4_duplicate_lines_stay_bounded
    #[test]
    fn test_v4_duplicate_lines_stay_bounded() {
        // 100 000 copies of one line, in batches, never hold more than the
        // merge floor.
        let mut builder = IpSetBuilder::<Ipv4Addr>::with_merge_floor(64);
        for _ in 0..1_000 {
            let text = "192.0.2.0/24\n".repeat(100);
            builder
                .extend_from_reader(Cursor::new(text), &ReadOptions::new())
                .unwrap();
            assert!(builder.pending_adds() <= 64);
        }
        assert_eq!(builder.build(), set(&["192.0.2.0/24"]));
    }

    // cargo test ingest::tests::test_v6_duplicate_lines_stay_bounded
    #[test]
    fn test_v6_duplicate_lines_stay_bounded() {
        let mut builder = IpSetBuilder::<Ipv6Addr>::new();
        let text = "2001:db8::/32\n".repeat(100_000);
        let stats = builder
            .extend_from_reader(Cursor::new(text), &ReadOptions::new())
            .unwrap();
        assert_eq!(stats.entries, 100_000);
        assert!(builder.pending_adds() <= 4096);
        assert_eq!(builder.build(), set(&["2001:db8::/32"]));
    }
}

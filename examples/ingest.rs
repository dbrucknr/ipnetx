//! Reads a list of prefixes, ranges and addresses, one per line, into an
//! `IpSet` and prints its size.
//!
//! ```text
//! cargo run --example ingest -- [--v6] [--lenient] [PATH]
//! ```
//!
//! Reads PATH, or stdin if PATH is missing or `-`. `--v6` reads IPv6 instead
//! of IPv4, and `--lenient` accepts `a-b` ranges and `;` comments, skips
//! entries of the other family, and skips invalid lines rather than stopping
//! at the first, logging each to stderr as it is read.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;

use ipnetx::ingest::{self, ReadError, ReadOptions};
use ipnetx::interfaces::IpAddress;
use ipnetx::ipset::IpSetBuilder;

fn main() -> ExitCode {
    let mut v6 = false;
    let mut lenient = false;
    let mut opts = ReadOptions::new();
    let mut path = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--v6" => v6 = true,
            "--lenient" => {
                lenient = true;
                opts = opts
                    .dash_ranges(true)
                    .semicolon_comments(true)
                    .skip_other_family(true)
                    .skip_invalid(true);
            }
            _ if path.is_none() => path = Some(arg),
            _ => {
                eprintln!("usage: ingest [--v6] [--lenient] [PATH]");
                return ExitCode::FAILURE;
            }
        }
    }

    let reader: Box<dyn BufRead> = match path.as_deref() {
        None | Some("-") => Box::new(io::stdin().lock()),
        Some(path) => match File::open(path) {
            Ok(file) => Box::new(BufReader::new(file)),
            Err(err) => {
                eprintln!("{path}: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    let result = match (v6, lenient) {
        (false, false) => run::<Ipv4Addr>(reader, &opts),
        (true, false) => run::<Ipv6Addr>(reader, &opts),
        (false, true) => run_lenient::<Ipv4Addr>(reader, &opts),
        (true, true) => run_lenient::<Ipv6Addr>(reader, &opts),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprint!("error: {err}");
            let mut source = std::error::Error::source(&err);
            while let Some(cause) = source {
                eprint!(": {cause}");
                source = cause.source();
            }
            eprintln!();
            ExitCode::FAILURE
        }
    }
}

fn run<A: IpAddress>(reader: impl BufRead, opts: &ReadOptions) -> Result<(), ingest::ReadError> {
    let (set, stats) = ingest::read_set::<A, _>(reader, opts)?;
    println!("ranges:    {}", set.len());
    println!("addresses: {}", set.count());
    println!(
        "lines:     {} ({} entries, {} blank or comment, {} other family, {} invalid)",
        stats.lines, stats.entries, stats.skipped, stats.other_family, stats.invalid
    );
    Ok(())
}

/// Reads with `ingest::entries`, logging each invalid line to stderr as soon
/// as it is read, which matters on a slow or endless input (`tail -f`).
fn run_lenient<A: IpAddress>(
    reader: impl BufRead,
    opts: &ReadOptions,
) -> Result<(), ingest::ReadError> {
    let mut builder = IpSetBuilder::<A>::new();
    let mut entries = ingest::entries::<A, _>(reader, opts);
    for item in &mut entries {
        match item {
            Ok(entry) => builder.add_range(entry.to_range()),
            Err(ReadError::Invalid(invalid)) => eprintln!("skipped   {invalid}"),
            Err(err) => return Err(err),
        }
    }
    let stats = entries.into_stats();
    let set = builder.build();
    println!("ranges:    {}", set.len());
    println!("addresses: {}", set.count());
    println!(
        "lines:     {} ({} entries, {} blank or comment, {} other family, {} invalid)",
        stats.lines, stats.entries, stats.skipped, stats.other_family, stats.invalid
    );
    Ok(())
}

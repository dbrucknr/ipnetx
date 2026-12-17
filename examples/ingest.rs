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
//! at the first.

use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;

use ipnetx::ingest::{self, ReadOptions};
use ipnetx::interfaces::IpAddress;

fn main() -> ExitCode {
    let mut v6 = false;
    let mut opts = ReadOptions::new();
    let mut path = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--v6" => v6 = true,
            "--lenient" => {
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

    let result = if v6 {
        run::<Ipv6Addr>(reader, &opts)
    } else {
        run::<Ipv4Addr>(reader, &opts)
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
    for invalid in &stats.errors {
        println!("skipped   {invalid}");
    }
    Ok(())
}

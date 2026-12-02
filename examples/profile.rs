//! Estimates encoded frame bytes for one input stream and verifies each round trip.
use std::env;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use strata_frame::{MAX_PLAINTEXT_LEN, decode, encode};

fn profile(mut input: impl Read, mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let mut buffer = Vec::with_capacity(MAX_PLAINTEXT_LEN);
    let (mut frames, mut logical, mut stored) = (0_u64, 0_u64, 0_u64);
    loop {
        buffer.clear();
        input
            .by_ref()
            .take(MAX_PLAINTEXT_LEN as u64)
            .read_to_end(&mut buffer)?;
        if buffer.is_empty() {
            break;
        }
        let frame = encode(&buffer)?;
        if decode(&frame)? != buffer {
            return Err("frame round trip returned different bytes".into());
        }
        logical = logical
            .checked_add(buffer.len() as u64)
            .ok_or("input size overflow")?;
        stored = stored
            .checked_add(frame.len() as u64)
            .ok_or("encoded size overflow")?;
        frames += 1;
    }
    writeln!(
        output,
        "frames={frames} logical_bytes={logical} frame_bytes={stored}"
    )?;
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or("usage: profile <file|->")?;
    if args.next().is_some() {
        return Err("usage: profile <file|->".into());
    }
    let out = io::stdout().lock();
    if path == "-" {
        profile(io::stdin().lock(), out)
    } else {
        profile(File::open(path)?, out)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("profile: {error}");
            ExitCode::FAILURE
        }
    }
}

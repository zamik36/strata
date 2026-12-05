//! Compares frame encoding with a fresh context, a context per object, and an
//! object-local context plus reusable compression output. See COMPRESSION-CPU.md.

use std::hint::black_box;
use std::io::{self, Read};
use std::time::{Duration, Instant};
use std::{env, fs};

use strata_frame::{FrameEncoder, MAX_PLAINTEXT_LEN as SLOT, decode, encode};
use zstd::bulk::Compressor;
use zstd::zstd_safe::{CParameter, compress_bound};

const OVERHEAD: usize = 9 + blake3::OUT_LEN;
const MAX_INPUT: usize = 32 * 1024 * 1024;
const MODES: [Mode; 3] = [Mode::Fresh, Mode::Context, Mode::Scratch];

#[derive(Clone, Copy, Debug)]
enum Mode {
    Fresh,
    Context,
    Scratch,
}

fn compressor() -> Compressor<'static> {
    let mut compressor = Compressor::new(1).unwrap();
    compressor.set_parameter(CParameter::WindowLog(18)).unwrap();
    compressor
}

#[derive(Default)]
struct ScratchEncoder {
    context: Option<Compressor<'static>>,
    scratch: Vec<u8>,
}

impl ScratchEncoder {
    // Experimental third mode. Fresh and Context call the library directly.
    fn encode(&mut self, input: &[u8]) -> Vec<u8> {
        let budget = (input.len() * 7 / 8).saturating_sub(OVERHEAD);
        if budget > 0 {
            self.scratch.clear();
            self.scratch.reserve_exact(compress_bound(input.len()));
            self.context
                .get_or_insert_with(compressor)
                .compress_to_buffer(input, &mut self.scratch)
                .unwrap();
            if self.scratch.len() <= budget {
                return assemble(1, input.len(), &self.scratch);
            }
        }
        assemble(0, input.len(), input)
    }
}

fn assemble(codec: u8, len: usize, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(OVERHEAD + payload.len());
    frame.extend_from_slice(b"STF\x01");
    frame.push(codec);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    let digest = blake3::hash(&frame);
    frame.extend_from_slice(digest.as_bytes());
    frame
}

fn verify(input: &[u8]) {
    let mut context = FrameEncoder::default();
    let mut scratch = ScratchEncoder::default();
    let mut frames = blake3::Hasher::new();
    let mut raw = 0;
    let mut zstd = 0;
    let mut stored = 0;
    for chunk in input.chunks(SLOT) {
        let expected = encode(chunk).unwrap();
        for frame in [context.encode(chunk).unwrap(), scratch.encode(chunk)] {
            assert_eq!(frame, expected);
            assert_eq!(decode(&frame).unwrap(), chunk);
        }
        frames.update(&expected);
        stored += expected.len();
        match expected[4] {
            0 => raw += 1,
            1 => zstd += 1,
            _ => unreachable!(),
        }
    }
    let context_bytes = scratch
        .context
        .as_mut()
        .map_or(0, |c| c.context_mut().sizeof());
    println!(
        "input_bytes={} blake3={} stored_bytes={stored} raw={raw} zstd={zstd} context_bytes={context_bytes} scratch_capacity={} frame_blake3={}",
        input.len(),
        blake3::hash(input),
        scratch.scratch.capacity(),
        frames.finalize()
    );
}

fn cpu_ns() -> Option<u64> {
    fs::read_to_string("/proc/thread-self/schedstat")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn measure(input: &[u8], mode: Mode, objects: usize) -> (Duration, Option<u64>) {
    fn encode_object(input: &[u8], mut encode: impl FnMut(&[u8]) -> Vec<u8>) {
        for chunk in black_box(input).chunks(SLOT) {
            black_box(encode(chunk));
        }
    }

    let before = cpu_ns();
    let start = Instant::now();
    for _ in 0..objects {
        match mode {
            Mode::Fresh => encode_object(input, |chunk| encode(chunk).unwrap()),
            Mode::Context => {
                let mut encoder = FrameEncoder::default();
                encode_object(input, |chunk| encoder.encode(chunk).unwrap());
            }
            Mode::Scratch => {
                let mut encoder = ScratchEncoder::default();
                encode_object(input, |chunk| encoder.encode(chunk));
            }
        }
    }
    let elapsed = start.elapsed();
    let cpu = before.zip(cpu_ns()).map(|(start, end)| end - start);
    (elapsed, cpu)
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .expect("usage: compression_cpu INPUT [Fresh|Context|Scratch OBJECTS]");
    let mut input = Vec::new();
    fs::File::open(path)?
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)?;
    assert!(
        (1..=MAX_INPUT).contains(&input.len()),
        "invalid corpus size"
    );
    if let Some(mode) = args.next() {
        let mode = MODES
            .into_iter()
            .find(|candidate| mode == format!("{candidate:?}").as_str())
            .expect("invalid mode");
        let objects: usize = args.next().unwrap().to_str().unwrap().parse().unwrap();
        let (wall, cpu) = measure(&input, mode, objects);
        println!(
            "{mode:?} objects={objects} wall_ns={} cpu_ns={cpu:?}",
            wall.as_nanos()
        );
        let status = fs::read_to_string("/proc/self/status")?;
        println!(
            "{}",
            status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .unwrap()
        );
        return Ok(());
    }

    verify(&input);
    // Warm up and pick one repetition count for all timed samples.
    let mut objects = 1;
    while MODES
        .iter()
        .map(|&mode| measure(&input, mode, objects).0)
        .min()
        .unwrap()
        < Duration::from_millis(500)
    {
        objects *= 2;
    }
    println!("pair mode objects wall_ns cpu_ns");
    for pair in 1..=5 {
        let order = if pair % 2 == 1 {
            MODES
        } else {
            [Mode::Scratch, Mode::Context, Mode::Fresh]
        };
        for mode in order {
            let (wall, cpu) = measure(&input, mode, objects);
            println!(
                "{pair} {mode:?} {objects} {} {}",
                wall.as_nanos(),
                cpu.map_or_else(|| "-".to_owned(), |ns| ns.to_string())
            );
        }
    }
    Ok(())
}

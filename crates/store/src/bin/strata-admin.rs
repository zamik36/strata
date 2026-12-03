use std::env;
use std::path::Path;
use std::process::ExitCode;

use strata_store::maintenance;

const USAGE: &str = "Usage: strata-admin export SOURCE NEW_DEST\n       strata-admin restore SNAPSHOT NEW_DEST\n       strata-admin gc SOURCE [--apply]";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let input = args.next();
    let dest = args.next();
    if input.is_none()
        && command
            .as_deref()
            .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let result = match (
        command.as_deref().and_then(|arg| arg.to_str()),
        input.as_deref().map(Path::new),
        dest.as_deref(),
        args.next(),
    ) {
        (Some("export"), Some(source), Some(dest), None) => {
            maintenance::export(source, Path::new(dest))
        }
        (Some("restore"), Some(snapshot), Some(dest), None) => {
            maintenance::restore(snapshot, Path::new(dest))
        }
        (Some("gc"), Some(source), flag, None) if flag.is_none_or(|arg| arg == "--apply") => {
            let apply = flag.is_some();
            maintenance::gc(source, apply).map(|report| {
                let mode = if apply { "apply" } else { "dry-run" };
                println!(
                    "{mode}: candidates={} bytes={}",
                    report.candidates, report.bytes
                );
            })
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("strata-admin: {error}");
            ExitCode::FAILURE
        }
    }
}

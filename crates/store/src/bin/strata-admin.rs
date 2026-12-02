use std::env;
use std::path::Path;
use std::process::ExitCode;

use strata_store::maintenance;

const USAGE: &str =
    "Usage: strata-admin export SOURCE NEW_DEST\n       strata-admin restore SNAPSHOT NEW_DEST";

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
    let (Some(input), Some(dest), None) = (input, dest, args.next()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = match command.as_deref().and_then(|arg| arg.to_str()) {
        Some("export") => maintenance::export(Path::new(&input), Path::new(&dest)),
        Some("restore") => maintenance::restore(Path::new(&input), Path::new(&dest)),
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

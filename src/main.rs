mod certs;
mod cli;
mod core;
mod gui;
mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    // No arguments (double-clicked, or launched as an .app) or an explicit `gui`
    // opens the window; anything else is the command line.
    let mut args = std::env::args().skip(1);
    let gui = match args.next().as_deref() {
        None => true,
        Some("gui" | "--gui") => true,
        Some(a) => a.starts_with("-psn_"), // old macOS Finder launches pass a process serial number
    };
    if gui { gui::main() } else { cli::main() }
}

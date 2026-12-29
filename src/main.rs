mod agent;
mod engine;
mod hardening;
mod integrity;
mod logs;
mod model;
mod net;
mod perf;
mod procs;
mod ui;
mod widgets;

use std::path::PathBuf;

const HELP: &str = "Defense: security and performance dashboard

Usage:
  defense                 open the dashboard
  defense report          print one scan as JSON
  defense agent           run the background agent (needs root; started by systemd)

Options:
  --root DIR              inspect a simulated system in DIR instead of this PC";

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut mode, mut root) = (String::new(), PathBuf::from("/"));
    while let Some(a) = args.next() {
        match a.as_str() {
            "--root" => root = args.next().map(PathBuf::from).unwrap_or_else(|| usage("--root needs a directory")),
            "-h" | "--help" => return println!("{HELP}"),
            "agent" | "report" if mode.is_empty() => mode = a,
            _ => usage(&format!("unknown argument: {a}")),
        }
    }
    let result = match mode.as_str() {
        "agent" => agent::run().map_err(|e| format!("agent failed: {e}")),
        "report" => {
            let mut e = engine::Engine::new(&root, Default::default());
            e.tick();
            // Give the journal reader a moment to deliver recent entries.
            std::thread::sleep(std::time::Duration::from_secs(1));
            serde_json::to_string_pretty(&e.tick()).map(|s| println!("{s}")).map_err(|e| e.to_string())
        }
        _ => ui::run(root).map_err(|e| format!("could not open the window: {e}")),
    };
    if let Err(e) = result {
        eprintln!("defense: {e}");
        std::process::exit(1);
    }
}

fn usage(msg: &str) -> ! {
    eprintln!("defense: {msg}\n\n{HELP}");
    std::process::exit(2);
}

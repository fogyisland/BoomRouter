use std::path::PathBuf;

fn main() {
    let mut config_path = std::env::var_os("BR_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("br.conf"));
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => match args.next() {
                Some(value) => config_path = PathBuf::from(value),
                None => {
                    eprintln!("br-daemon: --config requires a path");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("usage: br-daemon [--config <path>]");
                println!("  --config, -c <path>   config file path (default: br.conf, or $BR_CONFIG)");
                println!("  env BR_LOG_LEVEL      error|warn|info|debug|trace (default: info)");
                return;
            }
            other => {
                eprintln!("br-daemon: unknown argument {other:?}");
                eprintln!("usage: br-daemon [--config <path>]");
                std::process::exit(2);
            }
        }
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("br-daemon: failed to start async runtime: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = runtime.block_on(br_daemon::run(config_path)) {
        br_core::error!("daemon stopped with error: {error}");
        eprintln!("br-daemon: {error}");
        std::process::exit(1);
    }
}

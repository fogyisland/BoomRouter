use std::path::PathBuf;

fn main() {
    let mut config_path = std::env::var_os("BR_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("BOOMRouter.conf"));
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => match args.next() {
                Some(value) => config_path = PathBuf::from(value),
                None => {
                    eprintln!("BOOMRouter-daemon: --config requires a path");
                    std::process::exit(2);
                }
            },
            "--help" | "-h" => {
                println!("usage: BOOMRouter-daemon [--config <path>]");
                println!("  --config, -c <path>   config file path (default: BOOMRouter.conf, or $BR_CONFIG)");
                println!("  env BR_LOG_LEVEL      error|warn|info|debug|trace (default: info)");
                return;
            }
            other => {
                eprintln!("BOOMRouter-daemon: unknown argument {other:?}");
                eprintln!("usage: BOOMRouter-daemon [--config <path>]");
                std::process::exit(2);
            }
        }
    }

    // 改名兼容：旧版配置文件（br.conf）自动改名为 BOOMRouter.conf，避免节点列表看起来「消失」。
    for legacy in br_core::config::Config::migrate_legacy_files(&config_path) {
        eprintln!("BOOMRouter-daemon: migrated legacy file {}", legacy.display());
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("BOOMRouter-daemon: failed to start async runtime: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = runtime.block_on(br_daemon::run(config_path)) {
        br_core::error!("daemon stopped with error: {error}");
        eprintln!("BOOMRouter-daemon: {error}");
        std::process::exit(1);
    }
}

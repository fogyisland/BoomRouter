//! BOOMRouter 命令行工具。
//!
//! 所有配置类子命令直接读写配置文件；守护进程通过 mtime 轮询自动重载。
//! 控制类子命令（status/stats/logs/reload）通过本地控制接口与守护进程通信。

mod tui;

use std::path::{Path, PathBuf};
use std::time::Duration;

use br_core::config::Config;
use br_core::error::{Error, Result};
use br_core::http_client;
use br_core::outbound;
use br_core::protocol::address::Address;
use br_core::router::{Action, AddressForm, Rule};
use br_core::socks5;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_TEST_TARGET: &str = "www.gstatic.com:80";
const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(8);

fn main() {
    if let Err(error) = real_main() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (config_path, args) = split_global_args(raw)?;
    let Some(command) = args.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };
    let rest = &args[1..];
    match command {
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("BOOMRouter {VERSION}");
            Ok(())
        }
        "run" => run_daemon(config_path),
        "nodes" => cmd_nodes(&config_path, rest),
        "rules" => cmd_rules(&config_path, rest),
        "sub" => cmd_sub(&config_path, rest),
        "test" => cmd_test(&config_path, rest),
        "status" => cmd_api_get(&config_path, "/status", rest),
        "stats" => cmd_api_get(&config_path, "/stats", rest),
        "logs" => cmd_logs(&config_path, rest),
        "history" => cmd_history(&config_path, rest),
        "probe" => cmd_post_text(&config_path, "/probe", "probe"),
        "region" => cmd_region(&config_path, rest),
        "pool" => cmd_pool(&config_path, rest),
        "strategy" => cmd_strategy(&config_path, rest),
        "system-proxy" => cmd_system_proxy(&config_path, rest),
        "autostart" => cmd_autostart(&config_path, rest),
        "shortcut" => cmd_shortcut(&config_path, rest),
        "tui" => cmd_tui(&config_path),
        "shutdown" => cmd_post_text(&config_path, "/shutdown", "shutdown"),
        "prune" => cmd_post_text(&config_path, "/prune", "prune"),
        "reload" => cmd_reload(&config_path),
        other => Err(Error::config(format!(
            "unknown command {other:?}; run `BOOMRouter-cli help` for usage"
        ))),
    }
}

fn split_global_args(raw: Vec<String>) -> Result<(PathBuf, Vec<String>)> {
    let mut config_path = std::env::var_os("BR_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("BOOMRouter.conf"));
    let mut args = Vec::with_capacity(raw.len());
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                let value = iter
                    .next()
                    .ok_or_else(|| Error::config("--config requires a path"))?;
                config_path = PathBuf::from(value);
            }
            _ => args.push(arg),
        }
    }
    Ok((config_path, args))
}

fn print_help() {
    println!("BOOMRouter {VERSION}");
    println!();
    println!("usage: BOOMRouter-cli [--config <path>] <command> [args]");
    println!();
    println!("commands:");
    println!("  run                        start the daemon in the foreground");
    println!("  nodes [list]               list nodes");
    println!("  nodes add <uri>            add a node by link (vless/vmess/trojan/ss/hy2/...)");
    println!("  nodes import <file>        import nodes from a file (links / base64 / Clash YAML)");
    println!("  nodes select <name>        select a node and save config");
    println!("  nodes remove <name>        remove a node and save config");
    println!("  rules [list]               list routing rules");
    println!("  rules add <matcher> <act>  add a rule (act: direct|proxy|block)");
    println!("  rules add <matcher> <act> <family>");
    println!("                           add a rule with an egress address family");
    println!("                           (family: auto|ipv4|ipv6, e.g. ipv6 = 该站点走 IPv6 出口)");
    println!("  rules add <matcher> <act> [family] node:<name|auto>");
    println!("                           add a rule with a node selector (node:<节点名> 固定节点，");
    println!("                           node:auto 自动挑「对该服务可用且最快」的节点)");
    println!("  rules del <index>          delete a rule by 1-based index");
    println!("  rules default <act>        set the default action");
    println!("  rules clear                remove all rules");
    println!("  sub show                   show subscription URL");
    println!("  sub set <url>              set subscription URL");
    println!("  sub clear                  remove subscription URL");
    println!("  sub update                 fetch subscription and replace nodes");
    println!("  test [--target host:port] [--timeout secs] [names...]");
    println!("                             measure end-to-end latency per node");
    println!("  status [--json]            query daemon status");
    println!("  stats [--json]             query traffic statistics");
    println!("  logs [--since N] [--limit N] [--json]");
    println!("                             query ring log from daemon");
    println!("  history logs [--level L] [--since-ms N] [--limit N] [--json]");
    println!("  history traffic [--since-secs N] [--until-secs N] [--limit N] [--json]");
    println!("  history latency [--node NAME] [--since-ms N] [--limit N] [--json]");
    println!("  history clear              clear persisted history in daemon database");
    println!("  probe                      ask daemon to probe all nodes now");
    println!("  region [show] [--json]     show the last AI availability (region) results");
    println!("  region probe               probe every node for Gemini / Antigravity / ChatGPT / Claude / Grok");
    println!("  pool [show]                show the node pool (relay) settings");
    println!("  pool status                query the daemon for the relay state");
    println!("  pool enable --ack          enable the relay (--ack accepts the risks)");
    println!("  pool disable               disable the relay");
    println!("  strategy [auto|manual]     show or switch node selection strategy");
    println!("  system-proxy [on|off]      show or toggle the Windows system proxy");
    println!("  autostart [on|off]         show or toggle start on boot");
    println!("  shortcut                   create a desktop shortcut");
    println!("  tui                        interactive terminal dashboard");
    println!("  prune                      prune expired history records");
    println!("  shutdown                   gracefully stop the daemon");
    println!("  reload                     ask daemon to reload config file");
    println!("  version                    print version");
    println!();
    println!("global options:");
    println!("  --config, -c <path>        config file (default: BOOMRouter.conf, or $BR_CONFIG)");
}

fn block_on<F: std::future::Future>(future: F) -> Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::Io(error).context("create async runtime"))?;
    Ok(runtime.block_on(future))
}

fn run_daemon(config_path: PathBuf) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::Io(error).context("create async runtime"))?;
    runtime.block_on(br_daemon::run(config_path))
}

fn cmd_nodes(config_path: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let config = Config::load_or_default(config_path)?;
            if config.nodes.is_empty() {
                println!("no nodes configured");
                println!("hint: BOOMRouter-cli sub set <url> && BOOMRouter-cli sub update");
                return Ok(());
            }
            let selected = config.selected.as_deref();
            for node in &config.nodes {
                let mark = if Some(node.name.as_str()) == selected {
                    "*"
                } else {
                    " "
                };
                println!(
                    "{mark} {}  {}:{}  {}/{}/{}  flow={}",
                    node.name,
                    node.server,
                    node.port,
                    node.protocol.as_str(),
                    node.transport.as_str(),
                    node.security.as_str(),
                    node.flow().unwrap_or("-")
                );
            }
            Ok(())
        }
        Some("add") => {
            let uri = args[1..].join(" ");
            if uri.is_empty() {
                return Err(Error::config("usage: BOOMRouter-cli nodes add <vless-uri>"));
            }
            let mut config = Config::load_or_default(config_path)?;
            // 走手动节点通道：订阅刷新时不会被冲掉。
            let before = config.nodes.len();
            let node = config.add_manual_node(&uri)?;
            let name = node.name.clone();
            config.save(config_path)?;
            if config.nodes.len() == before {
                println!("node {name:?} already exists ({} nodes total)", config.nodes.len());
            } else {
                println!("added node {name:?} ({} nodes total)", config.nodes.len());
            }
            Ok(())
        }
        Some("import") => {
            let source = args[1..].join(" ");
            if source.is_empty() {
                return Err(Error::config("usage: BOOMRouter-cli nodes import <file>"));
            }
            let body = std::fs::read_to_string(&source)
                .map_err(|error| Error::Io(error).context("read node file"))?;
            let mut config = Config::load_or_default(config_path)?;
            let (added, skipped) = config.import_manual_nodes(&body)?;
            config.save(config_path)?;
            println!(
                "imported {added} node(s) from {source} ({} nodes total)",
                config.nodes.len()
            );
            for item in &skipped {
                println!(
                    "  skipped {} ({}): {}",
                    if item.name.is_empty() { "<unnamed>" } else { item.name.as_str() },
                    item.proxy_type,
                    item.reason
                );
            }
            Ok(())
        }
        Some("select") => {
            let name = args[1..].join(" ");
            if name.is_empty() {
                return Err(Error::config("usage: BOOMRouter-cli nodes select <name>"));
            }
            let mut config = Config::load_or_default(config_path)?;
            if config.find_node(&name).is_none() {
                return Err(Error::not_found(format!(
                    "node {name:?} does not exist"
                )));
            }
            config.selected = Some(name.clone());
            config.save(config_path)?;
            println!("selected: {name}");
            Ok(())
        }
        Some("remove") => {
            let name = args[1..].join(" ");
            if name.is_empty() {
                return Err(Error::config("usage: BOOMRouter-cli nodes remove <name>"));
            }
            let mut config = Config::load_or_default(config_path)?;
            // 手动节点会同时从手动列表里移除（否则下次加载又被加回来）。
            if !config.remove_node(&name)? {
                return Err(Error::not_found(format!(
                    "node {name:?} does not exist"
                )));
            }
            config.save(config_path)?;
            println!("removed node {name:?} ({} nodes left)", config.nodes.len());
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown nodes subcommand {other:?} (expected list|add|import|select|remove)"
        ))),
    }
}

fn cmd_rules(config_path: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let config = Config::load_or_default(config_path)?;
            println!("default: {}", config.default_action);
            if config.rules.is_empty() {
                println!("(no rules)");
                return Ok(());
            }
            for (index, rule) in config.rules.iter().enumerate() {
                println!("{}: {}", index + 1, rule);
            }
            Ok(())
        }
        Some("add") => {
            let matcher = args.get(1).ok_or_else(|| {
                Error::config(
                    "usage: BOOMRouter-cli rules add <matcher> <action> [address_form] [node:<name|auto>]",
                )
            })?;
            let action = args.get(2).ok_or_else(|| {
                Error::config(
                    "usage: BOOMRouter-cli rules add <matcher> <action> [address_form] [node:<name|auto>]",
                )
            })?;
            // 第三段可选：出站地址族（auto / ipv4 / ipv6），
            // 用来规定「这个站点走 IPv4 出口」还是「转成 IPv6 出口」。
            // 第四段可选：节点选择器（node:<节点名> 固定节点 / node:auto 自动挑可用最快节点），
            // 必须放在最后 —— 节点名里可能带空格，`node:` 之后的全部参数都算节点名。
            let mut text = format!("{matcher} {action}");
            let mut rest: Vec<&str> = args.iter().skip(3).map(String::as_str).collect();
            if !rest.is_empty() && !rest[0].to_ascii_lowercase().starts_with("node:") {
                let form = AddressForm::parse(rest.remove(0))?;
                if form != AddressForm::Auto {
                    text.push(' ');
                    text.push_str(form.as_str());
                }
            }
            if !rest.is_empty() {
                let joined = rest.join(" ");
                if !joined.trim().to_ascii_lowercase().starts_with("node:") {
                    return Err(Error::config(format!(
                        "unexpected rule arguments {joined:?} (expected node:<name|auto>)"
                    )));
                }
                text.push(' ');
                text.push_str(joined.trim());
            }
            let rule = Rule::parse(&text)?;
            let mut config = Config::load_or_default(config_path)?;
            config.rules.push(rule.clone());
            config.save(config_path)?;
            println!("added rule {}: {rule}", config.rules.len());
            Ok(())
        }
        Some("del") => {
            let index_text = args
                .get(1)
                .ok_or_else(|| Error::config("usage: BOOMRouter-cli rules del <index>"))?;
            let index: usize = index_text
                .parse()
                .map_err(|_| Error::config(format!("invalid rule index {index_text:?}")))?;
            let mut config = Config::load_or_default(config_path)?;
            if index == 0 || index > config.rules.len() {
                return Err(Error::not_found(format!(
                    "rule index {index} is out of range (1..={})",
                    config.rules.len()
                )));
            }
            let removed = config.rules.remove(index - 1);
            config.save(config_path)?;
            println!("removed rule {index}: {removed}");
            Ok(())
        }
        Some("default") => {
            let action_text = args
                .get(1)
                .ok_or_else(|| Error::config("usage: BOOMRouter-cli rules default <action>"))?;
            let action = Action::parse(action_text)?;
            let mut config = Config::load_or_default(config_path)?;
            config.default_action = action;
            config.save(config_path)?;
            println!("default: {action}");
            Ok(())
        }
        Some("clear") => {
            let mut config = Config::load_or_default(config_path)?;
            let count = config.rules.len();
            config.rules.clear();
            config.save(config_path)?;
            println!("cleared {count} rules");
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown rules subcommand {other:?} (expected list|add|del|default|clear)"
        ))),
    }
}

fn cmd_sub(config_path: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("show") => {
            let config = Config::load_or_default(config_path)?;
            match &config.subscription {
                Some(url) => println!("subscription: {url}"),
                None => println!("subscription: (none)"),
            }
            Ok(())
        }
        Some("set") => {
            let url = args
                .get(1)
                .ok_or_else(|| Error::config("usage: BOOMRouter-cli sub set <url>"))?;
            http_client::Url::parse(url)?;
            let mut config = Config::load_or_default(config_path)?;
            config.subscription = Some(url.clone());
            config.save(config_path)?;
            println!("subscription: {url}");
            Ok(())
        }
        Some("clear") => {
            let mut config = Config::load_or_default(config_path)?;
            config.subscription = None;
            config.save(config_path)?;
            println!("subscription cleared");
            Ok(())
        }
        Some("update") => {
            let mut config = Config::load_or_default(config_path)?;
            let url = config
                .subscription
                .clone()
                .ok_or_else(|| Error::config("no subscription URL set; run `BOOMRouter-cli sub set <url>` first"))?;
            let response = block_on(async {
                http_client::get(&url, Duration::from_secs(20)).await
            })??;
            if response.status != 200 {
                return Err(Error::protocol(format!(
                    "subscription server returned HTTP {}",
                    response.status
                )));
            }
            let body = response.body_text()?;
            let (count, skipped) = config.replace_nodes_from_subscription_detailed(&body)?;
            if config.selected.is_none() {
                config.selected = config.nodes.first().map(|node| node.name.clone());
            }
            config.save(config_path)?;
            println!("updated {count} nodes from subscription");
            for item in &skipped {
                println!(
                    "skipped {} ({}): {}",
                    if item.name.is_empty() { "<unnamed>" } else { &item.name },
                    item.proxy_type,
                    item.reason
                );
            }
            if let Some(selected) = &config.selected {
                println!("selected: {selected}");
            }
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown sub subcommand {other:?} (expected show|set|clear|update)"
        ))),
    }
}

fn cmd_test(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let mut target_text = DEFAULT_TEST_TARGET.to_string();
    let mut timeout = DEFAULT_TEST_TIMEOUT;
    let mut names: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--target" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| Error::config("--target requires host:port"))?;
                target_text = value.clone();
                index += 2;
            }
            "--timeout" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| Error::config("--timeout requires seconds"))?;
                let seconds: f64 = value
                    .parse()
                    .map_err(|_| Error::config(format!("invalid timeout {value:?}")))?;
                if !seconds.is_finite() || seconds <= 0.0 || seconds > 300.0 {
                    return Err(Error::config(format!(
                        "timeout must be between 0 and 300 seconds, got {value:?}"
                    )));
                }
                timeout = Duration::from_secs_f64(seconds);
                index += 2;
            }
            other if other.starts_with('-') => {
                return Err(Error::config(format!("unknown option {other:?}")));
            }
            name => {
                names.push(name.to_string());
                index += 1;
            }
        }
    }

    let target = socks5::parse_authority(&target_text)?;
    let target_host = match target.address {
        Address::Domain(domain) => domain,
        Address::Ip(ip) => ip.to_string(),
    };
    let target_port = target.port;

    let nodes = if names.is_empty() {
        config.nodes.clone()
    } else {
        let mut selected = Vec::with_capacity(names.len());
        for name in &names {
            let node = config
                .find_node(name)
                .ok_or_else(|| Error::not_found(format!("node {name:?} does not exist")))?;
            selected.push(node.clone());
        }
        selected
    };
    if nodes.is_empty() {
        return Err(Error::config("no nodes configured"));
    }

    let total = nodes.len();
    block_on(async move {
        let mut handles = Vec::with_capacity(total);
        for node in nodes {
            let host = target_host.clone();
            handles.push(tokio::spawn(async move {
                let result = outbound::probe_latency(&node, &host, target_port, timeout).await;
                (node.name, result)
            }));
        }
        let mut failed = 0usize;
        for handle in handles {
            let (name, result) = handle
                .await
                .map_err(|error| Error::internal(format!("probe task failed: {error}")))?;
            match result {
                Ok(elapsed) => {
                    println!("{name}: {:.0} ms", elapsed.as_secs_f64() * 1000.0);
                }
                Err(error) => {
                    failed += 1;
                    println!("{name}: FAILED ({error})");
                }
            }
        }
        if failed > 0 {
            Err(Error::protocol(format!(
                "{failed} of {total} probes failed"
            )))
        } else {
            Ok(())
        }
    })?
}

fn api_url(config: &Config, path: &str, query: &str, wants_json: bool) -> String {
    let mut url = format!("http://{}{}", config.api, path);
    let mut parts: Vec<String> = Vec::new();
    if !query.is_empty() {
        parts.push(query.to_string());
    }
    if let Some(token) = &config.api_token {
        parts.push(format!("token={}", br_core::config::percent_encode(token)));
    }
    if !wants_json {
        parts.push("format=text".to_string());
    }
    if !parts.is_empty() {
        url.push('?');
        url.push_str(&parts.join("&"));
    }
    url
}

/// 调用控制接口，返回响应正文；非 200 状态转为错误。
fn api_call(config: &Config, method: &str, path: &str, query: &str, wants_json: bool) -> Result<String> {
    api_call_with_timeout(
        config,
        method,
        path,
        query,
        wants_json,
        Duration::from_secs(30),
        Duration::from_secs(60),
    )
}

/// 同上，但显式指定 GET / POST 的超时（长耗时操作如地区评估要用）。
fn api_call_with_timeout(
    config: &Config,
    method: &str,
    path: &str,
    query: &str,
    wants_json: bool,
    get_timeout: Duration,
    post_timeout: Duration,
) -> Result<String> {
    let url = api_url(config, path, query, wants_json);
    let response = block_on(async {
        match method {
            "GET" => http_client::get(&url, get_timeout).await,
            "POST" => http_client::post(&url, post_timeout).await,
            other => Err(Error::internal(format!("unsupported api method {other}"))),
        }
    })??;
    let text = response.body_text()?;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}: {}",
            response.status,
            text.trim()
        )));
    }
    Ok(text)
}

fn print_api_text(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}

fn cmd_strategy(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    match args.first() {
        None => {
            let text = api_call(&config, "GET", "/status", "", false)?;
            let strategy = text
                .lines()
                .find(|line| line.starts_with("strategy:"))
                .unwrap_or("strategy: (unknown)")
                .trim();
            println!("{strategy}");
            Ok(())
        }
        Some(value) => {
            let strategy = br_core::config::Strategy::parse(value)?;
            let query = format!("value={}", strategy.as_str());
            let text = api_call(&config, "POST", "/strategy", &query, false)?;
            print_api_text(&text);
            Ok(())
        }
    }
}

fn cmd_post_text(config_path: &Path, path: &str, label: &str) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let text = api_call(&config, "POST", path, "", false)?;
    print_api_text(&text);
    let _ = label;
    Ok(())
}

/// AI 可用性（地区）评估：`region [show]` 看上次结果，`region probe` 跑一轮。
///
/// 与 Web 面板 / 手机端同一套端点：`GET /probe/region` 取结果，
/// `POST /probe/region` 逐节点模拟连接做真实 HTTPS 判定（147 个节点可能几分钟）。
fn cmd_region(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    match args.first().map(String::as_str) {
        None | Some("show") => {
            let wants_json = args.iter().any(|arg| arg == "--json");
            let text = api_call(&config, "GET", "/probe/region", "", wants_json)?;
            print_api_text(&text);
            Ok(())
        }
        Some("probe") => {
            // 长耗时：内核用 16 路并发逐节点做真实 HTTPS 请求，给 6 分钟上限。
            let summary = api_call_with_timeout(
                &config,
                "POST",
                "/probe/region",
                "",
                false,
                Duration::from_secs(30),
                Duration::from_secs(360),
            )?;
            print_api_text(&summary);
            let text = api_call(&config, "GET", "/probe/region", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown region subcommand {other:?} (expected show|probe)"
        ))),
    }
}

/// 系统代理开关。
fn cmd_system_proxy(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let text = api_call(&config, "GET", "/system-proxy", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some("on") | Some("enable") => {
            let text = api_call(&config, "POST", "/system-proxy/enable", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some("off") | Some("disable") => {
            let text = api_call(&config, "POST", "/system-proxy/disable", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown system-proxy subcommand {other:?} (expected on|off|status)"
        ))),
    }
}

/// 开机自启开关。
fn cmd_autostart(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let text = api_call(&config, "GET", "/autostart", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some("on") | Some("enable") => {
            let text = api_call(&config, "POST", "/autostart/enable", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some("off") | Some("disable") => {
            let text = api_call(&config, "POST", "/autostart/disable", "", false)?;
            print_api_text(&text);
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown autostart subcommand {other:?} (expected on|off|status)"
        ))),
    }
}

/// 创建桌面快捷方式。
fn cmd_shortcut(config_path: &Path, args: &[String]) -> Result<()> {
    if !args.is_empty() {
        return Err(Error::config("usage: BOOMRouter-cli shortcut"));
    }
    let config = Config::load_or_default(config_path)?;
    let text = api_call(&config, "POST", "/shortcut", "", false)?;
    print_api_text(&text);
    Ok(())
}

/// 启动终端管理界面。
fn cmd_tui(config_path: &Path) -> Result<()> {
    tui::run(config_path)
}

fn cmd_history(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let sub = args.first().map(String::as_str).unwrap_or("logs");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    let (endpoint, query, wants_json) = match sub {
        "logs" => parse_history_options(
            "/history/logs",
            rest,
            &["--level", "--since-ms", "--limit"],
        )?,
        "traffic" => parse_history_options(
            "/history/traffic",
            rest,
            &["--since-secs", "--until-secs", "--limit"],
        )?,
        "latency" => parse_history_options(
            "/history/latency",
            rest,
            &["--node", "--since-ms", "--limit"],
        )?,
        "clear" => {
            if rest.iter().any(|arg| arg != "--json") {
                return Err(Error::config("usage: BOOMRouter-cli history clear [--json]"));
            }
            let wants_json = rest.iter().any(|arg| arg == "--json");
            let text = api_call(&config, "POST", "/history/clear", "", wants_json)?;
            print_api_text(&text);
            return Ok(());
        }
        other => {
            return Err(Error::config(format!(
                "unknown history subcommand {other:?} (expected logs|traffic|latency|clear)"
            )));
        }
    };
    let text = api_call(&config, "GET", endpoint, &query, wants_json)?;
    print_api_text(&text);
    Ok(())
}

fn parse_history_options(
    endpoint: &str,
    args: &[String],
    allowed: &[&str],
) -> Result<(&'static str, String, bool)> {
    let static_endpoint: &'static str = match endpoint {
        "/history/logs" => "/history/logs",
        "/history/traffic" => "/history/traffic",
        "/history/latency" => "/history/latency",
        other => return Err(Error::internal(format!("unknown history endpoint {other}"))),
    };
    let mut wants_json = false;
    let mut query: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--json" {
            wants_json = true;
            index += 1;
            continue;
        }
        if !allowed.contains(&arg) {
            return Err(Error::config(format!("unknown option {arg:?}")));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| Error::config(format!("{arg} requires a value")))?;
        let key = arg.trim_start_matches("--").replace('-', "_");
        let encoded = match key.as_str() {
            "node" | "level" => br_core::config::percent_encode(value),
            _ => {
                // 数值参数先做严格校验，避免把拼写错误发给守护进程后静默忽略
                value
                    .parse::<i64>()
                    .map_err(|_| Error::config(format!("{arg} expects an integer, got {value:?}")))?;
                value.clone()
            }
        };
        query.push(format!("{key}={encoded}"));
        index += 2;
    }
    Ok((static_endpoint, query.join("&"), wants_json))
}

/// 节点池（跳板）子命令：查看配置、启用 / 停用，或向守护进程查询运行状态。
fn cmd_pool(config_path: &Path, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("show") => {
            let config = Config::load_or_default(config_path)?;
            println!("enabled: {}", config.pool_enabled);
            println!(
                "url: {}",
                config.pool_url.as_deref().unwrap_or("(not configured)")
            );
            println!(
                "name: {}",
                config.pool_name.as_deref().unwrap_or("(hostname)")
            );
            println!(
                "agent_id: {}",
                config.pool_agent_id.as_deref().unwrap_or("(generated on first use)")
            );
            println!(
                "token: {}",
                if config.pool_token.is_some() {
                    "(configured)"
                } else {
                    "(not configured)"
                }
            );
            if config.pool_enabled {
                println!();
                println!("warning: this device registers as a public relay while on WiFi.");
                println!("warning: the exit is untrusted and unstable; prefer a commercial provider.");
            }
            Ok(())
        }
        Some("status") => cmd_api_get(config_path, "/pool", args),
        Some("enable") => {
            if !args.iter().any(|arg| arg == "--ack") {
                return Err(Error::config(
                    "enabling the node pool requires --ack: the exit is untrusted and others may use it",
                ));
            }
            let mut config = Config::load_or_default(config_path)?;
            if config.pool_url.is_none() || config.pool_token.is_none() {
                return Err(Error::config(
                    "pool_url and pool_token must be configured before enabling",
                ));
            }
            config.pool_enabled = true;
            config.save(config_path)?;
            println!("node pool enabled: the device will register as a relay while on WiFi");
            Ok(())
        }
        Some("disable") => {
            let mut config = Config::load_or_default(config_path)?;
            config.pool_enabled = false;
            config.save(config_path)?;
            println!("node pool disabled");
            Ok(())
        }
        Some(other) => Err(Error::config(format!(
            "unknown pool subcommand {other:?} (expected show|status|enable|disable)"
        ))),
    }
}

fn cmd_api_get(config_path: &Path, path: &str, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let wants_json = args.iter().any(|arg| arg == "--json");
    let url = api_url(&config, path, "", wants_json);
    let response = block_on(async { http_client::get(&url, Duration::from_secs(5)).await })??;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    let text = response.body_text()?;
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(())
}

fn cmd_logs(config_path: &Path, args: &[String]) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let mut wants_json = false;
    let mut query_parts: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => {
                wants_json = true;
                index += 1;
            }
            "--since" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| Error::config("--since requires a sequence number"))?;
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| Error::config(format!("invalid --since value {value:?}")))?;
                query_parts.push(format!("since={parsed}"));
                index += 2;
            }
            "--limit" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| Error::config("--limit requires a count"))?;
                let parsed: usize = value
                    .parse()
                    .map_err(|_| Error::config(format!("invalid --limit value {value:?}")))?;
                query_parts.push(format!("limit={parsed}"));
                index += 2;
            }
            other => {
                return Err(Error::config(format!("unknown logs option {other:?}")));
            }
        }
    }
    let url = api_url(&config, "/logs", &query_parts.join("&"), wants_json);
    let response = block_on(async { http_client::get(&url, Duration::from_secs(5)).await })??;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    let text = response.body_text()?;
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(())
}

fn cmd_reload(config_path: &Path) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let url = api_url(&config, "/reload", "", false);
    let response = block_on(async { http_client::post(&url, Duration::from_secs(5)).await })??;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    let text = response.body_text()?;
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(())
}

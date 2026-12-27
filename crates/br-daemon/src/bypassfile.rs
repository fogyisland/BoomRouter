//! 例外名单的**独立存储**：`BOOMRouter-bypass.conf`
//!
//! 为什么要有独立文件：例外名单此前只存在 `BOOMRouter.conf` 里，
//! 而配置文件会被**整体覆盖**的场合清掉——
//!
//! - 切换配置档案（`switch_profile`）用档案内容替换整个配置 → 例外随之消失；
//! - 换一份配置 / 恢复备份 / 手动编辑配置文件 → 例外同样可能被覆盖掉。
//!
//! 例外是用户最不该丢的设置（「公司内网、网银直连」这种配一次用很久），
//! 所以把它挪到独立文件：**配置文件怎么改都不影响例外**，例外文件才是唯一来源。
//!
//! 文件格式与配置里的 `bypass` 指令一致，每行一条：
//!
//! ```text
//! # 代理例外（永远直连，不经过节点）
//! bank.example.com
//! 45.197.12.253
//! ip:192.168.0.0/16
//! ```
//!
//! 语义：
//!
//! - 文件存在 → **以文件为准**（配置里的 `bypass` 行作为兼容回退，仅在文件缺失时用）；
//! - 文件不存在 → 用配置里的 `bypass` 行（旧行为，升级后首次保存会自动生成文件）；
//! - 条目按 `normalize_bypass` 归一化（裸 IP → `ip:<地址>/32`，域名 → 小写后缀匹配）。

use std::path::{Path, PathBuf};

use br_core::error::{Error, Result};

/// 例外文件名（与配置文件同目录）。
pub const FILE_NAME: &str = "BOOMRouter-bypass.conf";

/// 例外文件路径（与配置文件同目录）。
pub fn path_for(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(FILE_NAME),
        _ => PathBuf::from(FILE_NAME),
    }
}

/// 读取例外文件；文件不存在返回 `None`（表示「沿用配置里的 bypass 行」）。
///
/// 非法条目跳过并告警，不让一行错字废掉整份名单。
pub fn load(path: &Path) -> Option<Vec<String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            br_core::warn!(
                "failed to read bypass file {}: {error}",
                path.display()
            );
            return None;
        }
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match br_core::config::normalize_bypass(line) {
            Ok(entry) => {
                if !entries.contains(&entry) {
                    entries.push(entry);
                }
            }
            Err(error) => {
                br_core::warn!("skip invalid bypass entry {line:?} in {}: {error}", path.display());
            }
        }
    }
    Some(entries)
}

/// 写例外文件（原子写，避免半截文件）。
pub fn save(path: &Path, entries: &[String]) -> Result<()> {
    let mut content = String::from("# BOOMRouter 代理例外（命中即直连，不经过节点）\n");
    content.push_str("# 每行一条：域名 / 单机 IP / ip:网段\n");
    for entry in entries {
        content.push_str(entry);
        content.push('\n');
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|error| {
                Error::Io(std::io::Error::other(format!(
                    "create bypass dir {}: {error}",
                    dir.display()
                )))
            })?;
        }
    }
    crate::settings::write_atomic(path, &content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("br-bypassfile-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn load_returns_none_when_file_missing() {
        let dir = temp_dir("missing");
        let path = path_for(&dir.join("BOOMRouter.conf"));
        assert!(load(&path).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn save_then_load_round_trips_and_normalizes() {
        let dir = temp_dir("roundtrip");
        let path = path_for(&dir.join("BOOMRouter.conf"));
        save(&path, &["example.com".to_string(), "ip:10.0.0.0/8".to_string()]).unwrap();
        let entries = load(&path).unwrap();
        assert_eq!(entries, vec!["example.com".to_string(), "ip:10.0.0.0/8".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_skips_comments_and_invalid_entries() {
        let dir = temp_dir("invalid");
        let path = path_for(&dir.join("BOOMRouter.conf"));
        std::fs::write(
            &path,
            "# 注释\n\nexample.com\nnot a domain\n45.197.12.253\n",
        )
        .unwrap();
        let entries = load(&path).unwrap();
        // 裸 IP 被归一成 /32；非法行被跳过。
        assert_eq!(
            entries,
            vec!["example.com".to_string(), "ip:45.197.12.253/32".to_string()]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exceptions_survive_a_config_overwrite() {
        // 切换档案 / 换配置都会整体覆盖 BOOMRouter.conf，
        // 例外名单必须活下来（这正是独立文件的意义）。
        let dir = temp_dir("overwrite");
        let config_path = dir.join("BOOMRouter.conf");
        std::fs::write(
            &config_path,
            "listen 127.0.0.1:20808\napi 127.0.0.1:20909\ndb off\n",
        )
        .unwrap();
        let state = crate::state::AppState::new(config_path.clone()).unwrap();

        // 先存一份例外名单。
        save(
            &path_for(&config_path),
            &["example.com".to_string(), "ip:45.197.12.253/32".to_string()],
        )
        .unwrap();

        // 配置文件被整体覆盖（档案切换就是这样干的）。
        std::fs::write(
            &config_path,
            "listen 127.0.0.1:20808\napi 127.0.0.1:20909\ndb off\ndefault proxy\n",
        )
        .unwrap();
        state.reload().unwrap();

        let bypass = state.runtime().config.bypass.clone();
        assert_eq!(
            bypass,
            vec!["example.com".to_string(), "ip:45.197.12.253/32".to_string()]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn config_bypass_is_the_fallback_when_no_file_exists() {
        // 没有独立文件时，仍用配置里的 bypass 行（旧行为，升级不丢名单）。
        let dir = temp_dir("fallback");
        let config_path = dir.join("BOOMRouter.conf");
        std::fs::write(
            &config_path,
            "listen 127.0.0.1:20808\napi 127.0.0.1:20909\ndb off\nbypass example.com\n",
        )
        .unwrap();
        let state = crate::state::AppState::new(config_path.clone()).unwrap();
        assert_eq!(state.runtime().config.bypass, vec!["example.com".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }
}

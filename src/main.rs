//! `kotone-plugin-trainer.exe`：基于 MCP 2025-11-25 的本地单机游戏数值修改器插件。

use std::sync::Arc;

use kotone_plugin_trainer::bridge;
use kotone_plugin_trainer::engine::TrainerEngine;
use kotone_plugin_trainer::model::PluginConfig;
use kotone_plugin_trainer::storage;
use kotone_plugin_trainer::win_backend::WinMemoryBackend;

const HELP: &str = "kotone-plugin-trainer：单机数值修改器插件（MCP 2025-11-25）。
由 MCP 宿主（如 Kotone）经标准输入输出启动。
仅限本地单机游戏：纯用户态数据页读写、多级指针解析、写前快照一键撤销、轻量定时锁值与 .CT 地址表安全导入。";

#[tokio::main]
async fn main() {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        Some("--version" | "-V") => {
            println!("{} {}", bridge::NAME, bridge::VERSION);
            return;
        }
        Some("--help" | "-h") => {
            println!("{HELP}");
            return;
        }
        Some(other) => {
            eprintln!("不认识的参数：{other}\n\n{HELP}");
            std::process::exit(2);
        }
        None => {}
    }

    let data_dir = storage::resolve_data_dir();
    let backend = Arc::new(WinMemoryBackend::new());
    let engine = TrainerEngine::new(data_dir, PluginConfig::default(), backend);
    if let Err(err) = bridge::serve_stdio(engine).await {
        eprintln!("MCP 服务运行失败：{err}");
        std::process::exit(1);
    }
}

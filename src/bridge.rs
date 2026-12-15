//! MCP 2025-11-25 Stdio 服务端与 Kotone Bridge 双向 JSON-RPC 2.0 客户端。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::engine::{BridgeSink, TrainerEngine};
use crate::manifest;
use crate::tools;

pub const NAME: &str = "kotone-plugin-trainer";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: &str = "2025-11-25";
const UI_EXTENSION: &str = "io.modelcontextprotocol/ui";
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(10);

const INSTRUCTIONS: &str = "单机数值修改器插件（仅限本地单机游戏）：纯用户态数据页读写、多级指针解析、写前备份一键撤销、轻量定时锁值、对话式多步扫描与 .CT 表安全导入。内置网游与反作弊黑名单拦截，绝不修改可执行代码页。";

/// 原创矢量图标（单机数值调节滑块与安全盾）。
const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#161b26"/><path d="M18 22h28M18 32h28M18 42h28" stroke="#475569" stroke-width="4" stroke-linecap="round"/><circle cx="26" cy="22" r="5" fill="#38bdf8"/><circle cx="40" cy="32" r="5" fill="#4ade80"/><circle cx="30" cy="42" r="5" fill="#fbbf24"/></svg>"##;

fn icon_data_uri() -> String {
    format!(
        "data:image/svg+xml;base64,{}",
        STANDARD.encode(ICON_SVG.as_bytes())
    )
}

#[derive(Debug, Clone)]
pub struct BridgeError {
    pub code: i64,
    pub message: String,
}

type PendingMap = Mutex<HashMap<String, oneshot::Sender<Result<Value, BridgeError>>>>;

#[derive(Clone)]
pub struct BridgeClient {
    out_tx: mpsc::UnboundedSender<Value>,
    pending: Arc<PendingMap>,
    next_id: Arc<AtomicU64>,
    kotone_enabled: Arc<AtomicBool>,
}

impl BridgeClient {
    fn new(out_tx: mpsc::UnboundedSender<Value>) -> Self {
        Self {
            out_tx,
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            kotone_enabled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn enable_kotone(&self) {
        self.kotone_enabled.store(true, Ordering::SeqCst);
    }

    pub fn is_kotone(&self) -> bool {
        self.kotone_enabled.load(Ordering::SeqCst)
    }

    fn send_raw(&self, msg: Value) {
        let _ = self.out_tx.send(msg);
    }

    fn respond(&self, id: Value, result: Value) {
        self.send_raw(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }));
    }

    fn respond_error(&self, id: Value, code: i64, message: impl Into<String>) {
        self.send_raw(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message.into(),
            }
        }));
    }

    fn handle_response(&self, id: &Value, msg: &Value) {
        let key = id_key(id);
        let tx = self
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        let Some(tx) = tx else {
            return;
        };
        if let Some(err) = msg.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("bridge error")
                .to_string();
            let _ = tx.send(Err(BridgeError { code, message }));
        } else {
            let result = msg.get("result").cloned().unwrap_or(Value::Null);
            let _ = tx.send(Ok(result));
        }
    }

    pub async fn request(&self, method: &str, params: Value) -> Result<Value, BridgeError> {
        if !self.is_kotone() {
            return Err(BridgeError {
                code: -32056,
                message: "not connected to Kotone bridge".to_string(),
            });
        }
        let id_str = format!("tr-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let key = id_key(&Value::String(id_str.clone()));
        let (tx, rx) = oneshot::channel();
        {
            self.pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key.clone(), tx);
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id_str,
            "method": method,
            "params": params,
        });
        if self.out_tx.send(payload).is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
            return Err(BridgeError {
                code: -32060,
                message: "stdout closed".to_string(),
            });
        }
        match tokio::time::timeout(BRIDGE_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(BridgeError {
                code: -32060,
                message: "bridge response dropped".to_string(),
            }),
            Err(_) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&key);
                Err(BridgeError {
                    code: -32058,
                    message: format!("bridge request {method} timed out"),
                })
            }
        }
    }

    pub async fn settings_get(&self) -> Result<Map<String, Value>, BridgeError> {
        let res = self.request("kotone/settings.get", json!({})).await?;
        Ok(res
            .get("values")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default())
    }
}

impl BridgeSink for BridgeClient {
    fn patch_state(&self, patch: Value) {
        if !self.is_kotone() {
            return;
        }
        let client = self.clone();
        tokio::spawn(async move {
            let _ = client
                .request("kotone/state.patch", json!({ "patch": patch }))
                .await;
        });
    }

    fn emit_event(&self, event: &str, data: Value) {
        if !self.is_kotone() {
            return;
        }
        let client = self.clone();
        let event_name = event.to_string();
        tokio::spawn(async move {
            let _ = client
                .request(
                    "kotone/event.emit",
                    json!({ "event": event_name, "data": data }),
                )
                .await;
        });
    }
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => other.to_string(),
    }
}

/// 通过标准输入输出启动 MCP 服务器。
pub async fn serve_stdio(engine: TrainerEngine) -> Result<(), String> {
    serve_streams(tokio::io::stdin(), tokio::io::stdout(), engine).await
}

/// 在任意异步字节流上运行 MCP 2025-11-25 服务端 + Kotone Bridge。
pub async fn serve_streams<R, W>(
    reader: R,
    mut writer: W,
    engine: TrainerEngine,
) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let bridge = Arc::new(BridgeClient::new(out_tx));
    engine.set_sink(bridge.clone());

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&msg) else {
                continue;
            };
            line.push('\n');
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(reader).lines();
    let initialized_sync = Arc::new(AtomicBool::new(false));
    let log_level = Arc::new(Mutex::new("warning".to_string()));
    let supervisor_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(Mutex::new(None));

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        let method = msg.get("method").and_then(Value::as_str);
        let id = msg.get("id").cloned();

        match (method, id) {
            (None, Some(resp_id)) => {
                bridge.handle_response(&resp_id, &msg);
            }
            (Some(method), None) => {
                handle_notification(
                    method,
                    msg.get("params").cloned().unwrap_or(Value::Null),
                    &bridge,
                    &engine,
                    &initialized_sync,
                    &supervisor_handle,
                );
            }
            (Some(method), Some(req_id)) => {
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                let bridge_c = bridge.clone();
                let engine_c = engine.clone();
                let log_level_c = log_level.clone();
                let method_s = method.to_string();
                tokio::spawn(async move {
                    handle_request(
                        &method_s,
                        req_id,
                        params,
                        &bridge_c,
                        &engine_c,
                        &log_level_c,
                    )
                    .await;
                });
            }
            (None, None) => {}
        }
    }

    let sup = supervisor_handle
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some(handle) = sup {
        handle.abort();
        let _ = handle.await;
    }
    engine.shutdown().await;
    engine.clear_sink();
    drop(bridge);
    let _ = writer_task.await;
    Ok(())
}

fn handle_notification(
    method: &str,
    _params: Value,
    bridge: &Arc<BridgeClient>,
    engine: &TrainerEngine,
    initialized_sync: &Arc<AtomicBool>,
    supervisor_handle: &Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
) {
    match method {
        "notifications/initialized" => {
            if !initialized_sync.swap(true, Ordering::SeqCst) {
                let bridge_c = bridge.clone();
                let engine_c = engine.clone();
                let sup_c = supervisor_handle.clone();
                tokio::spawn(async move {
                    if bridge_c.is_kotone() {
                        sync_kotone_settings(&bridge_c, &engine_c).await;
                    }
                    let handle = engine_c.spawn_supervisor();
                    *sup_c.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
                    engine_c.publish_state();
                });
            }
        }
        "notifications/kotone/settings_changed" => {
            if bridge.is_kotone() {
                let bridge_c = bridge.clone();
                let engine_c = engine.clone();
                tokio::spawn(async move {
                    sync_kotone_settings(&bridge_c, &engine_c).await;
                });
            }
        }
        "notifications/kotone/stop" => {}
        _ => {}
    }
}

async fn sync_kotone_settings(bridge: &BridgeClient, engine: &TrainerEngine) {
    let mut cfg = engine.config();
    if let Ok(values) = bridge.settings_get().await {
        cfg.apply_kotone_settings(Some(&values));
        engine.update_config(cfg);
    }
}

async fn handle_request(
    method: &str,
    id: Value,
    params: Value,
    bridge: &BridgeClient,
    engine: &TrainerEngine,
    log_level: &Mutex<String>,
) {
    match method {
        "initialize" => {
            let has_kotone_cap = params
                .pointer("/capabilities/experimental/kotone")
                .is_some();
            let has_kotone_env = std::env::var("KOTONE_BRIDGE_API").is_ok()
                || std::env::var("KOTONE_PLUGIN_ID").is_ok()
                || std::env::var("KOTONE_PLUGIN_DATA").is_ok();
            if has_kotone_cap || has_kotone_env {
                bridge.enable_kotone();
            }

            bridge.respond(
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                        "logging": {},
                        "extensions": {
                            UI_EXTENSION: {
                                "mimeTypes": [manifest::APP_MIME]
                            }
                        }
                    },
                    "serverInfo": {
                        "name": NAME,
                        "title": "单机数值修改器",
                        "version": VERSION,
                        "description": "纯用户态本地单机游戏数值修改器：内置网游与反作弊进程黑名单拦截、仅读写数据页、写前快照一键撤销、轻量定时锁值与 .CT 安全导入",
                        "websiteUrl": "https://github.com/l1veIn/kotone-plugin-trainer",
                        "icons": [{"src": icon_data_uri(), "mimeType": "image/svg+xml"}]
                    },
                    "instructions": INSTRUCTIONS
                }),
            );
        }
        "ping" => {
            bridge.respond(id, json!({}));
        }
        "logging/setLevel" => {
            if let Some(lvl) = params.get("level").and_then(Value::as_str) {
                *log_level.lock().unwrap_or_else(|p| p.into_inner()) = lvl.to_string();
            }
            bridge.respond(id, json!({}));
        }
        "tools/list" => {
            bridge.respond(id, json!({ "tools": manifest::tools_list() }));
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                bridge.respond_error(id, -32602, "missing tool name");
                return;
            };
            let args = params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            match tools::call(engine, name, &args).await {
                Some(outcome) => bridge.respond(id, tools::result_to_mcp_json(outcome)),
                None => bridge.respond_error(id, -32602, format!("unknown tool: {name}")),
            }
        }
        "resources/list" => {
            bridge.respond(
                id,
                json!({
                    "resources": [
                        {
                            "uri": manifest::HOME_URI,
                            "name": "trainer-home",
                            "title": "单机数值修改器",
                            "description": "单机数值修改器控制面板：单机进程选择、.CT 安全导入、地址表实时读写与锁值、最近修改一键撤销",
                            "mimeType": manifest::APP_MIME
                        },
                        {
                            "uri": manifest::TABLE_CARD_URI,
                            "name": "trainer-table-card",
                            "title": "单机数值列表",
                            "description": "聊天内嵌单机数值列表卡片：展示当前单机游戏已录条目与实时数值",
                            "mimeType": manifest::APP_MIME
                        },
                        {
                            "uri": manifest::WRITE_CARD_URI,
                            "name": "trainer-write-card",
                            "title": "数值变更回执",
                            "description": "聊天内嵌数值变更回执卡片：展示旧值到新值变更并提供一键撤销改回原值按钮",
                            "mimeType": manifest::APP_MIME
                        },
                        {
                            "uri": manifest::SCAN_CARD_URI,
                            "name": "trainer-scan-card",
                            "title": "数值扫描结果",
                            "description": "聊天内嵌数值扫描结果卡片：展示当前扫描剩余候选数与前若干条实时值",
                            "mimeType": manifest::APP_MIME
                        },
                        {
                            "uri": manifest::URI,
                            "name": "kotone-manifest",
                            "title": "Kotone 清单",
                            "description": "Kotone 插件标准 0.2 清单：工具、事件、状态、页面与设置",
                            "mimeType": manifest::MIME
                        }
                    ]
                }),
            );
        }
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                bridge.respond_error(id, -32602, "missing resource uri");
                return;
            };
            match uri {
                manifest::HOME_URI => {
                    bridge.respond(
                        id,
                        json!({
                            "contents": [{
                                "uri": manifest::HOME_URI,
                                "mimeType": manifest::APP_MIME,
                                "text": manifest::home_html(VERSION),
                                "_meta": { "ui": { "prefersBorder": true } }
                            }]
                        }),
                    );
                }
                manifest::TABLE_CARD_URI => {
                    bridge.respond(
                        id,
                        json!({
                            "contents": [{
                                "uri": manifest::TABLE_CARD_URI,
                                "mimeType": manifest::APP_MIME,
                                "text": manifest::table_card_html(VERSION),
                                "_meta": { "ui": { "prefersBorder": true } }
                            }]
                        }),
                    );
                }
                manifest::WRITE_CARD_URI => {
                    bridge.respond(
                        id,
                        json!({
                            "contents": [{
                                "uri": manifest::WRITE_CARD_URI,
                                "mimeType": manifest::APP_MIME,
                                "text": manifest::write_card_html(VERSION),
                                "_meta": { "ui": { "prefersBorder": true } }
                            }]
                        }),
                    );
                }
                manifest::SCAN_CARD_URI => {
                    bridge.respond(
                        id,
                        json!({
                            "contents": [{
                                "uri": manifest::SCAN_CARD_URI,
                                "mimeType": manifest::APP_MIME,
                                "text": manifest::scan_card_html(VERSION),
                                "_meta": { "ui": { "prefersBorder": true } }
                            }]
                        }),
                    );
                }
                manifest::URI => {
                    bridge.respond(
                        id,
                        json!({
                            "contents": [{
                                "uri": manifest::URI,
                                "mimeType": manifest::MIME,
                                "text": manifest::text()
                            }]
                        }),
                    );
                }
                other => {
                    bridge.respond_error(id, -32002, format!("resource not found: {other}"));
                }
            }
        }
        other => {
            bridge.respond_error(id, -32601, format!("method not found: {other}"));
        }
    }
}

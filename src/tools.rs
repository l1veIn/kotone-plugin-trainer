//! MCP 工具分发：实现 8 个原子 `trainer.*` 工具。

use serde_json::{json, Map, Value};

use crate::engine::{ScanRequest, TrainerEngine};
use crate::model::{AddressSpec, MemoryEntry, ScanMode, ValueType};

pub struct ToolOutcome {
    pub text: String,
    pub structured_content: Value,
    pub is_error: bool,
}

pub fn result_to_mcp_json(outcome: ToolOutcome) -> Value {
    json!({
        "content": [{ "type": "text", "text": outcome.text }],
        "structuredContent": outcome.structured_content,
        "isError": outcome.is_error
    })
}

fn ok_outcome(text: impl Into<String>, structured: Value) -> ToolOutcome {
    ToolOutcome {
        text: text.into(),
        structured_content: structured,
        is_error: false,
    }
}

fn err_outcome(msg: impl Into<String>) -> ToolOutcome {
    let message = msg.into();
    ToolOutcome {
        text: message.clone(),
        structured_content: json!({ "error": message }),
        is_error: true,
    }
}

pub async fn call(
    engine: &TrainerEngine,
    name: &str,
    args: &Map<String, Value>,
) -> Option<ToolOutcome> {
    match name {
        "trainer.processes" => Some(handle_processes(engine, args)),
        "trainer.list" => Some(handle_list(engine, args)),
        "trainer.read" => Some(handle_read(engine, args)),
        "trainer.write" => Some(handle_write(engine, args)),
        "trainer.undo" => Some(handle_undo(engine, args)),
        "trainer.freeze" => Some(handle_freeze(engine, args)),
        "trainer.scan" => Some(handle_scan(engine, args)),
        "trainer.entries" => Some(handle_entries(engine, args)),
        _ => None,
    }
}

fn handle_processes(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let include_blocked = args
        .get("includeBlocked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match engine.list_processes(include_blocked) {
        Ok(list) => {
            let allowed_count = list.iter().filter(|p| !p.blocked).count();
            let matched_count = list
                .iter()
                .filter(|p| !p.blocked && p.table_matched)
                .count();
            let blocked_count = list.iter().filter(|p| p.blocked).count();
            let text = format!(
                "共检测到 {} 个窗口进程：{} 个允许操作（其中 {} 个已匹配本地地址表），{} 个命中网游/反作弊黑名单已拦截",
                list.len(),
                allowed_count,
                matched_count,
                blocked_count
            );
            ok_outcome(
                text,
                json!({
                    "count": list.len(),
                    "allowedCount": allowed_count,
                    "blockedCount": blocked_count,
                    "processes": list,
                }),
            )
        }
        Err(err) => err_outcome(err),
    }
}

fn handle_list(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let process = args.get("process").and_then(Value::as_str);
    let with_values = args
        .get("withValues")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match engine.list_entries(process, with_values) {
        Ok(res) => {
            let text = if res.entry_count == 0 {
                format!(
                    "进程「{}」本地暂无已记录地址条目，可导入 .CT 表或使用 trainer.scan 扫描定位",
                    res.process_name
                )
            } else {
                format!(
                    "进程「{}」已加载 {} 条可修改项（锁值中 {} 项，可撤销 {} 步）",
                    res.process_name, res.entry_count, res.frozen_count, res.undo_count
                )
            };
            ok_outcome(
                text,
                serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
            )
        }
        Err(err) => err_outcome(err),
    }
}

fn parse_address_and_type(
    args: &Map<String, Value>,
) -> Result<(Option<AddressSpec>, Option<ValueType>), String> {
    let address = match args.get("address") {
        Some(v) if !v.is_null() => {
            let spec: AddressSpec = serde_json::from_value(v.clone())
                .map_err(|e| format!("address 参数格式错误：{e}"))?;
            Some(spec)
        }
        _ => None,
    };
    let value_type = match args.get("valueType").and_then(Value::as_str) {
        Some(s) => Some(ValueType::parse_str(s)?),
        None => None,
    };
    Ok((address, value_type))
}

fn handle_read(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let process = args.get("process").and_then(Value::as_str);
    let entry_id = args.get("entryId").and_then(Value::as_str);
    let (address, value_type) = match parse_address_and_type(args) {
        Ok(pair) => pair,
        Err(err) => return err_outcome(err),
    };

    match engine.read_value(process, entry_id, address, value_type) {
        Ok(res) => {
            let text = format!(
                "{}「{}」当前值：{}（地址 {}，类型 {}，字节 {}）",
                res.process_name,
                res.label,
                res.value.display_str(),
                res.resolved_address,
                res.value_type.as_str(),
                res.hex_bytes
            );
            ok_outcome(
                text,
                serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
            )
        }
        Err(err) => err_outcome(err),
    }
}

fn handle_write(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let process = args.get("process").and_then(Value::as_str);
    let entry_id = args.get("entryId").and_then(Value::as_str);
    let (address, value_type) = match parse_address_and_type(args) {
        Ok(pair) => pair,
        Err(err) => return err_outcome(err),
    };
    let value = args.get("value").filter(|v| !v.is_null());
    let delta = args.get("delta").and_then(Value::as_f64);

    match engine.write_value(process, entry_id, address, value_type, value, delta) {
        Ok(res) => {
            let verify_hint = if res.verified {
                "回读校验一致"
            } else {
                "回读值与写入目标存在差异（可能为只读展示副本或被游戏每帧覆写）"
            };
            let text = format!(
                "已修改 {}「{}」：{} → {}（{}，撤销编号 {}）",
                res.process_name,
                res.label,
                res.old_value.display_str(),
                res.new_value.display_str(),
                verify_hint,
                res.undo_id.as_deref().unwrap_or("-")
            );
            ok_outcome(
                text,
                serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
            )
        }
        Err(err) => err_outcome(err),
    }
}

fn handle_undo(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let undo_id = args.get("undoId").and_then(Value::as_str);
    match engine.undo(undo_id) {
        Ok(res) => {
            let text = format!(
                "已撤销 {}「{}」修改：{} → {}（回读校验{}）",
                res.process_name,
                res.label,
                res.old_value.display_str(),
                res.new_value.display_str(),
                if res.verified {
                    "一致"
                } else {
                    "存在差异"
                }
            );
            ok_outcome(
                text,
                serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
            )
        }
        Err(err) => err_outcome(err),
    }
}

fn handle_freeze(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let Some(action) = args.get("action").and_then(Value::as_str) else {
        return err_outcome("缺少必填参数 action（start / stop / list）");
    };
    let process = args.get("process").and_then(Value::as_str);
    let entry_id = args.get("entryId").and_then(Value::as_str);
    let value = args.get("value").filter(|v| !v.is_null());

    match engine.freeze(action, process, entry_id, value) {
        Ok(res) => ok_outcome(
            res.message.clone(),
            serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
        ),
        Err(err) => err_outcome(err),
    }
}

fn handle_scan(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let Some(action) = args.get("action").and_then(Value::as_str) else {
        return err_outcome("缺少必填参数 action（first / next / reset）");
    };
    let process = args.get("process").and_then(Value::as_str);
    let value_type = match args.get("valueType").and_then(Value::as_str) {
        Some(s) => match ValueType::parse_str(s) {
            Ok(vt) => Some(vt),
            Err(e) => return err_outcome(e),
        },
        None => None,
    };
    let mode = match args.get("mode").and_then(Value::as_str) {
        Some(s) => match ScanMode::parse_str(s) {
            Ok(m) => Some(m),
            Err(e) => return err_outcome(e),
        },
        None => None,
    };
    let value = args.get("value").filter(|v| !v.is_null());
    let min_value = args.get("minValue").and_then(Value::as_f64);
    let max_value = args.get("maxValue").and_then(Value::as_f64);

    match engine.scan(ScanRequest {
        action,
        process_arg: process,
        value_type,
        mode,
        value_json: value,
        min_value,
        max_value,
    }) {
        Ok(res) => ok_outcome(
            res.message.clone(),
            serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
        ),
        Err(err) => err_outcome(err),
    }
}

fn handle_entries(engine: &TrainerEngine, args: &Map<String, Value>) -> ToolOutcome {
    let Some(action) = args.get("action").and_then(Value::as_str) else {
        return err_outcome("缺少必填参数 action（add / update / remove / import_ct）");
    };
    let process = args.get("process").and_then(Value::as_str);
    let entry_id = args.get("entryId").and_then(Value::as_str);

    match action.trim().to_ascii_lowercase().as_str() {
        "add" | "update" => {
            let Some(entry_val) = args.get("entry") else {
                return err_outcome("add / update 动作必须提供 entry 对象");
            };
            let entry: MemoryEntry = match serde_json::from_value(entry_val.clone()) {
                Ok(e) => e,
                Err(err) => return err_outcome(format!("entry 格式错误：{err}")),
            };
            let is_update = action.eq_ignore_ascii_case("update");
            match engine.manage_entries_add_or_update(is_update, process, entry_id, entry) {
                Ok((proc_name, saved, total)) => {
                    let verb = if is_update { "更新" } else { "新增" };
                    let text = format!(
                        "已为「{proc_name}」{verb}条目「{}」（id: {}），当前共 {total} 条记录",
                        saved.label, saved.id
                    );
                    ok_outcome(
                        text,
                        json!({
                            "action": action,
                            "processName": proc_name,
                            "entry": saved,
                            "totalEntries": total,
                        }),
                    )
                }
                Err(err) => err_outcome(err),
            }
        }
        "remove" => {
            let Some(eid) = entry_id.map(str::trim).filter(|s| !s.is_empty()) else {
                return err_outcome("remove 动作必须提供 entryId");
            };
            match engine.manage_entries_remove(process, eid) {
                Ok((proc_name, removed, total)) => {
                    let text = format!(
                        "已从「{proc_name}」删除条目「{}」（id: {}），剩余 {total} 条记录",
                        removed.label, removed.id
                    );
                    ok_outcome(
                        text,
                        json!({
                            "action": "remove",
                            "processName": proc_name,
                            "removed": removed,
                            "totalEntries": total,
                        }),
                    )
                }
                Err(err) => err_outcome(err),
            }
        }
        "import_ct" => {
            let ct_path = args.get("ctPath").and_then(Value::as_str);
            let ct_xml = args.get("ctXml").and_then(Value::as_str);
            match engine.manage_entries_import_ct(process, ct_path, ct_xml) {
                Ok(res) => {
                    let text = format!(
                        "已为「{}」安全导入 .CT 地址表：新增 {} 条、更新 {} 条，自动跳过 {} 条自动汇编注入条目（{} 条不支持类型），当前共 {} 条记录",
                        res.process_name,
                        res.imported_count,
                        res.updated_count,
                        res.skipped_scripts,
                        res.skipped_unsupported,
                        res.total_entries
                    );
                    ok_outcome(
                        text,
                        serde_json::to_value(&res).unwrap_or_else(|_| json!({})),
                    )
                }
                Err(err) => err_outcome(err),
            }
        }
        other => err_outcome(format!(
            "不支持的地址表动作：{other}（仅支持 add / update / remove / import_ct）"
        )),
    }
}

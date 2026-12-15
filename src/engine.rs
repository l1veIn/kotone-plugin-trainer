//! 单机数值修改器核心引擎：进程发现、指针链解算、安全读写、写前备份撤销、轻量锁值与多步扫描。

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::{json, Value};

use crate::backend::MemoryBackend;
use crate::ct_parser;
use crate::model::{
    format_hex_addr, format_hex_bytes, parse_hex_u64, parse_signed_offset, AddressSpec,
    AttachedProcessSummary, FreezeItemView, FreezeResult, ImportCtResult, ListResult,
    LiveEntryView, MemoryEntry, ModuleInfo, NumericValue, PluginConfig, ProcessCandidate,
    RawProcessInfo, ReadResult, ScanCandidateView, ScanMode, ScanResult, TrainerStateSnapshot,
    UndoRecord, ValueType, WriteResult,
};
use crate::safety;
use crate::storage;

const MAX_UNDO_HISTORY: usize = 50;
const SCAN_PREVIEW_LIMIT: usize = 20;
const SCAN_CHUNK_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

/// Kotone Bridge 输出通道抽象。
pub trait BridgeSink: Send + Sync {
    fn patch_state(&self, patch: Value);
    fn emit_event(&self, event: &str, data: Value);
}

/// `trainer.scan` 结构化请求参数。
#[derive(Debug, Clone, Copy)]
pub struct ScanRequest<'a> {
    pub action: &'a str,
    pub process_arg: Option<&'a str>,
    pub value_type: Option<ValueType>,
    pub mode: Option<ScanMode>,
    pub value_json: Option<&'a Value>,
    pub min_value: Option<f64>,
    pub max_value: Option<f64>,
}

#[derive(Debug, Clone)]
struct FreezeTask {
    pid: u32,
    process_name: String,
    entry_id: String,
    label: String,
    value_type: ValueType,
    address: AddressSpec,
    target_value: NumericValue,
    target_bytes: Vec<u8>,
    last_resolved_addr: u64,
}

#[derive(Debug, Clone)]
struct ScanItem {
    address: u64,
    value: NumericValue,
    hex_bytes: String,
}

#[derive(Debug, Clone)]
struct ScanSession {
    pid: u32,
    process_name: String,
    value_type: ValueType,
    round: u32,
    items: Vec<ScanItem>,
}

struct EngineInner {
    backend: Arc<dyn MemoryBackend>,
    data_dir: PathBuf,
    config: Mutex<PluginConfig>,
    sink: Mutex<Option<Arc<dyn BridgeSink>>>,
    attached: Mutex<Option<AttachedProcessSummary>>,
    undo_stack: Mutex<VecDeque<UndoRecord>>,
    freezes: Mutex<HashMap<String, FreezeTask>>,
    scan_session: Mutex<Option<ScanSession>>,
    undo_seq: AtomicU64,
}

#[derive(Clone)]
pub struct TrainerEngine {
    inner: Arc<EngineInner>,
}

impl TrainerEngine {
    pub fn new(data_dir: PathBuf, config: PluginConfig, backend: Arc<dyn MemoryBackend>) -> Self {
        Self {
            inner: Arc::new(EngineInner {
                backend,
                data_dir,
                config: Mutex::new(config),
                sink: Mutex::new(None),
                attached: Mutex::new(None),
                undo_stack: Mutex::new(VecDeque::new()),
                freezes: Mutex::new(HashMap::new()),
                scan_session: Mutex::new(None),
                undo_seq: AtomicU64::new(1),
            }),
        }
    }

    pub fn set_sink(&self, sink: Arc<dyn BridgeSink>) {
        *self.inner.sink.lock().unwrap_or_else(|p| p.into_inner()) = Some(sink);
    }

    pub fn clear_sink(&self) {
        *self.inner.sink.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub fn config(&self) -> PluginConfig {
        self.inner
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn update_config(&self, cfg: PluginConfig) {
        *self.inner.config.lock().unwrap_or_else(|p| p.into_inner()) = cfg;
    }

    pub fn state_snapshot(&self) -> TrainerStateSnapshot {
        let attached = self
            .inner
            .attached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let entry_count = attached
            .as_ref()
            .and_then(|a| {
                storage::load_table(&self.inner.data_dir, &a.process_name)
                    .ok()
                    .flatten()
            })
            .map(|t| t.entries.len())
            .unwrap_or(0);
        let frozen_count = self
            .inner
            .freezes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        let scan_matches = self
            .inner
            .scan_session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.items.len())
            .unwrap_or(0);
        let undo_count = self
            .inner
            .undo_stack
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();

        TrainerStateSnapshot {
            attached_process: attached,
            entry_count,
            frozen_count,
            scan_matches,
            undo_count,
        }
    }

    pub fn publish_state(&self) {
        let sink = self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(s) = sink {
            let snap = self.state_snapshot();
            if let Ok(patch) = serde_json::to_value(snap) {
                s.patch_state(patch);
            }
        }
    }

    fn emit_event(&self, name: &str, data: Value) {
        let sink = self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(s) = sink {
            s.emit_event(name, data);
        }
    }

    /// 启动轻量纯用户态定时锁值循环（默认每 200ms 校验并在数值变化时写回；目标进程退出自动清理）。
    pub fn spawn_supervisor(&self) -> tokio::task::JoinHandle<()> {
        let engine = self.clone();
        tokio::spawn(async move {
            loop {
                let interval_ms = engine.config().freeze_interval_ms.clamp(100, 2000);
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                engine.tick_freezes();
            }
        })
    }

    /// 供后台循环与单元测试主动驱动一次锁值校验。
    pub fn tick_freezes(&self) {
        let tasks: Vec<(String, FreezeTask)> = {
            let guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
            if guard.is_empty() {
                return;
            }
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };

        let mut dead_pids: Vec<u32> = Vec::new();
        for (_, task) in &tasks {
            if !self.inner.backend.is_process_alive(task.pid) && !dead_pids.contains(&task.pid) {
                dead_pids.push(task.pid);
            }
        }

        if !dead_pids.is_empty() {
            let removed_any = {
                let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
                let before = guard.len();
                guard.retain(|_, t| !dead_pids.contains(&t.pid));
                guard.len() != before
            };
            // 若当前已附加进程也已退出，同步清空附加状态
            {
                let mut attached = self
                    .inner
                    .attached
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(a) = attached.as_ref() {
                    if dead_pids.contains(&a.pid) {
                        *attached = None;
                    }
                }
            }
            if removed_any {
                self.publish_state();
            }
        }

        for (key, task) in tasks {
            if dead_pids.contains(&task.pid) {
                continue;
            }
            // 纵深安全检查：黑名单绝不放行
            if !safety::check_process_name(&task.process_name).is_allowed() {
                let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
                guard.remove(&key);
                continue;
            }
            let Ok(modules) = self.inner.backend.list_modules(task.pid) else {
                continue;
            };
            let is_32 = self.inner.backend.is_32bit(task.pid).unwrap_or(false);
            let Ok(addr) = self.resolve_address_raw(task.pid, &task.address, &modules, is_32)
            else {
                continue;
            };
            let Ok(region) = self.inner.backend.query_region(task.pid, addr) else {
                continue;
            };
            if safety::validate_writable_data_region(&region, addr, task.target_bytes.len())
                .is_err()
            {
                continue;
            }
            let Ok(cur) = self
                .inner
                .backend
                .read_memory(task.pid, addr, task.target_bytes.len())
            else {
                continue;
            };
            if cur != task.target_bytes {
                let _ = self
                    .inner
                    .backend
                    .write_memory(task.pid, addr, &task.target_bytes);
            }
            if addr != task.last_resolved_addr {
                let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(t) = guard.get_mut(&key) {
                    t.last_resolved_addr = addr;
                }
            }
        }
    }

    pub async fn shutdown(&self) {
        self.inner
            .freezes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        *self
            .inner
            .scan_session
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// 1. `trainer.processes`：列出候选单机游戏窗口进程并标注黑名单拦截状态与本地表匹配情况。
    pub fn list_processes(&self, include_blocked: bool) -> Result<Vec<ProcessCandidate>, String> {
        let raw_list = self.inner.backend.list_window_processes()?;
        let mut out = Vec::with_capacity(raw_list.len());

        for proc in raw_list {
            let verdict = self.check_process_safety_shallow(&proc);
            let (blocked, block_reason) = match verdict {
                safety::SafetyVerdict::Allowed => (false, None),
                safety::SafetyVerdict::Blocked { reason, .. } => (true, Some(reason)),
            };
            if blocked && !include_blocked {
                continue;
            }
            let (table_matched, entry_count) =
                match storage::load_table(&self.inner.data_dir, &proc.process_name) {
                    Ok(Some(t)) => (true, t.entries.len()),
                    _ => (false, 0),
                };
            out.push(ProcessCandidate {
                pid: proc.pid,
                process_name: proc.process_name,
                window_title: proc.window_title,
                arch_bits: proc.arch_bits,
                is_foreground: proc.is_foreground,
                table_matched,
                entry_count,
                blocked,
                block_reason,
            });
        }

        // 排序：已匹配表的非拦截单机 > 前台非拦截 > 其他非拦截 > 被拦截进程
        out.sort_by(|a, b| {
            a.blocked
                .cmp(&b.blocked)
                .then_with(|| b.table_matched.cmp(&a.table_matched))
                .then_with(|| b.is_foreground.cmp(&a.is_foreground))
                .then_with(|| {
                    a.process_name
                        .to_ascii_lowercase()
                        .cmp(&b.process_name.to_ascii_lowercase())
                })
        });
        Ok(out)
    }

    /// 浅层安全检查（进程名 + 所在目录伴生特征，不打开目标进程句柄）。
    fn check_process_safety_shallow(&self, proc: &RawProcessInfo) -> safety::SafetyVerdict {
        let name_v = safety::check_process_name(&proc.process_name);
        if !name_v.is_allowed() {
            return name_v;
        }
        let dir_entries = safety::exe_parent_dir(proc.exe_path.as_deref())
            .map(|d| self.inner.backend.list_dir_entries(d))
            .unwrap_or_default();
        safety::check_anticheat_companions(
            &proc.process_name,
            proc.exe_path.as_deref(),
            &dir_entries,
            &[],
        )
    }

    /// 完整安全检查（进程名 + 所在目录伴生特征 + 已加载模块反作弊特征），返回模块列表供复用。
    fn verify_process_safe_and_modules(
        &self,
        proc: &RawProcessInfo,
    ) -> Result<Vec<ModuleInfo>, String> {
        // 先检查进程名和目录，命中即绝不调用 list_modules / OpenProcess
        self.check_process_safety_shallow(proc).into_result()?;
        let modules = self.inner.backend.list_modules(proc.pid)?;
        safety::check_anticheat_companions(
            &proc.process_name,
            proc.exe_path.as_deref(),
            &[],
            &modules,
        )
        .into_result()?;
        Ok(modules)
    }

    /// 查找并锁定目标运行中进程（并执行安全校验）。
    fn resolve_running_process(
        &self,
        process_arg: Option<&str>,
    ) -> Result<(RawProcessInfo, Vec<ModuleInfo>), String> {
        // 若显式传了进程名且命中黑名单，立即拦截（无论是否运行中）
        if let Some(arg) = process_arg {
            let trimmed = arg.trim();
            if !trimmed.is_empty() && trimmed.parse::<u32>().is_err() {
                safety::check_process_name(trimmed).into_result()?;
            }
        }

        let raw_list = self.inner.backend.list_window_processes()?;
        let chosen = if let Some(arg) = process_arg.map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(pid) = arg.parse::<u32>() {
                raw_list
                    .into_iter()
                    .find(|p| p.pid == pid)
                    .ok_or_else(|| format!("未找到 PID 为 {pid} 的可见窗口进程"))?
            } else {
                let target_lower = safety::normalize_process_name(arg);
                let target_stem = storage::process_stem(arg).ok();
                raw_list
                    .into_iter()
                    .find(|p| {
                        let pn = safety::normalize_process_name(&p.process_name);
                        pn == target_lower
                            || target_stem.as_deref().is_some_and(|st| {
                                storage::process_stem(&p.process_name).ok().as_deref() == Some(st)
                            })
                    })
                    .ok_or_else(|| format!("未找到正在运行的进程「{arg}」，请确认游戏已启动"))?
            }
        } else {
            self.pick_default_process(raw_list)?
        };

        let modules = self.verify_process_safe_and_modules(&chosen)?;
        self.set_attached(&chosen);
        Ok((chosen, modules))
    }

    fn pick_default_process(
        &self,
        raw_list: Vec<RawProcessInfo>,
    ) -> Result<RawProcessInfo, String> {
        let attached_pid = self
            .inner
            .attached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|a| a.pid);

        if let Some(pid) = attached_pid {
            if let Some(found) = raw_list.iter().find(|p| p.pid == pid) {
                return Ok(found.clone());
            }
        }

        // 优先：前台且允许且已有本地地址表
        if let Some(fg) = raw_list.iter().find(|p| p.is_foreground) {
            if self.check_process_safety_shallow(fg).is_allowed()
                && storage::load_table(&self.inner.data_dir, &fg.process_name)
                    .ok()
                    .flatten()
                    .is_some()
            {
                return Ok(fg.clone());
            }
        }

        // 其次：任意已匹配本地地址表的非拦截进程
        for p in &raw_list {
            if self.check_process_safety_shallow(p).is_allowed()
                && storage::load_table(&self.inner.data_dir, &p.process_name)
                    .ok()
                    .flatten()
                    .is_some()
            {
                return Ok(p.clone());
            }
        }

        // 再次：前台进程（若前台是黑名单网游则直接返回拦截原因）
        if let Some(fg) = raw_list.iter().find(|p| p.is_foreground) {
            self.check_process_safety_shallow(fg).into_result()?;
            return Ok(fg.clone());
        }

        // 最后：首个允许的可见窗口进程
        if let Some(first) = raw_list
            .into_iter()
            .find(|p| self.check_process_safety_shallow(p).is_allowed())
        {
            return Ok(first);
        }

        Err("未找到可附加的本地单机游戏进程，请先调用 trainer.processes 选择目标游戏".to_string())
    }

    fn set_attached(&self, proc: &RawProcessInfo) {
        let next = AttachedProcessSummary {
            pid: proc.pid,
            process_name: proc.process_name.clone(),
            arch_bits: proc.arch_bits,
        };
        let mut guard = self
            .inner
            .attached
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let changed = guard.as_ref() != Some(&next);
        *guard = Some(next);
        drop(guard);
        if changed {
            self.publish_state();
        }
    }

    /// 2. `trainer.list`：列出指定单机游戏地址表，可选批量读取实时值与锁值状态。
    pub fn list_entries(
        &self,
        process_arg: Option<&str>,
        with_values: bool,
    ) -> Result<ListResult, String> {
        let running_ctx = match self.resolve_running_process(process_arg) {
            Ok((proc, modules)) => Some((proc, modules)),
            Err(err) => {
                // 若是安全黑名单拦截，必须直接返回错误，绝不降级
                if err.contains("安全拦截") {
                    return Err(err);
                }
                // 若显式传了进程名但进程暂未运行，允许只读展示本地保存的地址表
                if let Some(arg) = process_arg.map(str::trim).filter(|s| !s.is_empty()) {
                    if arg.parse::<u32>().is_err() {
                        safety::check_process_name(arg).into_result()?;
                        None
                    } else {
                        return Err(err);
                    }
                } else {
                    return Err(err);
                }
            }
        };

        let (process_name, pid, arch_bits, modules) = match &running_ctx {
            Some((p, m)) => (
                p.process_name.clone(),
                Some(p.pid),
                Some(p.arch_bits),
                Some(m.as_slice()),
            ),
            None => (
                process_arg.unwrap_or_default().trim().to_string(),
                None,
                None,
                None,
            ),
        };

        let table = storage::load_or_empty_table(&self.inner.data_dir, &process_name)?;
        let freeze_snapshot: HashMap<String, NumericValue> = {
            let guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .filter(|(_, t)| {
                    safety::normalize_process_name(&t.process_name)
                        == safety::normalize_process_name(&process_name)
                })
                .map(|(k, t)| (k.clone(), t.target_value.clone()))
                .collect()
        };

        let is_32 = arch_bits == Some(32);
        let mut views = Vec::with_capacity(table.entries.len());

        for entry in table.entries {
            let frozen_target = freeze_snapshot.get(&entry.id).cloned();
            let frozen = frozen_target.is_some();
            let (resolved_address, current_value, hex_bytes, read_error) = if with_values {
                if let (Some(target_pid), Some(mods)) = (pid, modules) {
                    match self.resolve_and_read_entry(target_pid, &entry, mods, is_32) {
                        Ok((addr, val, bytes)) => (
                            Some(format_hex_addr(addr)),
                            Some(val),
                            Some(format_hex_bytes(&bytes)),
                            None,
                        ),
                        Err(e) => (None, None, None, Some(e)),
                    }
                } else {
                    (None, None, None, Some("游戏进程未运行".to_string()))
                }
            } else {
                (None, None, None, None)
            };

            views.push(LiveEntryView {
                id: entry.id,
                label: entry.label,
                aliases: entry.aliases,
                value_type: entry.value_type,
                address: entry.address,
                resolved_address,
                current_value,
                hex_bytes,
                read_error,
                frozen,
                frozen_target,
                ephemeral: entry.ephemeral,
                notes: entry.notes,
                min_value: entry.min_value,
                max_value: entry.max_value,
            });
        }

        let undo_count = self
            .inner
            .undo_stack
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        let frozen_count = freeze_snapshot.len();
        self.publish_state();

        Ok(ListResult {
            process_name,
            pid,
            arch_bits,
            running: pid.is_some(),
            entry_count: views.len(),
            frozen_count,
            undo_count,
            entries: views,
        })
    }

    /// 3. `trainer.read`：按 `entryId` 或直接 `address + valueType` 读取实时数值。
    pub fn read_value(
        &self,
        process_arg: Option<&str>,
        entry_id: Option<&str>,
        direct_addr: Option<AddressSpec>,
        direct_type: Option<ValueType>,
    ) -> Result<ReadResult, String> {
        let (proc, modules) = self.resolve_running_process(process_arg)?;
        let is_32 = proc.arch_bits == 32;

        let (resolved_entry_id, label, value_type, spec) =
            self.resolve_target_spec(&proc.process_name, entry_id, direct_addr, direct_type)?;

        let addr = self.resolve_address_raw(proc.pid, &spec, &modules, is_32)?;
        let bytes = self
            .inner
            .backend
            .read_memory(proc.pid, addr, value_type.byte_len())?;
        let value = value_type.decode(&bytes)?;
        let frozen = resolved_entry_id.as_ref().is_some_and(|id| {
            self.inner
                .freezes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(id)
        });

        Ok(ReadResult {
            process_name: proc.process_name,
            pid: proc.pid,
            entry_id: resolved_entry_id,
            label,
            value_type,
            resolved_address: format_hex_addr(addr),
            value,
            hex_bytes: format_hex_bytes(&bytes),
            frozen,
        })
    }

    /// 4. `trainer.write`：安全校验 -> 写前备份进撤销栈 -> 写入数据页 -> 回读校验。
    pub fn write_value(
        &self,
        process_arg: Option<&str>,
        entry_id: Option<&str>,
        direct_addr: Option<AddressSpec>,
        direct_type: Option<ValueType>,
        target_value_json: Option<&Value>,
        delta: Option<f64>,
    ) -> Result<WriteResult, String> {
        if target_value_json.is_none() && delta.is_none() {
            return Err("必须提供目标值 value 或相对增减量 delta".to_string());
        }
        if target_value_json.is_some() && delta.is_some() {
            return Err("value 与 delta 只能二选一".to_string());
        }

        let (proc, modules) = self.resolve_running_process(process_arg)?;
        let is_32 = proc.arch_bits == 32;

        let (resolved_entry_id, label, value_type, spec) =
            self.resolve_target_spec(&proc.process_name, entry_id, direct_addr, direct_type)?;

        let addr = self.resolve_address_raw(proc.pid, &spec, &modules, is_32)?;
        let byte_len = value_type.byte_len();

        // 写前严格检查目标页保护属性：绝不允许写入可执行页或只读页
        let region = self.inner.backend.query_region(proc.pid, addr)?;
        safety::validate_writable_data_region(&region, addr, byte_len)?;

        // 自动读取旧值并准备写入撤销栈
        let old_bytes = self.inner.backend.read_memory(proc.pid, addr, byte_len)?;
        let old_value = value_type.decode(&old_bytes)?;

        let new_value = if let Some(v) = target_value_json {
            value_type.from_json_number(v)?
        } else {
            value_type.apply_delta(&old_value, delta.unwrap_or(0.0))?
        };
        let new_bytes = value_type.encode(&new_value)?;

        // 写入数据页
        self.inner
            .backend
            .write_memory(proc.pid, addr, &new_bytes)?;

        // 写后回读校验
        let verify_bytes = self.inner.backend.read_memory(proc.pid, addr, byte_len)?;
        let verified_value = value_type.decode(&verify_bytes)?;
        let verified = verified_value.approx_eq(&new_value, value_type);

        // 若该条目正处于锁值状态，同步更新锁值目标，避免被旧目标值覆盖回来
        if let Some(ref eid) = resolved_entry_id {
            let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(task) = guard.get_mut(eid) {
                task.target_value = new_value.clone();
                task.target_bytes = new_bytes.clone();
                task.last_resolved_addr = addr;
            }
        }

        let undo_id = format!(
            "undo_{}",
            self.inner.undo_seq.fetch_add(1, Ordering::Relaxed)
        );
        let resolved_hex = format_hex_addr(addr);
        let undo_remaining = {
            let mut stack = self
                .inner
                .undo_stack
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            stack.push_back(UndoRecord {
                undo_id: undo_id.clone(),
                pid: proc.pid,
                process_name: proc.process_name.clone(),
                entry_id: resolved_entry_id.clone(),
                label: label.clone(),
                resolved_address: resolved_hex.clone(),
                resolved_addr_u64: addr,
                value_type,
                old_bytes,
                old_value: old_value.clone(),
                new_value: new_value.clone(),
                timestamp: Utc::now().to_rfc3339(),
            });
            while stack.len() > MAX_UNDO_HISTORY {
                stack.pop_front();
            }
            stack.len()
        };

        self.emit_event(
            "trainer.value_written",
            json!({
                "processName": proc.process_name,
                "entryId": resolved_entry_id,
                "label": label,
                "resolvedAddress": resolved_hex,
                "oldValue": old_value.display_str(),
                "newValue": new_value.display_str(),
                "undoId": undo_id,
            }),
        );
        self.publish_state();

        Ok(WriteResult {
            ok: verified,
            is_undo: false,
            process_name: proc.process_name,
            pid: proc.pid,
            entry_id: resolved_entry_id,
            label,
            value_type,
            old_value,
            new_value,
            verified_value,
            verified,
            undo_id: Some(undo_id),
            resolved_address: resolved_hex,
            undo_remaining,
        })
    }

    /// 5. `trainer.undo`：按 `undoId`（或最近一步）把内存写回修改前的原值并校验。
    pub fn undo(&self, undo_id: Option<&str>) -> Result<WriteResult, String> {
        let record = {
            let stack = self
                .inner
                .undo_stack
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if stack.is_empty() {
                return Err("当前撤销栈为空，没有可恢复的修改记录".to_string());
            }
            if let Some(uid) = undo_id.map(str::trim).filter(|s| !s.is_empty()) {
                stack
                    .iter()
                    .rev()
                    .find(|r| r.undo_id == uid)
                    .cloned()
                    .ok_or_else(|| format!("未找到撤销记录 {uid}（可能已被撤销或已过期）"))?
            } else {
                stack.back().cloned().unwrap()
            }
        };

        // 纵深校验：进程仍在运行、未命中黑名单、目标页仍是可写数据页
        safety::check_process_name(&record.process_name).into_result()?;
        if !self.inner.backend.is_process_alive(record.pid) {
            return Err(format!(
                "无法撤销：进程 {} (PID {}) 已退出",
                record.process_name, record.pid
            ));
        }
        let region = self
            .inner
            .backend
            .query_region(record.pid, record.resolved_addr_u64)?;
        safety::validate_writable_data_region(
            &region,
            record.resolved_addr_u64,
            record.old_bytes.len(),
        )?;

        let before_undo_bytes = self.inner.backend.read_memory(
            record.pid,
            record.resolved_addr_u64,
            record.old_bytes.len(),
        )?;
        let before_undo_value = record
            .value_type
            .decode(&before_undo_bytes)
            .unwrap_or_else(|_| record.new_value.clone());

        // 若该项正在锁值，先停止其锁值避免又被写回
        if let Some(ref eid) = record.entry_id {
            self.inner
                .freezes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(eid);
        }

        self.inner
            .backend
            .write_memory(record.pid, record.resolved_addr_u64, &record.old_bytes)?;

        let verify_bytes = self.inner.backend.read_memory(
            record.pid,
            record.resolved_addr_u64,
            record.old_bytes.len(),
        )?;
        let verified_value = record.value_type.decode(&verify_bytes)?;
        let verified = verified_value.approx_eq(&record.old_value, record.value_type);

        let undo_remaining = {
            let mut stack = self
                .inner
                .undo_stack
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(pos) = stack.iter().rposition(|r| r.undo_id == record.undo_id) {
                stack.remove(pos);
            }
            stack.len()
        };

        self.publish_state();

        Ok(WriteResult {
            ok: verified,
            is_undo: true,
            process_name: record.process_name,
            pid: record.pid,
            entry_id: record.entry_id,
            label: record.label,
            value_type: record.value_type,
            old_value: before_undo_value,
            new_value: record.old_value,
            verified_value,
            verified,
            undo_id: None,
            resolved_address: record.resolved_address,
            undo_remaining,
        })
    }

    /// 6. `trainer.freeze`：开启、停止或查询轻量定时锁值。
    pub fn freeze(
        &self,
        action: &str,
        process_arg: Option<&str>,
        entry_id: Option<&str>,
        value_json: Option<&Value>,
    ) -> Result<FreezeResult, String> {
        match action.trim().to_ascii_lowercase().as_str() {
            "list" => {
                let items = self.freeze_views();
                let count = items.len();
                Ok(FreezeResult {
                    action: "list".to_string(),
                    frozen_count: count,
                    items,
                    message: if count == 0 {
                        "当前没有正在锁值的条目".to_string()
                    } else {
                        format!("当前共有 {count} 条数值处于定时锁定状态")
                    },
                })
            }
            "start" => {
                let raw_id = entry_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "开启锁值必须提供 entryId".to_string())?;
                let (proc, modules) = self.resolve_running_process(process_arg)?;
                let is_32 = proc.arch_bits == 32;
                let entry = self.find_entry(&proc.process_name, raw_id)?;
                let addr = self.resolve_address_raw(proc.pid, &entry.address, &modules, is_32)?;
                let region = self.inner.backend.query_region(proc.pid, addr)?;
                safety::validate_writable_data_region(&region, addr, entry.value_type.byte_len())?;

                let target_value = if let Some(v) = value_json {
                    entry.value_type.from_json_number(v)?
                } else {
                    let bytes = self.inner.backend.read_memory(
                        proc.pid,
                        addr,
                        entry.value_type.byte_len(),
                    )?;
                    entry.value_type.decode(&bytes)?
                };
                let target_bytes = entry.value_type.encode(&target_value)?;

                // 开启时先写入一次目标值以确保立刻生效
                self.inner
                    .backend
                    .write_memory(proc.pid, addr, &target_bytes)?;

                let task = FreezeTask {
                    pid: proc.pid,
                    process_name: proc.process_name.clone(),
                    entry_id: entry.id.clone(),
                    label: entry.label.clone(),
                    value_type: entry.value_type,
                    address: entry.address.clone(),
                    target_value: target_value.clone(),
                    target_bytes,
                    last_resolved_addr: addr,
                };
                {
                    let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
                    guard.insert(entry.id.clone(), task);
                }

                let items = self.freeze_views();
                let count = items.len();
                self.emit_event(
                    "trainer.freeze_changed",
                    json!({
                        "processName": proc.process_name,
                        "entryId": entry.id,
                        "label": entry.label,
                        "active": true,
                        "frozenCount": count,
                    }),
                );
                self.publish_state();

                Ok(FreezeResult {
                    action: "start".to_string(),
                    frozen_count: count,
                    items,
                    message: format!(
                        "已开启定时锁值：「{}」固定为 {}",
                        entry.label,
                        target_value.display_str()
                    ),
                })
            }
            "stop" => {
                let (removed_label, removed_id, proc_name) = {
                    let mut guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(raw_id) = entry_id.map(str::trim).filter(|s| !s.is_empty()) {
                        let key = if guard.contains_key(raw_id) {
                            raw_id.to_string()
                        } else {
                            guard
                                .iter()
                                .find(|(_, t)| {
                                    t.entry_id.eq_ignore_ascii_case(raw_id) || t.label == raw_id
                                })
                                .map(|(k, _)| k.clone())
                                .unwrap_or_else(|| raw_id.to_string())
                        };
                        let removed = guard
                            .remove(&key)
                            .ok_or_else(|| format!("条目「{raw_id}」当前未处于锁值状态"))?;
                        (removed.label, removed.entry_id, removed.process_name)
                    } else {
                        let pn = guard
                            .values()
                            .next()
                            .map(|t| t.process_name.clone())
                            .unwrap_or_else(|| "unknown".to_string());
                        guard.clear();
                        ("全部条目".to_string(), "*".to_string(), pn)
                    }
                };
                let items = self.freeze_views();
                let count = items.len();
                self.emit_event(
                    "trainer.freeze_changed",
                    json!({
                        "processName": proc_name,
                        "entryId": removed_id,
                        "label": removed_label,
                        "active": false,
                        "frozenCount": count,
                    }),
                );
                self.publish_state();
                Ok(FreezeResult {
                    action: "stop".to_string(),
                    frozen_count: count,
                    items,
                    message: format!("已停止锁值：{removed_label}（当前剩余 {count} 项锁值）"),
                })
            }
            other => Err(format!(
                "不支持的锁值动作：{other}（仅支持 start / stop / list）"
            )),
        }
    }

    fn freeze_views(&self) -> Vec<FreezeItemView> {
        let guard = self.inner.freezes.lock().unwrap_or_else(|p| p.into_inner());
        let mut items: Vec<FreezeItemView> = guard
            .values()
            .map(|t| FreezeItemView {
                process_name: t.process_name.clone(),
                pid: t.pid,
                entry_id: t.entry_id.clone(),
                label: t.label.clone(),
                value_type: t.value_type,
                target_value: t.target_value.clone(),
                resolved_address: format_hex_addr(t.last_resolved_addr),
                active: true,
            })
            .collect();
        items.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
        items
    }

    /// 7. `trainer.scan`：多步对话式数值扫描（first / next / reset）。
    pub fn scan(&self, req: ScanRequest<'_>) -> Result<ScanResult, String> {
        let ScanRequest {
            action,
            process_arg,
            value_type: value_type_opt,
            mode: mode_opt,
            value_json,
            min_value,
            max_value,
        } = req;
        match action.trim().to_ascii_lowercase().as_str() {
            "reset" => {
                *self
                    .inner
                    .scan_session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = None;
                self.publish_state();
                Ok(ScanResult {
                    action: "reset".to_string(),
                    mode: "reset".to_string(),
                    process_name: None,
                    pid: None,
                    value_type: None,
                    round: 0,
                    total_matches: 0,
                    truncated: false,
                    candidates: Vec::new(),
                    message: "已清空本轮扫描候选列表并释放内存".to_string(),
                })
            }
            "first" => {
                let value_type = value_type_opt
                    .ok_or_else(|| "首次扫描（first）必须指定 valueType".to_string())?;
                let mode = mode_opt.unwrap_or(ScanMode::Exact);
                if !matches!(mode, ScanMode::Exact | ScanMode::Range) {
                    return Err("首次扫描仅支持 exact（精确值）或 range（范围）模式".to_string());
                }
                let exact_target = if mode == ScanMode::Exact {
                    let v = value_json.ok_or_else(|| "exact 扫描必须提供 value".to_string())?;
                    Some(value_type.from_json_number(v)?)
                } else {
                    None
                };
                if mode == ScanMode::Range {
                    let (Some(lo), Some(hi)) = (min_value, max_value) else {
                        return Err("range 扫描必须同时提供 minValue 和 maxValue".to_string());
                    };
                    if lo > hi {
                        return Err("minValue 不能大于 maxValue".to_string());
                    }
                }

                let (proc, _modules) = self.resolve_running_process(process_arg)?;
                let regions = self.inner.backend.enumerate_regions(proc.pid)?;
                let cfg = self.config();
                let max_cap = cfg.max_scan_candidates.clamp(1_000, 500_000);
                let deadline = Instant::now() + Duration::from_millis(cfg.scan_timeout_ms);
                let elem_len = value_type.byte_len();
                let stride = value_type.scan_alignment();

                let mut found: Vec<ScanItem> = Vec::new();
                let mut truncated = false;

                'outer: for region in regions {
                    if !safety::is_scannable_private_rw_region(&region) {
                        continue;
                    }
                    let mut offset = 0usize;
                    while offset < region.region_size {
                        if Instant::now() >= deadline {
                            truncated = true;
                            break 'outer;
                        }
                        let chunk_len = (region.region_size - offset).min(SCAN_CHUNK_BYTES);
                        if chunk_len < elem_len {
                            break;
                        }
                        let base_addr = region.base_address + offset as u64;
                        let Ok(buf) = self
                            .inner
                            .backend
                            .read_memory(proc.pid, base_addr, chunk_len)
                        else {
                            offset += chunk_len;
                            continue;
                        };
                        let mut pos = 0usize;
                        while pos + elem_len <= buf.len() {
                            let slice = &buf[pos..pos + elem_len];
                            if let Ok(val) = value_type.decode(slice) {
                                let matched = match mode {
                                    ScanMode::Exact => exact_target
                                        .as_ref()
                                        .is_some_and(|t| val.approx_eq(t, value_type)),
                                    ScanMode::Range => {
                                        let f = val.as_f64();
                                        f >= min_value.unwrap() && f <= max_value.unwrap()
                                    }
                                    _ => false,
                                };
                                if matched {
                                    found.push(ScanItem {
                                        address: base_addr + pos as u64,
                                        value: val,
                                        hex_bytes: format_hex_bytes(slice),
                                    });
                                    if found.len() >= max_cap {
                                        truncated = true;
                                        break 'outer;
                                    }
                                }
                            }
                            pos += stride;
                        }
                        offset += chunk_len;
                    }
                }

                let total_matches = found.len();
                let candidates: Vec<ScanCandidateView> = found
                    .iter()
                    .take(SCAN_PREVIEW_LIMIT)
                    .map(|it| ScanCandidateView {
                        address: format_hex_addr(it.address),
                        value_type,
                        previous_value: None,
                        current_value: it.value.clone(),
                        hex_bytes: it.hex_bytes.clone(),
                    })
                    .collect();

                *self
                    .inner
                    .scan_session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(ScanSession {
                    pid: proc.pid,
                    process_name: proc.process_name.clone(),
                    value_type,
                    round: 1,
                    items: found,
                });
                self.publish_state();

                let message = if total_matches == 0 {
                    "首次扫描完成，未命中任何匹配地址，请确认数值类型与当前游戏数值".to_string()
                } else if truncated {
                    format!(
                        "首次扫描已达到上限或时间保护，暂保留 {total_matches} 条候选地址（展示前 {} 条）；请在游戏中改变该数值后执行 next 继续筛选",
                        candidates.len()
                    )
                } else {
                    format!(
                        "首次扫描共命中 {total_matches} 条候选地址（展示前 {} 条）",
                        candidates.len()
                    )
                };

                Ok(ScanResult {
                    action: "first".to_string(),
                    mode: mode.as_str().to_string(),
                    process_name: Some(proc.process_name),
                    pid: Some(proc.pid),
                    value_type: Some(value_type),
                    round: 1,
                    total_matches,
                    truncated,
                    candidates,
                    message,
                })
            }
            "next" => {
                let prev = self
                    .inner
                    .scan_session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| "尚未进行首次扫描，请先执行 action=first".to_string())?;

                safety::check_process_name(&prev.process_name).into_result()?;
                if !self.inner.backend.is_process_alive(prev.pid) {
                    return Err(format!(
                        "扫描目标进程 {} (PID {}) 已退出，请重新启动游戏后执行 first 扫描",
                        prev.process_name, prev.pid
                    ));
                }

                let mode = mode_opt.unwrap_or(if value_json.is_some() {
                    ScanMode::Exact
                } else {
                    ScanMode::Changed
                });
                let exact_target = if mode == ScanMode::Exact {
                    let v = value_json.ok_or_else(|| "exact 筛选必须提供 value".to_string())?;
                    Some(prev.value_type.from_json_number(v)?)
                } else {
                    None
                };
                if mode == ScanMode::Range {
                    let (Some(lo), Some(hi)) = (min_value, max_value) else {
                        return Err("range 筛选必须同时提供 minValue 和 maxValue".to_string());
                    };
                    if lo > hi {
                        return Err("minValue 不能大于 maxValue".to_string());
                    }
                }

                let elem_len = prev.value_type.byte_len();
                let mut next_items: Vec<ScanItem> = Vec::new();
                let mut previews: Vec<ScanCandidateView> = Vec::new();

                for item in &prev.items {
                    let Ok(bytes) =
                        self.inner
                            .backend
                            .read_memory(prev.pid, item.address, elem_len)
                    else {
                        continue;
                    };
                    let Ok(cur_val) = prev.value_type.decode(&bytes) else {
                        continue;
                    };
                    let keep = match mode {
                        ScanMode::Exact => exact_target
                            .as_ref()
                            .is_some_and(|t| cur_val.approx_eq(t, prev.value_type)),
                        ScanMode::Range => {
                            let f = cur_val.as_f64();
                            f >= min_value.unwrap() && f <= max_value.unwrap()
                        }
                        ScanMode::Increased => cur_val.as_f64() > item.value.as_f64(),
                        ScanMode::Decreased => cur_val.as_f64() < item.value.as_f64(),
                        ScanMode::Changed => !cur_val.approx_eq(&item.value, prev.value_type),
                        ScanMode::Unchanged => cur_val.approx_eq(&item.value, prev.value_type),
                    };
                    if keep {
                        let hex = format_hex_bytes(&bytes);
                        if previews.len() < SCAN_PREVIEW_LIMIT {
                            previews.push(ScanCandidateView {
                                address: format_hex_addr(item.address),
                                value_type: prev.value_type,
                                previous_value: Some(item.value.clone()),
                                current_value: cur_val.clone(),
                                hex_bytes: hex.clone(),
                            });
                        }
                        next_items.push(ScanItem {
                            address: item.address,
                            value: cur_val,
                            hex_bytes: hex,
                        });
                    }
                }

                let round = prev.round + 1;
                let total_matches = next_items.len();
                *self
                    .inner
                    .scan_session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(ScanSession {
                    pid: prev.pid,
                    process_name: prev.process_name.clone(),
                    value_type: prev.value_type,
                    round,
                    items: next_items,
                });
                self.publish_state();

                let message = if total_matches == 0 {
                    format!("第 {round} 轮筛选后剩余 0 条候选地址，建议执行 reset 重新扫描")
                } else if total_matches <= SCAN_PREVIEW_LIMIT {
                    format!("第 {round} 轮筛选收敛至 {total_matches} 条候选地址，已全部列出供确认")
                } else {
                    format!(
                        "第 {round} 轮筛选剩余 {total_matches} 条候选地址（展示前 {} 条），可继续改变数值筛选",
                        previews.len()
                    )
                };

                Ok(ScanResult {
                    action: "next".to_string(),
                    mode: mode.as_str().to_string(),
                    process_name: Some(prev.process_name),
                    pid: Some(prev.pid),
                    value_type: Some(prev.value_type),
                    round,
                    total_matches,
                    truncated: false,
                    candidates: previews,
                    message,
                })
            }
            other => Err(format!(
                "不支持的扫描动作：{other}（仅支持 first / next / reset）"
            )),
        }
    }

    /// 8. `trainer.entries`：本地地址表增删改与 `.CT` 表安全导入。
    pub fn manage_entries_add_or_update(
        &self,
        is_update: bool,
        process_arg: Option<&str>,
        entry_id_override: Option<&str>,
        mut entry: MemoryEntry,
    ) -> Result<(String, MemoryEntry, usize), String> {
        let process_name = self.resolve_table_process_name(process_arg)?;
        safety::check_process_name(&process_name).into_result()?;

        if let Some(oid) = entry_id_override.map(str::trim).filter(|s| !s.is_empty()) {
            if entry.id.trim().is_empty() {
                entry.id = oid.to_string();
            }
        }
        entry.id = entry.id.trim().to_string();
        entry.label = entry.label.trim().to_string();
        if entry.id.is_empty() {
            return Err("条目 id 不能为空".to_string());
        }
        if entry.label.is_empty() {
            return Err("条目 label 不能为空".to_string());
        }
        if entry.address.is_absolute() {
            entry.ephemeral = true;
        }
        validate_address_spec(&entry.address)?;

        let mut table = storage::load_or_empty_table(&self.inner.data_dir, &process_name)?;
        if is_update {
            let target_id = entry_id_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&entry.id);
            let Some(slot) = table
                .entries
                .iter_mut()
                .find(|e| e.id.eq_ignore_ascii_case(target_id))
            else {
                return Err(format!("地址表中未找到条目「{target_id}」"));
            };
            *slot = entry.clone();
        } else {
            if table
                .entries
                .iter()
                .any(|e| e.id.eq_ignore_ascii_case(&entry.id))
            {
                return Err(format!(
                    "地址表中已存在条目 id「{}」，如需修改请使用 action=update",
                    entry.id
                ));
            }
            table.entries.push(entry.clone());
        }

        storage::save_table(&self.inner.data_dir, &mut table)?;
        self.publish_state();
        Ok((process_name, entry, table.entries.len()))
    }

    pub fn manage_entries_remove(
        &self,
        process_arg: Option<&str>,
        entry_id: &str,
    ) -> Result<(String, MemoryEntry, usize), String> {
        let process_name = self.resolve_table_process_name(process_arg)?;
        safety::check_process_name(&process_name).into_result()?;
        let mut table = storage::load_or_empty_table(&self.inner.data_dir, &process_name)?;
        let Some(pos) = table
            .entries
            .iter()
            .position(|e| e.id.eq_ignore_ascii_case(entry_id.trim()))
        else {
            return Err(format!("地址表中未找到条目「{entry_id}」"));
        };
        let removed = table.entries.remove(pos);
        self.inner
            .freezes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&removed.id);
        storage::save_table(&self.inner.data_dir, &mut table)?;
        self.publish_state();
        Ok((process_name, removed, table.entries.len()))
    }

    pub fn manage_entries_import_ct(
        &self,
        process_arg: Option<&str>,
        ct_path: Option<&str>,
        ct_xml: Option<&str>,
    ) -> Result<ImportCtResult, String> {
        let process_name = self.resolve_table_process_name(process_arg)?;
        safety::check_process_name(&process_name).into_result()?;

        let xml_owned;
        let xml_text = if let Some(raw) = ct_xml.filter(|s| !s.trim().is_empty()) {
            raw
        } else if let Some(path) = ct_path.map(str::trim).filter(|s| !s.is_empty()) {
            xml_owned = fs::read_to_string(path)
                .map_err(|e| format!("读取 .CT 文件「{path}」失败：{e}"))?;
            &xml_owned
        } else {
            return Err("import_ct 必须提供 ctPath 或 ctXml 参数".to_string());
        };

        let parsed = ct_parser::parse_ct_xml(xml_text)?;
        let mut table = storage::load_or_empty_table(&self.inner.data_dir, &process_name)?;

        let mut imported_count = 0usize;
        let mut updated_count = 0usize;

        for entry in &parsed.entries {
            if let Some(existing) = table
                .entries
                .iter_mut()
                .find(|e| e.id.eq_ignore_ascii_case(&entry.id))
            {
                *existing = entry.clone();
                updated_count += 1;
            } else {
                table.entries.push(entry.clone());
                imported_count += 1;
            }
        }

        storage::save_table(&self.inner.data_dir, &mut table)?;
        self.publish_state();

        Ok(ImportCtResult {
            process_name,
            imported_count,
            updated_count,
            skipped_scripts: parsed.skipped_scripts,
            skipped_unsupported: parsed.skipped_unsupported,
            total_entries: table.entries.len(),
            entries: parsed.entries,
        })
    }

    fn resolve_table_process_name(&self, process_arg: Option<&str>) -> Result<String, String> {
        if let Some(arg) = process_arg.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(arg.to_string());
        }
        if let Some(a) = self
            .inner
            .attached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            return Ok(a.process_name.clone());
        }
        Err("请指定目标单机游戏进程名（process），或先通过 trainer.list / trainer.processes 附加目标进程".to_string())
    }

    fn find_entry(&self, process_name: &str, query: &str) -> Result<MemoryEntry, String> {
        let table = storage::load_or_empty_table(&self.inner.data_dir, process_name)?;
        let q = query.trim();
        let q_lower = q.to_ascii_lowercase();
        table
            .entries
            .into_iter()
            .find(|e| {
                e.id.to_ascii_lowercase() == q_lower
                    || e.label.to_ascii_lowercase() == q_lower
                    || e.aliases
                        .iter()
                        .any(|a| a.trim().to_ascii_lowercase() == q_lower)
            })
            .ok_or_else(|| {
                format!("进程「{process_name}」的地址表中未找到条目「{q}」，可先调用 trainer.list 查看已有条目")
            })
    }

    fn resolve_target_spec(
        &self,
        process_name: &str,
        entry_id: Option<&str>,
        direct_addr: Option<AddressSpec>,
        direct_type: Option<ValueType>,
    ) -> Result<(Option<String>, String, ValueType, AddressSpec), String> {
        if let Some(eid) = entry_id.map(str::trim).filter(|s| !s.is_empty()) {
            let entry = self.find_entry(process_name, eid)?;
            Ok((Some(entry.id), entry.label, entry.value_type, entry.address))
        } else if let Some(addr) = direct_addr {
            validate_address_spec(&addr)?;
            let vt = direct_type
                .ok_or_else(|| "直接传入 address 时必须同时指定 valueType".to_string())?;
            let label = match &addr {
                AddressSpec::Module { module, offset } => format!("{module}+{offset}"),
                AddressSpec::Pointer {
                    module,
                    base_offset,
                    ..
                } => format!("{module}+{base_offset} 指针"),
                AddressSpec::Absolute { address } => address.clone(),
            };
            Ok((None, label, vt, addr))
        } else {
            Err("必须提供 entryId 或 address".to_string())
        }
    }

    fn resolve_and_read_entry(
        &self,
        pid: u32,
        entry: &MemoryEntry,
        modules: &[ModuleInfo],
        is_32: bool,
    ) -> Result<(u64, NumericValue, Vec<u8>), String> {
        let addr = self.resolve_address_raw(pid, &entry.address, modules, is_32)?;
        let bytes = self
            .inner
            .backend
            .read_memory(pid, addr, entry.value_type.byte_len())?;
        let val = entry.value_type.decode(&bytes)?;
        Ok((addr, val, bytes))
    }

    /// 指针链 / 模块偏移 / 绝对地址解算（自动区分目标进程 32 位与 64 位指针宽度）。
    pub fn resolve_address_raw(
        &self,
        pid: u32,
        spec: &AddressSpec,
        modules: &[ModuleInfo],
        is_32bit: bool,
    ) -> Result<u64, String> {
        match spec {
            AddressSpec::Absolute { address } => parse_hex_u64(address),
            AddressSpec::Module { module, offset } => {
                let base = find_module_base(modules, module)?;
                let off = parse_signed_offset(offset)?;
                checked_add_signed(base, off)
            }
            AddressSpec::Pointer {
                module,
                base_offset,
                offsets,
            } => {
                let base = find_module_base(modules, module)?;
                let base_off = parse_signed_offset(base_offset)?;
                let mut addr = checked_add_signed(base, base_off)?;
                let ptr_len = if is_32bit { 4 } else { 8 };

                for (idx, off_str) in offsets.iter().enumerate() {
                    let bytes =
                        self.inner
                            .backend
                            .read_memory(pid, addr, ptr_len)
                            .map_err(|e| {
                                format!(
                                    "指针链在第 {} 级（地址 0x{addr:X}）解引用失败：{e}",
                                    idx + 1
                                )
                            })?;
                    let ptr_val = if is_32bit {
                        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
                    } else {
                        u64::from_le_bytes([
                            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                            bytes[7],
                        ])
                    };
                    if ptr_val == 0 {
                        return Err(format!(
                            "指针链在第 {} 级（偏移 {off_str}）断裂：读到空指针 0x0（可能未进入局内或游戏版本偏移变化）",
                            idx + 1
                        ));
                    }
                    let off = parse_signed_offset(off_str)?;
                    addr = checked_add_signed(ptr_val, off)?;
                }
                Ok(addr)
            }
        }
    }
}

fn find_module_base(modules: &[ModuleInfo], module_name: &str) -> Result<u64, String> {
    let want = safety::normalize_process_name(module_name);
    modules
        .iter()
        .find(|m| safety::normalize_process_name(&m.name) == want)
        .map(|m| m.base_address)
        .ok_or_else(|| format!("未在目标进程中找到已加载模块「{module_name}」"))
}

fn checked_add_signed(base: u64, off: i64) -> Result<u64, String> {
    if off >= 0 {
        base.checked_add(off as u64)
            .ok_or_else(|| format!("地址计算溢出：0x{base:X} + 0x{off:X}"))
    } else {
        base.checked_sub(off.unsigned_abs())
            .ok_or_else(|| format!("地址计算下溢：0x{base:X} - 0x{:X}", off.unsigned_abs()))
    }
}

fn validate_address_spec(spec: &AddressSpec) -> Result<(), String> {
    match spec {
        AddressSpec::Absolute { address } => {
            let _ = parse_hex_u64(address)?;
            Ok(())
        }
        AddressSpec::Module { module, offset } => {
            if module.trim().is_empty() {
                return Err("module 名称不能为空".to_string());
            }
            let _ = parse_signed_offset(offset)?;
            Ok(())
        }
        AddressSpec::Pointer {
            module,
            base_offset,
            offsets,
        } => {
            if module.trim().is_empty() {
                return Err("指针链 module 名称不能为空".to_string());
            }
            let _ = parse_signed_offset(base_offset)?;
            if offsets.is_empty() {
                return Err("指针链 offsets 不能为空（无偏移请使用 kind=module）".to_string());
            }
            for o in offsets {
                let _ = parse_signed_offset(o)?;
            }
            Ok(())
        }
    }
}

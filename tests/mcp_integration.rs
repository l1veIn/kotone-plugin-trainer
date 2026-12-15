//! 端到端 MCP + Mock 内存后端集成测试：
//! 在无需真实游戏进程的情况下完整验证：
//! - MCP 2025-11-25 握手、kotone/settings.get、kotone/state.patch、kotone/event.emit
//! - 8 个原子 trainer.* 工具全部流程
//! - 网游黑名单、反作弊伴生目录/模块拦截、可执行代码页写入硬拒绝
//! - 64 位与 32 位多级指针链解算与空指针断裂报错
//! - 写前备份、写后回读校验与 trainer.undo 恢复原值
//! - 定时锁值自动回写与进程退出后自动清理
//! - 经典两步扫描（first exact -> 改变内存 -> next exact / decreased -> reset）
//! - Cheat Engine .CT XML 导入（保留静态与指针、自动跳过 AssemblerScript）
//! - ui://trainer/home 与 3 张聊天内嵌卡片资源读取

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use kotone_plugin_trainer::backend::MemoryBackend;
use kotone_plugin_trainer::bridge;
use kotone_plugin_trainer::engine::{ScanRequest, TrainerEngine};
use kotone_plugin_trainer::manifest;
use kotone_plugin_trainer::model::{MemoryRegion, ModuleInfo, PluginConfig, RawProcessInfo};
use kotone_plugin_trainer::safety::{
    MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
};

struct MockProc {
    info: RawProcessInfo,
    alive: bool,
    dir_entries: Vec<String>,
    modules: Vec<ModuleInfo>,
    regions: Vec<MockRegion>,
}

struct MockRegion {
    meta: MemoryRegion,
    data: Vec<u8>,
}

struct MockMemoryBackend {
    procs: Mutex<HashMap<u32, MockProc>>,
}

impl MockMemoryBackend {
    fn new_default_scene() -> Self {
        let mut procs = HashMap::new();

        // 1. 合法 64 位单机游戏：HollowKnight.exe (PID 5001)
        // 模块 HollowKnight.exe 基址 0x1000_0000
        // 静态金币地址：0x1000_0000 + 0x200 = 0x1000_0200 (i32 = 1200)
        // 多级指针血量：
        //   [0x1000_0000 + 0x300] -> 0x2000_0000
        //   [0x2000_0000 + 0x18]  -> 0x2000_0100
        //   [0x2000_0100 + 0x40]  -> 0x2000_0200
        //   0x2000_0200 + 0x108   =  0x2000_0308 (f32 = 100.0)
        // 可执行代码页（只读执行 + RWX）：0x1000_1000 (PAGE_EXECUTE_READ) / 0x1000_2000 (PAGE_EXECUTE_READWRITE)
        // 私有可写扫描堆：0x3000_0000 (4096 字节)，内含两处 500 (0x3000_0040 和 0x3000_0120)
        let mut mod_data = vec![0u8; 0x1000];
        mod_data[0x200..0x204].copy_from_slice(&1200i32.to_le_bytes());
        mod_data[0x300..0x308].copy_from_slice(&0x2000_0000u64.to_le_bytes());

        let mut heap_ptr = vec![0u8; 0x1000];
        heap_ptr[0x18..0x20].copy_from_slice(&0x2000_0100u64.to_le_bytes());
        heap_ptr[0x140..0x148].copy_from_slice(&0x2000_0200u64.to_le_bytes());
        heap_ptr[0x308..0x30C].copy_from_slice(&100.0f32.to_le_bytes());

        let mut scan_heap = vec![0u8; 0x1000];
        scan_heap[0x40..0x44].copy_from_slice(&500i32.to_le_bytes());
        scan_heap[0x120..0x124].copy_from_slice(&500i32.to_le_bytes());

        procs.insert(
            5001,
            MockProc {
                info: RawProcessInfo {
                    pid: 5001,
                    process_name: "HollowKnight.exe".to_string(),
                    exe_path: Some(r"D:\Games\HollowKnight\HollowKnight.exe".to_string()),
                    window_title: "Hollow Knight".to_string(),
                    arch_bits: 64,
                    is_foreground: true,
                },
                alive: true,
                dir_entries: vec![
                    "HollowKnight_Data".to_string(),
                    "UnityPlayer.dll".to_string(),
                ],
                modules: vec![ModuleInfo {
                    name: "HollowKnight.exe".to_string(),
                    path: Some(r"D:\Games\HollowKnight\HollowKnight.exe".to_string()),
                    base_address: 0x1000_0000,
                    size: 0x4000,
                }],
                regions: vec![
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x1000_0000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: mod_data,
                    },
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x1000_1000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_EXECUTE_READ,
                            mem_type: MEM_PRIVATE,
                        },
                        data: vec![0x90; 0x1000],
                    },
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x1000_2000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_EXECUTE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: vec![0xCC; 0x1000],
                    },
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x2000_0000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: heap_ptr,
                    },
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x3000_0000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: scan_heap,
                    },
                ],
            },
        );

        // 2. 合法 32 位单机游戏：RetroRPG.exe (PID 5002)
        // [0x0040_0000 + 0x100] -> 0x0100_0000 (4字节指针)
        // 0x0100_0000 + 0x20 = 0x0100_0020 (i32 = 777)
        let mut r32_mod = vec![0u8; 0x1000];
        r32_mod[0x100..0x104].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        let mut r32_heap = vec![0u8; 0x1000];
        r32_heap[0x20..0x24].copy_from_slice(&777i32.to_le_bytes());

        procs.insert(
            5002,
            MockProc {
                info: RawProcessInfo {
                    pid: 5002,
                    process_name: "RetroRPG.exe".to_string(),
                    exe_path: Some(r"D:\Games\RetroRPG\RetroRPG.exe".to_string()),
                    window_title: "Retro RPG".to_string(),
                    arch_bits: 32,
                    is_foreground: false,
                },
                alive: true,
                dir_entries: vec!["Data".to_string()],
                modules: vec![ModuleInfo {
                    name: "RetroRPG.exe".to_string(),
                    path: Some(r"D:\Games\RetroRPG\RetroRPG.exe".to_string()),
                    base_address: 0x0040_0000,
                    size: 0x1000,
                }],
                regions: vec![
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x0040_0000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: r32_mod,
                    },
                    MockRegion {
                        meta: MemoryRegion {
                            base_address: 0x0100_0000,
                            region_size: 0x1000,
                            state: MEM_COMMIT,
                            protect: PAGE_READWRITE,
                            mem_type: MEM_PRIVATE,
                        },
                        data: r32_heap,
                    },
                ],
            },
        );

        // 3. 网游黑名单进程：cs2.exe (PID 9001)
        procs.insert(
            9001,
            MockProc {
                info: RawProcessInfo {
                    pid: 9001,
                    process_name: "cs2.exe".to_string(),
                    exe_path: Some(r"C:\Steam\cs2\cs2.exe".to_string()),
                    window_title: "Counter-Strike 2".to_string(),
                    arch_bits: 64,
                    is_foreground: false,
                },
                alive: true,
                dir_entries: Vec::new(),
                modules: Vec::new(),
                regions: Vec::new(),
            },
        );

        // 4. 带 EasyAntiCheat 伴生目录的进程：AcGame.exe (PID 9002)
        procs.insert(
            9002,
            MockProc {
                info: RawProcessInfo {
                    pid: 9002,
                    process_name: "AcGame.exe".to_string(),
                    exe_path: Some(r"D:\Games\AcGame\AcGame.exe".to_string()),
                    window_title: "Protected Game".to_string(),
                    arch_bits: 64,
                    is_foreground: false,
                },
                alive: true,
                dir_entries: vec!["EasyAntiCheat".to_string()],
                modules: Vec::new(),
                regions: Vec::new(),
            },
        );

        // 5. 带 SGuard 已加载模块的进程：ModAcGame.exe (PID 9003)
        procs.insert(
            9003,
            MockProc {
                info: RawProcessInfo {
                    pid: 9003,
                    process_name: "ModAcGame.exe".to_string(),
                    exe_path: Some(r"D:\Games\ModAcGame\ModAcGame.exe".to_string()),
                    window_title: "Module Protected".to_string(),
                    arch_bits: 64,
                    is_foreground: false,
                },
                alive: true,
                dir_entries: vec!["Data".to_string()],
                modules: vec![ModuleInfo {
                    name: "SGuard64.dll".to_string(),
                    path: Some(r"C:\AntiCheat\SGuard64.dll".to_string()),
                    base_address: 0x5000_0000,
                    size: 0x1000,
                }],
                regions: Vec::new(),
            },
        );

        Self {
            procs: Mutex::new(procs),
        }
    }

    fn mutate_bytes(&self, pid: u32, addr: u64, bytes: &[u8]) {
        let mut guard = self.procs.lock().unwrap();
        let proc = guard.get_mut(&pid).unwrap();
        for reg in &mut proc.regions {
            let end = reg.meta.base_address + reg.meta.region_size as u64;
            if addr >= reg.meta.base_address && addr + bytes.len() as u64 <= end {
                let off = (addr - reg.meta.base_address) as usize;
                reg.data[off..off + bytes.len()].copy_from_slice(bytes);
                return;
            }
        }
        panic!("mock addr 0x{addr:X} not found in pid {pid}");
    }

    fn set_alive(&self, pid: u32, alive: bool) {
        let mut guard = self.procs.lock().unwrap();
        if let Some(p) = guard.get_mut(&pid) {
            p.alive = alive;
        }
    }
}

impl MemoryBackend for MockMemoryBackend {
    fn list_window_processes(&self) -> Result<Vec<RawProcessInfo>, String> {
        let guard = self.procs.lock().unwrap();
        Ok(guard
            .values()
            .filter(|p| p.alive)
            .map(|p| p.info.clone())
            .collect())
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        self.procs
            .lock()
            .unwrap()
            .get(&pid)
            .is_some_and(|p| p.alive)
    }

    fn is_32bit(&self, pid: u32) -> Result<bool, String> {
        let guard = self.procs.lock().unwrap();
        let p = guard.get(&pid).ok_or_else(|| "pid not found".to_string())?;
        Ok(p.info.arch_bits == 32)
    }

    fn list_modules(&self, pid: u32) -> Result<Vec<ModuleInfo>, String> {
        let guard = self.procs.lock().unwrap();
        let p = guard.get(&pid).ok_or_else(|| "pid not found".to_string())?;
        Ok(p.modules.clone())
    }

    fn list_dir_entries(&self, dir: &Path) -> Vec<String> {
        let dir_s = dir.to_string_lossy().to_ascii_lowercase();
        let guard = self.procs.lock().unwrap();
        for p in guard.values() {
            if let Some(ep) = &p.info.exe_path {
                if let Some(parent) = Path::new(ep).parent() {
                    if parent.to_string_lossy().to_ascii_lowercase() == dir_s {
                        return p.dir_entries.clone();
                    }
                }
            }
        }
        Vec::new()
    }

    fn query_region(&self, pid: u32, address: u64) -> Result<MemoryRegion, String> {
        let guard = self.procs.lock().unwrap();
        let p = guard.get(&pid).ok_or_else(|| "pid not found".to_string())?;
        for r in &p.regions {
            let end = r.meta.base_address + r.meta.region_size as u64;
            if address >= r.meta.base_address && address < end {
                return Ok(r.meta);
            }
        }
        Err(format!("mock query_region miss: 0x{address:X}"))
    }

    fn enumerate_regions(&self, pid: u32) -> Result<Vec<MemoryRegion>, String> {
        let guard = self.procs.lock().unwrap();
        let p = guard.get(&pid).ok_or_else(|| "pid not found".to_string())?;
        Ok(p.regions.iter().map(|r| r.meta).collect())
    }

    fn read_memory(&self, pid: u32, address: u64, len: usize) -> Result<Vec<u8>, String> {
        let guard = self.procs.lock().unwrap();
        let p = guard.get(&pid).ok_or_else(|| "pid not found".to_string())?;
        for r in &p.regions {
            let end = r.meta.base_address + r.meta.region_size as u64;
            if address >= r.meta.base_address && address + len as u64 <= end {
                let off = (address - r.meta.base_address) as usize;
                return Ok(r.data[off..off + len].to_vec());
            }
        }
        Err(format!("mock read miss: 0x{address:X}"))
    }

    fn write_memory(&self, pid: u32, address: u64, bytes: &[u8]) -> Result<(), String> {
        let mut guard = self.procs.lock().unwrap();
        let p = guard
            .get_mut(&pid)
            .ok_or_else(|| "pid not found".to_string())?;
        for r in &mut p.regions {
            let end = r.meta.base_address + r.meta.region_size as u64;
            if address >= r.meta.base_address && address + bytes.len() as u64 <= end {
                let off = (address - r.meta.base_address) as usize;
                r.data[off..off + bytes.len()].copy_from_slice(bytes);
                return Ok(());
            }
        }
        Err(format!("mock write miss: 0x{address:X}"))
    }
}

async fn recv_rpc(rx: &mut mpsc::UnboundedReceiver<Value>, expected_id: i64) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for rpc id {expected_id}");
        let msg = tokio::time::timeout(rem, rx.recv()).await.unwrap().unwrap();
        if msg["id"] == expected_id {
            return msg;
        }
    }
}

async fn wait_for_bridge_event<F>(
    seen: &mut Vec<(String, Value)>,
    bridge_rx: &mut mpsc::UnboundedReceiver<(String, Value)>,
    timeout: Duration,
    mut predicate: F,
) -> Option<Value>
where
    F: FnMut(&str, &Value) -> bool,
{
    if let Some((_, p)) = seen.iter().find(|(m, p)| predicate(m, p)) {
        return Some(p.clone());
    }
    let dl = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < dl {
        let rem = dl.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some((method, params))) =
            tokio::time::timeout(rem.min(Duration::from_millis(200)), bridge_rx.recv()).await
        {
            let matched = predicate(&method, &params);
            seen.push((method, params.clone()));
            if matched {
                return Some(params);
            }
        }
    }
    None
}

#[tokio::test]
async fn e2e_mcp_trainer_full_workflow_and_safety_guardrails() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "kotone-trainer-e2e-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let backend = Arc::new(MockMemoryBackend::new_default_scene());
    let engine = TrainerEngine::new(tmp_dir.clone(), PluginConfig::default(), backend.clone());

    let (client_to_srv_read, mut client_to_srv_write) = tokio::io::duplex(64 * 1024);
    let (srv_to_client_read, srv_to_client_write) = tokio::io::duplex(64 * 1024);
    let server_handle = tokio::spawn(bridge::serve_streams(
        client_to_srv_read,
        srv_to_client_write,
        engine.clone(),
    ));

    let (bridge_tx, mut bridge_rx) = mpsc::unbounded_channel::<(String, Value)>();
    let mut seen_bridge: Vec<(String, Value)> = Vec::new();
    let (rpc_tx, mut rpc_rx) = mpsc::unbounded_channel::<Value>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    let writer_task = tokio::spawn(async move {
        while let Some(v) = out_rx.recv().await {
            let mut s = serde_json::to_string(&v).unwrap();
            s.push('\n');
            if client_to_srv_write.write_all(s.as_bytes()).await.is_err() {
                break;
            }
            let _ = client_to_srv_write.flush().await;
        }
    });

    let out_tx_c = out_tx.clone();
    let reader_task = tokio::spawn(async move {
        let mut lines = BufReader::new(srv_to_client_read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let msg: Value = serde_json::from_str(&line).unwrap();
            if let Some(method) = msg.get("method").and_then(Value::as_str) {
                let id = msg["id"].clone();
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                let _ = bridge_tx.send((method.to_string(), params));
                let result = match method {
                    "kotone/settings.get" => json!({
                        "version": 1,
                        "values": {
                            "freeze_interval_ms": 200,
                            "max_scan_candidates": 50000
                        }
                    }),
                    "kotone/state.patch" => json!({}),
                    "kotone/event.emit" => json!({ "id": "evt_1", "seq": 1 }),
                    _ => json!({}),
                };
                let _ = out_tx_c.send(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                }));
            } else {
                let _ = rpc_tx.send(msg);
            }
        }
    });

    // 1. initialize + notifications/initialized
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {
                    "experimental": {
                        "kotone": {
                            "bridgeApi": 1,
                            "kotone": "0.2.0",
                            "plugin": "trainer"
                        }
                    }
                },
                "clientInfo": { "name": "Kotone", "version": "0.2.0" }
            }
        }))
        .unwrap();
    let init_resp = recv_rpc(&mut rpc_rx, 1).await;
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "kotone-plugin-trainer"
    );

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }))
        .unwrap();

    assert!(
        wait_for_bridge_event(
            &mut seen_bridge,
            &mut bridge_rx,
            Duration::from_secs(3),
            |m, _| m == "kotone/settings.get"
        )
        .await
        .is_some(),
        "expected kotone/settings.get"
    );

    // 2. tools/list & resources/read (home + 3 cards)
    out_tx
        .send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .unwrap();
    let tools_resp = recv_rpc(&mut rpc_rx, 2).await;
    let listed = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(listed.len(), 8);

    for (req_id, uri, needle) in [
        (30, manifest::HOME_URI, "trainer.processes"),
        (31, manifest::TABLE_CARD_URI, "ui/notifications/tool-result"),
        (32, manifest::WRITE_CARD_URI, "trainer.undo"),
        (33, manifest::SCAN_CARD_URI, "ui/notifications/tool-result"),
    ] {
        out_tx
            .send(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .unwrap();
        let resp = recv_rpc(&mut rpc_rx, req_id).await;
        let html = resp["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(html.contains(needle), "resource {uri} missing {needle}");
    }

    // 3. trainer.processes：验证合法单机与黑名单/反作弊拦截标注
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "trainer.processes", "arguments": { "includeBlocked": true } }
        }))
        .unwrap();
    let proc_resp = recv_rpc(&mut rpc_rx, 3).await;
    assert_eq!(proc_resp["result"]["isError"], false);
    let procs = proc_resp["result"]["structuredContent"]["processes"]
        .as_array()
        .unwrap();
    let hk = procs
        .iter()
        .find(|p| p["processName"] == "HollowKnight.exe")
        .unwrap();
    assert_eq!(hk["blocked"], false);
    assert_eq!(hk["isForeground"], true);

    let cs2 = procs
        .iter()
        .find(|p| p["processName"] == "cs2.exe")
        .unwrap();
    assert_eq!(cs2["blocked"], true);
    let ac = procs
        .iter()
        .find(|p| p["processName"] == "AcGame.exe")
        .unwrap();
    assert_eq!(ac["blocked"], true);

    // 4. 黑名单 / 反作弊模块硬拒绝
    for (req_id, bad_proc) in [
        (40, "cs2.exe"),
        (41, "AcGame.exe"),
        (42, "ModAcGame.exe"),
        (43, "YuanShen.exe"),
    ] {
        out_tx
            .send(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": { "name": "trainer.list", "arguments": { "process": bad_proc } }
            }))
            .unwrap();
        let resp = recv_rpc(&mut rpc_rx, req_id).await;
        assert_eq!(
            resp["result"]["isError"], true,
            "必须硬拒绝黑名单或反作弊进程：{bad_proc}"
        );
    }

    // 5. trainer.entries import_ct（自动跳过 AssemblerScript）
    let ct_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"金币"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>"HollowKnight.exe"+200</Address>
    </CheatEntry>
    <CheatEntry>
      <Description>"生命值"</Description>
      <VariableType>Float</VariableType>
      <Address>"HollowKnight.exe"+300</Address>
      <Offsets>
        <Offset>108</Offset>
        <Offset>40</Offset>
        <Offset>18</Offset>
      </Offsets>
    </CheatEntry>
    <CheatEntry>
      <Description>"无敌汇编注入"</Description>
      <VariableType>Auto Assembler Script</VariableType>
      <AssemblerScript>[ENABLE]
nop
[DISABLE]</AssemblerScript>
    </CheatEntry>
  </CheatEntries>
</CheatTable>"#;

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "trainer.entries",
                "arguments": {
                    "action": "import_ct",
                    "process": "HollowKnight.exe",
                    "ctXml": ct_xml
                }
            }
        }))
        .unwrap();
    let imp_resp = recv_rpc(&mut rpc_rx, 5).await;
    assert_eq!(imp_resp["result"]["isError"], false);
    assert_eq!(imp_resp["result"]["structuredContent"]["importedCount"], 2);
    assert_eq!(imp_resp["result"]["structuredContent"]["skippedScripts"], 1);

    // 6. trainer.entries add（带别名的条目） & trainer.list 批量读取
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "trainer.entries",
                "arguments": {
                    "action": "add",
                    "process": "HollowKnight.exe",
                    "entry": {
                        "id": "gold",
                        "label": "吉欧",
                        "aliases": ["钱", "金钱"],
                        "valueType": "i32",
                        "address": { "kind": "module", "module": "HollowKnight.exe", "offset": "0x200" },
                        "minValue": 0,
                        "maxValue": 999999
                    }
                }
            }
        }))
        .unwrap();
    let add_resp = recv_rpc(&mut rpc_rx, 6).await;
    assert_eq!(add_resp["result"]["isError"], false);

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "trainer.list", "arguments": { "process": "HollowKnight.exe", "withValues": true } }
        }))
        .unwrap();
    let list_resp = recv_rpc(&mut rpc_rx, 7).await;
    assert_eq!(list_resp["result"]["isError"], false);
    let entries = list_resp["result"]["structuredContent"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 3);
    let gold_e = entries.iter().find(|e| e["id"] == "gold").unwrap();
    assert_eq!(gold_e["currentValue"], 1200);
    assert_eq!(gold_e["resolvedAddress"], "0x10000200");
    let hp_e = entries.iter().find(|e| e["label"] == "生命值").unwrap();
    assert_eq!(hp_e["currentValue"], 100.0);
    assert_eq!(hp_e["resolvedAddress"], "0x20000308");

    // 7. trainer.read：测试别名读取 + 32 位多级指针链读取
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "trainer.read",
                "arguments": { "process": "HollowKnight.exe", "entryId": "钱" }
            }
        }))
        .unwrap();
    let read_alias = recv_rpc(&mut rpc_rx, 8).await;
    assert_eq!(read_alias["result"]["isError"], false);
    assert_eq!(read_alias["result"]["structuredContent"]["value"], 1200);

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "tools/call",
            "params": {
                "name": "trainer.read",
                "arguments": {
                    "process": "RetroRPG.exe",
                    "valueType": "i32",
                    "address": {
                        "kind": "pointer",
                        "module": "RetroRPG.exe",
                        "baseOffset": "0x100",
                        "offsets": ["0x20"]
                    }
                }
            }
        }))
        .unwrap();
    let read_32 = recv_rpc(&mut rpc_rx, 81).await;
    assert_eq!(read_32["result"]["isError"], false);
    assert_eq!(read_32["result"]["structuredContent"]["value"], 777);
    assert_eq!(
        read_32["result"]["structuredContent"]["resolvedAddress"],
        "0x1000020"
    );

    // 8. 严禁写入可执行代码页（PAGE_EXECUTE_READ 与 PAGE_EXECUTE_READWRITE 均必须拒绝）
    for (req_id, exec_addr) in [(90, "0x10001010"), (91, "0x10002010")] {
        out_tx
            .send(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "trainer.write",
                    "arguments": {
                        "process": "HollowKnight.exe",
                        "address": { "kind": "absolute", "address": exec_addr },
                        "valueType": "i32",
                        "value": 999
                    }
                }
            }))
            .unwrap();
        let exec_resp = recv_rpc(&mut rpc_rx, req_id).await;
        assert_eq!(
            exec_resp["result"]["isError"], true,
            "必须禁止写入可执行页 {exec_addr}"
        );
    }

    // 9. trainer.write（delta +50000）+ 事件校验 + trainer.undo 恢复原值
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "trainer.write",
                "arguments": {
                    "process": "HollowKnight.exe",
                    "entryId": "gold",
                    "delta": 50000
                }
            }
        }))
        .unwrap();
    let write_resp = recv_rpc(&mut rpc_rx, 10).await;
    assert_eq!(write_resp["result"]["isError"], false);
    assert_eq!(write_resp["result"]["structuredContent"]["oldValue"], 1200);
    assert_eq!(write_resp["result"]["structuredContent"]["newValue"], 51200);
    assert_eq!(
        write_resp["result"]["structuredContent"]["verifiedValue"],
        51200
    );
    let undo_id = write_resp["result"]["structuredContent"]["undoId"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(
        wait_for_bridge_event(
            &mut seen_bridge,
            &mut bridge_rx,
            Duration::from_secs(3),
            |m, p| m == "kotone/event.emit"
                && p["event"] == "trainer.value_written"
                && p["data"]["newValue"] == "51200"
        )
        .await
        .is_some(),
        "expected trainer.value_written event"
    );

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "trainer.undo",
                "arguments": { "undoId": undo_id }
            }
        }))
        .unwrap();
    let undo_resp = recv_rpc(&mut rpc_rx, 11).await;
    assert_eq!(undo_resp["result"]["isError"], false);
    assert_eq!(undo_resp["result"]["structuredContent"]["isUndo"], true);
    assert_eq!(undo_resp["result"]["structuredContent"]["newValue"], 1200);
    assert_eq!(
        undo_resp["result"]["structuredContent"]["verifiedValue"],
        1200
    );

    // 10. trainer.freeze：锁值后篡改内存，触发 tick_freezes 校验自动写回，模拟进程退出自动清理
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "trainer.freeze",
                "arguments": {
                    "action": "start",
                    "process": "HollowKnight.exe",
                    "entryId": "gold",
                    "value": 9999
                }
            }
        }))
        .unwrap();
    let frz_start = recv_rpc(&mut rpc_rx, 12).await;
    assert_eq!(frz_start["result"]["isError"], false);
    assert_eq!(frz_start["result"]["structuredContent"]["frozenCount"], 1);

    // 模拟游戏扣钱为 8000，触发锁值 tick 后应自动恢复为 9999
    backend.mutate_bytes(5001, 0x1000_0200, &8000i32.to_le_bytes());
    engine.tick_freezes();
    let after_tick = backend.read_memory(5001, 0x1000_0200, 4).unwrap();
    assert_eq!(
        i32::from_le_bytes(after_tick.try_into().unwrap()),
        9999,
        "锁值循环应当把被改动的数值写回 9999"
    );

    // 11. trainer.scan：两步扫描收敛
    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "trainer.scan",
                "arguments": {
                    "action": "first",
                    "process": "HollowKnight.exe",
                    "valueType": "i32",
                    "mode": "exact",
                    "value": 500
                }
            }
        }))
        .unwrap();
    let scan1 = recv_rpc(&mut rpc_rx, 13).await;
    assert_eq!(scan1["result"]["isError"], false);
    assert_eq!(scan1["result"]["structuredContent"]["totalMatches"], 2);

    // 模拟玩家花钱：只有 0x3000_0040 从 500 变为 450，0x3000_0120 保持 500
    backend.mutate_bytes(5001, 0x3000_0040, &450i32.to_le_bytes());

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "trainer.scan",
                "arguments": {
                    "action": "next",
                    "mode": "exact",
                    "value": 450
                }
            }
        }))
        .unwrap();
    let scan2 = recv_rpc(&mut rpc_rx, 14).await;
    assert_eq!(scan2["result"]["isError"], false);
    assert_eq!(scan2["result"]["structuredContent"]["totalMatches"], 1);
    assert_eq!(
        scan2["result"]["structuredContent"]["candidates"][0]["address"],
        "0x30000040"
    );

    out_tx
        .send(json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": { "name": "trainer.scan", "arguments": { "action": "reset" } }
        }))
        .unwrap();
    let scan_reset = recv_rpc(&mut rpc_rx, 15).await;
    assert_eq!(scan_reset["result"]["isError"], false);
    assert_eq!(scan_reset["result"]["structuredContent"]["totalMatches"], 0);

    // 12. 模拟进程退出，验证 tick_freezes 自动清理所有锁值
    backend.set_alive(5001, false);
    engine.tick_freezes();
    assert_eq!(engine.state_snapshot().frozen_count, 0);

    reader_task.abort();
    let _ = reader_task.await;
    drop(out_tx);
    let _ = writer_task.await;
    tokio::time::timeout(Duration::from_secs(3), server_handle)
        .await
        .expect("server should shut down cleanly")
        .unwrap()
        .unwrap();

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn engine_pointer_null_error_scan_modes_and_undo_cap() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "kotone-trainer-edge-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let backend = Arc::new(MockMemoryBackend::new_default_scene());
    let engine = TrainerEngine::new(tmp_dir.clone(), PluginConfig::default(), backend.clone());

    // 1. 空指针链报错测试（0x1000_0000 + 0x400 处全为 0）
    let null_err = engine
        .read_value(
            Some("HollowKnight.exe"),
            None,
            Some(kotone_plugin_trainer::model::AddressSpec::Pointer {
                module: "HollowKnight.exe".to_string(),
                base_offset: "0x400".to_string(),
                offsets: vec!["0x10".to_string()],
            }),
            Some(kotone_plugin_trainer::model::ValueType::I32),
        )
        .unwrap_err();
    assert!(
        null_err.contains("空指针"),
        "空指针链应返回清晰提示：{null_err}"
    );

    // 2. range -> decreased -> unchanged 扫描过滤
    let r1 = engine
        .scan(ScanRequest {
            action: "first",
            process_arg: Some("HollowKnight.exe"),
            value_type: Some(kotone_plugin_trainer::model::ValueType::I32),
            mode: Some(kotone_plugin_trainer::model::ScanMode::Range),
            value_json: None,
            min_value: Some(490.0),
            max_value: Some(510.0),
        })
        .unwrap();
    assert_eq!(r1.total_matches, 2);

    backend.mutate_bytes(5001, 0x3000_0040, &420i32.to_le_bytes());
    let r2 = engine
        .scan(ScanRequest {
            action: "next",
            process_arg: None,
            value_type: None,
            mode: Some(kotone_plugin_trainer::model::ScanMode::Decreased),
            value_json: None,
            min_value: None,
            max_value: None,
        })
        .unwrap();
    assert_eq!(r2.total_matches, 1);
    assert_eq!(r2.candidates[0].address, "0x30000040");

    let r3 = engine
        .scan(ScanRequest {
            action: "next",
            process_arg: None,
            value_type: None,
            mode: Some(kotone_plugin_trainer::model::ScanMode::Unchanged),
            value_json: None,
            min_value: None,
            max_value: None,
        })
        .unwrap();
    assert_eq!(r3.total_matches, 1);

    // 3. 连续写入 55 次，撤销栈上限严格保持 50 步
    for i in 1..=55 {
        let w = engine
            .write_value(
                Some("HollowKnight.exe"),
                None,
                Some(kotone_plugin_trainer::model::AddressSpec::Module {
                    module: "HollowKnight.exe".to_string(),
                    offset: "0x200".to_string(),
                }),
                Some(kotone_plugin_trainer::model::ValueType::I32),
                Some(&json!(1200 + i)),
                None,
            )
            .unwrap();
        assert!(w.verified);
    }
    assert_eq!(engine.state_snapshot().undo_count, 50);

    // 撤销最近一次：从 1255 回到 1254
    let u = engine.undo(None).unwrap();
    assert_eq!(
        u.new_value,
        kotone_plugin_trainer::model::NumericValue::Int(1254)
    );
    assert_eq!(engine.state_snapshot().undo_count, 49);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

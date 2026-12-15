# kotone-plugin-trainer

[Kotone](https://github.com/l1veIn/kotone) 的纯用户态**本地单机游戏**「单机数值修改器」插件（v0.1.0），遵循 **Kotone 插件标准 0.2**（MCP `2025-11-25` + MCP Apps `2026-01-26`）。

> **安全边界声明**：本插件仅限本地单机游戏实验与自用，**严禁用于任何联网、多人或竞技游戏**。

## 核心安全护栏（写死在 Rust 引擎底层）

- **网游与反作弊硬黑名单**：在打开任何进程句柄前强制校验目标进程名、可执行文件同目录伴生文件及已加载模块，命中主流网游（LoL / VALORANT / CS2 / 三角洲 / 原神 / 星铁 / 绝区零 / PUBG / Apex / 永劫无间 / OW / Fortnite / Dota2 / WoW / FFXIV / 塔科夫 / R6 / CoD / Helldivers 2 等）、反作弊组件（Vanguard / SGuard / ACE / EasyAntiCheat / BattlEye / nProtect / XIGNCODE）或系统/Kotone 自身进程时直接硬拒绝；
- **100% 纯用户态、绝不改代码段**：基于标准 Win32 用户态接口（`windows-sys`），零内核驱动、零 DLL/代码注入；写内存前强制通过 `VirtualQueryEx` 校验仅允许写入 `PAGE_READWRITE` / `PAGE_WRITECOPY` 数据页，严禁对 `PAGE_EXECUTE*` 可执行页写入或调用 `VirtualProtectEx`；
- **写前快照与一键撤销**：每次 `trainer.write` 自动读取原值压入内存撤销栈（最近 50 步），写后自动回读校验，支持随时 `trainer.undo` 恢复原值；
- **`.CT` 安全导入**：洁净室解析 Cheat Engine `.CT` XML 地址表，仅保留静态模块偏移、多级指针链与绝对数据地址，自动跳过全部自动汇编注入条目并在结果中报告跳过数量；
- **权限分级**：写入、锁值与撤销工具在 `plugin.toml` 声明 `effect = "game"`，受 Kotone 宿主权限体系管控。

## 工具清单（8 个原子 `trainer.*` 工具）

| 工具 | 影响分级 | 内嵌卡片 | 说明 |
| --- | --- | --- | --- |
| `trainer.processes` | `read` | — | 列出候选窗口进程、32/64 位架构、前台标记、本地表匹配与黑名单拦截状态 |
| `trainer.list` | `read` | `ui://trainer/cards/table` | 列出该单机游戏已记录条目并可选批量读取实时值与锁值状态 |
| `trainer.read` | `read` | — | 按 `entryId` 或直接地址（模块偏移 / 多级指针链 / 绝对地址）读取精确数值 |
| `trainer.write` | `game` | `ui://trainer/cards/write` | 安全写入目标值 `value` 或相对增减 `delta`，写前备份入撤销栈并回读校验 |
| `trainer.undo` | `game` | `ui://trainer/cards/write` | 按 `undoId` 或最近一次修改记录写回原值并回读校验 |
| `trainer.freeze` | `game` | — | 开启 / 停止 / 查询纯用户态 200ms 轻量定时锁值，进程退出自动清理 |
| `trainer.scan` | `read` | `ui://trainer/cards/scan` | 多步内存数值扫描（`first` / `next` / `reset`），仅扫描可写私有数据页 |
| `trainer.entries` | `local` | — | 管理 `{data_dir}/tables/<process>.json` 本地地址表（`add` / `update` / `remove` / `import_ct`） |

## 本地编译与验收

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

---

## English

Pure user-mode local singleplayer memory value trainer plugin for [Kotone](https://github.com/l1veIn/kotone) (Kotone Plugin Standard 0.2, MIT License).

- **Hardcoded Safety Guardrails**: Blocks online/competitive games, system processes, Kotone itself, and processes with anti-cheat companions (EasyAntiCheat, BattlEye, SGuard, ACE, Vanguard, nProtect, XIGNCODE) before opening memory handles.
- **Data-Page Only**: Verifies `PAGE_READWRITE` / `PAGE_WRITECOPY` via `VirtualQueryEx` prior to every write; never modifies executable code pages, never calls `VirtualProtectEx`, and skips all Auto Assembler entries during `.CT` XML import.
- **Reversible Writes**: Snapshots original bytes before every write (up to 50 undo steps), reads back to verify, and exposes one-click `trainer.undo`.
- **Mockable Backend**: Abstracts Win32 access behind `MemoryBackend` so pointer-chain resolution, scanning, safety blocks, undo, `.CT` import, and MCP Bridge E2E tests run without needing a live game process.

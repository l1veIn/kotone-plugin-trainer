//! 内存访问后端抽象 trait（`MemoryBackend`），便于业务层与 MCP 端到端测试在无真实游戏进程时通过 Mock 完整验证。

use std::path::Path;

use crate::model::{MemoryRegion, ModuleInfo, RawProcessInfo};

/// 纯用户态进程与内存访问抽象。
pub trait MemoryBackend: Send + Sync {
    /// 枚举当前运行中带有可见窗口的候选进程（含前台标记）。
    fn list_window_processes(&self) -> Result<Vec<RawProcessInfo>, String>;

    /// 检查指定 PID 是否仍在运行。
    fn is_process_alive(&self, pid: u32) -> bool;

    /// 查询目标进程是否为 32 位（WOW64）。
    fn is_32bit(&self, pid: u32) -> Result<bool, String>;

    /// 枚举目标进程已加载模块列表。
    fn list_modules(&self, pid: u32) -> Result<Vec<ModuleInfo>, String>;

    /// 列出目录内直接条目名称（用于反作弊伴生文件/子目录检测）。
    fn list_dir_entries(&self, dir: &Path) -> Vec<String>;

    /// 查询指定地址所在内存页区域属性（对应 `VirtualQueryEx`）。
    fn query_region(&self, pid: u32, address: u64) -> Result<MemoryRegion, String>;

    /// 枚举目标进程用户态内存区域列表（供数值扫描筛选可写私有数据页）。
    fn enumerate_regions(&self, pid: u32) -> Result<Vec<MemoryRegion>, String>;

    /// 从目标进程读取指定长度字节（对应 `ReadProcessMemory`）。
    fn read_memory(&self, pid: u32, address: u64, len: usize) -> Result<Vec<u8>, String>;

    /// 向目标进程可写数据页写入字节（对应 `WriteProcessMemory`，底层二次校验非可执行页）。
    fn write_memory(&self, pid: u32, address: u64, bytes: &[u8]) -> Result<(), String>;
}

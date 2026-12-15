//! 底层硬性安全护栏：网游/反作弊/系统进程黑名单、伴生反作弊特征检测、只读写可写数据页保护。
//!
//! 所有校验强制执行于 Rust 底层，在调用 `OpenProcess` 与 `WriteProcessMemory` 前无条件触发，
//! 绝不依赖提示词或上层调用方自觉遵守。

use std::path::Path;

use crate::model::{MemoryRegion, ModuleInfo};

/// Win32 内存页状态与保护常量（跨平台可用，便于非 Windows 单测）。
pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_PRIVATE: u32 = 0x20000;

pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_WRITECOPY: u32 = 0x08;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;

const EXECUTABLE_MASK: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// 精确匹配的网游 / 联机竞技游戏进程黑名单（小写）。
const BLOCKED_EXACT_ONLINE_GAMES: &[&str] = &[
    "league of legends.exe",
    "cs2.exe",
    "csgo.exe",
    "yuanshen.exe",
    "genshinimpact.exe",
    "starrail.exe",
    "zenlesszonezero.exe",
    "tslgame.exe",
    "r5apex.exe",
    "narakabladepoint.exe",
    "overwatch.exe",
    "dota2.exe",
    "escapefromtarkov.exe",
    "rainbowsix.exe",
    "rainbowsix_vulkan.exe",
    "cod.exe",
    "helldivers2.exe",
    "lostark.exe",
    "destiny2.exe",
    "rustclient.exe",
    "bf2042.exe",
    "crossfire.exe",
    "dnf.exe",
    "bh3.exe",
];

/// 前缀匹配的网游 / 联机竞技游戏黑名单（小写，匹配 `prefix*.exe` 或 `prefix*`）。
const BLOCKED_PREFIX_ONLINE_GAMES: &[&str] = &[
    "leagueclient",
    "valorant",
    "deltaforce",
    "fortniteclient",
    "wow",
    "ffxiv",
    "pubg",
    "warframe",
    "deadbydaylight",
    "honkai3",
    "wutheringwaves",
];

/// 系统核心进程、Kotone 自身与反作弊服务进程黑名单（精确，小写）。
const BLOCKED_EXACT_SYSTEM_OR_AC: &[&str] = &[
    "vgc.exe",
    "vgtray.exe",
    "sguard64.exe",
    "sguardsvc64.exe",
    "beservice.exe",
    "csrss.exe",
    "lsass.exe",
    "svchost.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "dwm.exe",
    "explorer.exe",
    "system",
    "registry",
    "kotone.exe",
    "kotone-cli.exe",
    "kotone-plugin-trainer.exe",
];

/// 反作弊与 Kotone 插件进程前缀黑名单（小写）。
const BLOCKED_PREFIX_SYSTEM_OR_AC: &[&str] = &[
    "easyanticheat",
    "bedaisy",
    "ace-guard",
    "ace-tray",
    "ace-base",
    "ace-drv",
    "kotone-plugin-",
    "nprotect",
    "gamemon",
    "xigncode",
    "xhunter",
    "mhyprot",
    "hoyokprotect",
    "vgk",
];

/// 无歧义反作弊特征关键词（在模块名、模块路径或同级目录条目中匹配，小写）。
const ANTICHEAT_SUBSTRING_SIGNATURES: &[(&str, &str)] = &[
    ("easyanticheat", "EasyAntiCheat"),
    ("battleye", "BattlEye"),
    ("beclient", "BattlEye"),
    ("beservice", "BattlEye"),
    ("bedaisy", "BattlEye"),
    ("sguard", "SGuard / ACE"),
    ("anticheatexpert", "ACE (Anti-Cheat Expert)"),
    ("vanguard", "Riot Vanguard"),
    ("vgk.sys", "Riot Vanguard"),
    ("vgtray", "Riot Vanguard"),
    ("nprotect", "nProtect GameGuard"),
    ("gameguard", "nProtect GameGuard"),
    ("xigncode", "XIGNCODE"),
    ("x3.xem", "XIGNCODE"),
    ("mhyprot", "miHoYo Protect"),
    ("hoyokprotect", "HoYoKProtect"),
];

/// 安全校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    Allowed,
    Blocked {
        category: &'static str,
        reason: String,
    },
}

impl SafetyVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn into_result(self) -> Result<(), String> {
        match self {
            Self::Allowed => Ok(()),
            Self::Blocked { reason, .. } => Err(reason),
        }
    }
}

/// 标准化进程文件名（取 basename 并转小写）。
pub fn normalize_process_name(raw: &str) -> String {
    let base = raw.trim().rsplit(['\\', '/']).next().unwrap_or(raw).trim();
    base.to_ascii_lowercase()
}

/// 检查进程名是否命中网游、系统或反作弊黑名单。
pub fn check_process_name(process_name: &str) -> SafetyVerdict {
    let lower = normalize_process_name(process_name);
    if lower.is_empty() {
        return SafetyVerdict::Blocked {
            category: "invalid",
            reason: "进程名为空，已拒绝操作".to_string(),
        };
    }

    if BLOCKED_EXACT_SYSTEM_OR_AC.contains(&lower.as_str())
        || BLOCKED_PREFIX_SYSTEM_OR_AC
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return SafetyVerdict::Blocked {
            category: "system_or_anticheat",
            reason: format!(
                "安全拦截：进程「{process_name}」属于系统核心进程、反作弊组件或 Kotone 自身，严禁打开或读写"
            ),
        };
    }

    if BLOCKED_EXACT_ONLINE_GAMES.contains(&lower.as_str()) || matches_online_prefix(&lower) {
        return SafetyVerdict::Blocked {
            category: "online_game",
            reason: format!(
                "安全拦截：进程「{process_name}」属于联网/多人竞技游戏黑名单，本插件仅限本地单机游戏使用"
            ),
        };
    }

    SafetyVerdict::Allowed
}

fn matches_online_prefix(lower: &str) -> bool {
    for prefix in BLOCKED_PREFIX_ONLINE_GAMES {
        if let Some(rest) = lower.strip_prefix(prefix) {
            // 避免把 `wow` 误杀成普通单词前缀，仅匹配 `wow.exe`、`wowclassic.exe`、`wow64` 等
            if *prefix == "wow" {
                let is_wow = rest == ".exe"
                    || rest.starts_with("classic")
                    || rest.starts_with("tbc")
                    || rest.starts_with("_")
                    || rest.starts_with("-")
                    || rest.starts_with("64");
                if is_wow {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    false
}

/// 检测单个字符串（模块名、路径或目录项）是否包含反作弊特征。
///
/// 对 `ACE` 采用边界词元匹配，避免误伤 `DeadSpace.exe`、`Palace.dll` 等普通单机文件名。
pub fn detect_anticheat_signature(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for (needle, label) in ANTICHEAT_SUBSTRING_SIGNATURES {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    if has_ace_token(&lower) {
        return Some("ACE (Anti-Cheat Expert)");
    }
    if has_exact_vgc_token(&lower) {
        return Some("Riot Vanguard");
    }
    None
}

/// 词元级检测 ACE 反作弊特征（如 `ACE-Guard`、`ace_base.dll`、`\ACE\`、`ace.dll`、`ace.sys`）。
fn has_ace_token(lower: &str) -> bool {
    if lower.contains("ace-guard")
        || lower.contains("ace-base")
        || lower.contains("ace-csi")
        || lower.contains("ace-drv")
        || lower.contains("ace-tray")
        || lower.contains("ace_guard")
        || lower.contains("ace_base")
        || lower.contains("ace_csi")
        || lower.contains("ace_drv")
        || lower.contains("ace-pbc")
        || lower.contains("ace-ats")
    {
        return true;
    }
    // 精确目录名或模块主名等于 "ace"（例如 `.../ACE/...`、`ace.dll`、`ace.sys`）
    for segment in lower.split(['\\', '/']) {
        if segment == "ace" || segment == "ace.dll" || segment == "ace.sys" || segment == "ace.exe"
        {
            return true;
        }
    }
    false
}

fn has_exact_vgc_token(lower: &str) -> bool {
    for segment in lower.split(['\\', '/']) {
        if segment == "vgc.exe" || segment == "vgc.dll" || segment == "vgk.sys" {
            return true;
        }
    }
    false
}

/// 校验目标进程同目录文件列表与已加载模块是否存在反作弊伴生特征。
pub fn check_anticheat_companions(
    process_name: &str,
    exe_path: Option<&str>,
    dir_entries: &[String],
    modules: &[ModuleInfo],
) -> SafetyVerdict {
    if let Some(path) = exe_path {
        if let Some(sig) = detect_anticheat_signature(path) {
            return SafetyVerdict::Blocked {
                category: "anticheat_companion",
                reason: format!(
                    "安全拦截：进程「{process_name}」路径命中反作弊特征（{sig}），已拒绝打开句柄"
                ),
            };
        }
    }
    for entry in dir_entries {
        if let Some(sig) = detect_anticheat_signature(entry) {
            return SafetyVerdict::Blocked {
                category: "anticheat_companion",
                reason: format!(
                    "安全拦截：进程「{process_name}」所在目录发现反作弊伴生组件（{sig}：{entry}），已拒绝打开句柄"
                ),
            };
        }
    }
    for module in modules {
        if let Some(sig) = detect_anticheat_signature(&module.name) {
            return SafetyVerdict::Blocked {
                category: "anticheat_companion",
                reason: format!(
                    "安全拦截：进程「{process_name}」已加载反作弊模块（{sig}：{}），已拒绝访问",
                    module.name
                ),
            };
        }
        if let Some(path) = &module.path {
            if let Some(sig) = detect_anticheat_signature(path) {
                return SafetyVerdict::Blocked {
                    category: "anticheat_companion",
                    reason: format!(
                        "安全拦截：进程「{process_name}」加载了反作弊路径模块（{sig}：{}），已拒绝访问",
                        module.name
                    ),
                };
            }
        }
    }
    SafetyVerdict::Allowed
}

/// 组合校验：先进程黑名单，再目录与路径特征，再模块特征。
pub fn check_process_full(
    process_name: &str,
    exe_path: Option<&str>,
    dir_entries: &[String],
    modules: &[ModuleInfo],
) -> SafetyVerdict {
    let v = check_process_name(process_name);
    if !v.is_allowed() {
        return v;
    }
    check_anticheat_companions(process_name, exe_path, dir_entries, modules)
}

/// 写入内存前严格校验目标页属性：
/// - 必须为已提交页（`MEM_COMMIT`）；
/// - 严禁包含任何 `PAGE_EXECUTE*` 可执行位；
/// - 严禁 `PAGE_GUARD` 或 `PAGE_NOACCESS`；
/// - 仅允许 `PAGE_READWRITE` 或 `PAGE_WRITECOPY` 数据页；
/// - 写入范围 `[addr, addr + len)` 必须完整落在当前数据页区域内。
pub fn validate_writable_data_region(
    region: &MemoryRegion,
    addr: u64,
    len: usize,
) -> Result<(), String> {
    if len == 0 {
        return Err("写入字节长度不能为 0".to_string());
    }
    if region.state != MEM_COMMIT {
        return Err(format!(
            "拒绝写入：目标地址 0x{addr:X} 所在内存页未提交（state=0x{:X}）",
            region.state
        ));
    }
    if (region.protect & PAGE_GUARD) != 0 || (region.protect & PAGE_NOACCESS) != 0 {
        return Err(format!(
            "拒绝写入：目标地址 0x{addr:X} 所在页受保护或不可访问（protect=0x{:X}）",
            region.protect
        ));
    }
    if (region.protect & EXECUTABLE_MASK) != 0 {
        return Err(format!(
            "安全拦截：目标地址 0x{addr:X} 位于可执行代码页（protect=0x{:X}），严禁修改可执行代码段",
            region.protect
        ));
    }
    let base_protect = region.protect & 0xFF;
    if base_protect != PAGE_READWRITE && base_protect != PAGE_WRITECOPY {
        return Err(format!(
            "拒绝写入：目标地址 0x{addr:X} 不是可写数据页（protect=0x{:X}），仅允许 PAGE_READWRITE / PAGE_WRITECOPY",
            region.protect
        ));
    }
    let region_end = region
        .base_address
        .checked_add(region.region_size as u64)
        .ok_or_else(|| "内存区域边界溢出".to_string())?;
    let write_end = addr
        .checked_add(len as u64)
        .ok_or_else(|| "写入地址范围溢出".to_string())?;
    if addr < region.base_address || write_end > region_end {
        return Err(format!(
            "拒绝写入：写入区间 [0x{addr:X}, 0x{write_end:X}) 越过当前可写数据页边界"
        ));
    }
    Ok(())
}

/// 扫描阶段筛选条件：仅扫描已提交的私有可写数据页（`MEM_COMMIT` + `MEM_PRIVATE` + `PAGE_READWRITE`，无保护/无执行位）。
pub fn is_scannable_private_rw_region(region: &MemoryRegion) -> bool {
    region.state == MEM_COMMIT
        && region.mem_type == MEM_PRIVATE
        && region.region_size > 0
        && (region.protect & PAGE_GUARD) == 0
        && (region.protect & PAGE_NOACCESS) == 0
        && (region.protect & EXECUTABLE_MASK) == 0
        && (region.protect & 0xFF) == PAGE_READWRITE
}

/// 获取可执行文件的父目录，用于伴生反作弊组件扫描。
pub fn exe_parent_dir(exe_path: Option<&str>) -> Option<&Path> {
    let p = exe_path?.trim();
    if p.is_empty() {
        return None;
    }
    Path::new(p).parent()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_required_online_games_and_anticheat_processes() {
        let must_block = [
            "League of Legends.exe",
            "LeagueClientUx.exe",
            "VALORANT-Win64-Shipping.exe",
            "cs2.exe",
            "DeltaForceClient-Win64-Shipping.exe",
            "YuanShen.exe",
            "GenshinImpact.exe",
            "StarRail.exe",
            "ZenlessZoneZero.exe",
            "TslGame.exe",
            "r5apex.exe",
            "NarakaBladepoint.exe",
            "Overwatch.exe",
            "FortniteClient-Win64-Shipping.exe",
            "dota2.exe",
            "Wow.exe",
            "WowClassic.exe",
            "ffxiv_dx11.exe",
            "EscapeFromTarkov.exe",
            "RainbowSix.exe",
            "cod.exe",
            "helldivers2.exe",
            "vgc.exe",
            "vgtray.exe",
            "SGuard64.exe",
            "SGuardSvc64.exe",
            "EasyAntiCheat_EOS.exe",
            "BEService.exe",
            "BEDaisy.sys",
            "ACE-Guard64.exe",
            "csrss.exe",
            "lsass.exe",
            "svchost.exe",
            "kotone.exe",
        ];
        for name in must_block {
            let verdict = check_process_name(name);
            assert!(!verdict.is_allowed(), "应当拦截黑名单进程：{name}");
        }
    }

    #[test]
    fn allows_offline_singleplayer_games_without_false_positives() {
        let should_allow = [
            "HollowKnight.exe",
            "Stardew Valley.exe",
            "DeadSpace.exe",
            "SlayTheSpire.exe",
            "Hades.exe",
            "PalaceOfDreams.exe",
            "witcher3.exe",
            "Cyberpunk2077.exe",
            "eldenring.exe",
            "Balatro.exe",
        ];
        for name in should_allow {
            let verdict = check_process_name(name);
            assert!(verdict.is_allowed(), "不应误杀单机进程：{name}");
            assert!(
                detect_anticheat_signature(name).is_none(),
                "不应误杀单机文件名：{name}"
            );
        }
    }

    #[test]
    fn detects_anticheat_companions_in_dir_and_modules() {
        let dir_verdict = check_anticheat_companions(
            "SomeGame.exe",
            Some(r"D:\Games\SomeGame\SomeGame.exe"),
            &["EasyAntiCheat".to_string(), "GameData".to_string()],
            &[],
        );
        assert!(!dir_verdict.is_allowed());

        let ace_mod = vec![ModuleInfo {
            name: "ACE-Base64.dll".to_string(),
            path: Some(r"C:\Program Files\AntiCheatExpert\ACE-Base64.dll".to_string()),
            base_address: 0x1000_0000,
            size: 0x4000,
        }];
        let mod_verdict = check_anticheat_companions("SomeGame.exe", None, &[], &ace_mod);
        assert!(!mod_verdict.is_allowed());

        let clean_mod = vec![ModuleInfo {
            name: "DeadSpaceRender.dll".to_string(),
            path: Some(r"D:\Games\DeadSpace\DeadSpaceRender.dll".to_string()),
            base_address: 0x1000_0000,
            size: 0x4000,
        }];
        let clean_verdict = check_anticheat_companions(
            "DeadSpace.exe",
            Some(r"D:\Games\DeadSpace\DeadSpace.exe"),
            &["Data".to_string(), "Save".to_string()],
            &clean_mod,
        );
        assert!(clean_verdict.is_allowed());
    }

    #[test]
    fn rejects_executable_and_readonly_pages_for_write() {
        let rw = MemoryRegion {
            base_address: 0x1000,
            region_size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_READWRITE,
            mem_type: MEM_PRIVATE,
        };
        assert!(validate_writable_data_region(&rw, 0x1010, 4).is_ok());

        for bad_protect in [
            PAGE_READONLY,
            PAGE_EXECUTE,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
            PAGE_READWRITE | PAGE_GUARD,
            PAGE_NOACCESS,
        ] {
            let r = MemoryRegion {
                protect: bad_protect,
                ..rw
            };
            assert!(
                validate_writable_data_region(&r, 0x1010, 4).is_err(),
                "保护属性 0x{bad_protect:X} 必须禁止写入"
            );
        }
    }
}

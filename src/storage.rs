//! 本地地址表持久化存储：`{data_dir}/tables/<process_stem>.json`。

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::model::ProcessTable;

/// 解析插件数据目录：优先 `KOTONE_PLUGIN_DATA`，其次可执行文件同级 `trainer-data`，最后系统临时目录。
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("KOTONE_PLUGIN_DATA") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.join("trainer-data");
        }
    }
    std::env::temp_dir().join("kotone-trainer")
}

/// 将进程名（如 `HollowKnight.exe` 或 `Stardew Valley.exe`）安全归一化为文件名主干（防止路径穿越）。
pub fn process_stem(process_name: &str) -> Result<String, String> {
    let base = process_name
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    let without_exe = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    let mut stem = String::with_capacity(without_exe.len());
    for ch in without_exe.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            stem.push(ch.to_ascii_lowercase());
        } else if ch == ' ' || ch == '.' {
            stem.push('_');
        }
    }
    let stem = stem.trim_matches('_').to_string();
    if stem.is_empty() {
        return Err(format!(
            "无法从进程名「{process_name}」生成合法地址表文件名"
        ));
    }
    Ok(stem)
}

pub fn tables_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tables")
}

pub fn table_path(data_dir: &Path, process_name: &str) -> Result<PathBuf, String> {
    let stem = process_stem(process_name)?;
    Ok(tables_dir(data_dir).join(format!("{stem}.json")))
}

/// 读取指定进程的地址表；若文件不存在则返回 `Ok(None)`。
pub fn load_table(data_dir: &Path, process_name: &str) -> Result<Option<ProcessTable>, String> {
    let path = table_path(data_dir, process_name)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("读取地址表失败：{e}"))?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let table: ProcessTable =
        serde_json::from_str(&raw).map_err(|e| format!("解析地址表 JSON 失败：{e}"))?;
    Ok(Some(table))
}

/// 读取或创建空地址表。
pub fn load_or_empty_table(data_dir: &Path, process_name: &str) -> Result<ProcessTable, String> {
    if let Some(t) = load_table(data_dir, process_name)? {
        return Ok(t);
    }
    Ok(ProcessTable {
        process_name: process_name.to_string(),
        updated_at: Utc::now().to_rfc3339(),
        entries: Vec::new(),
    })
}

/// 原子保存地址表到 `{data_dir}/tables/<process_stem>.json`。
pub fn save_table(data_dir: &Path, table: &mut ProcessTable) -> Result<PathBuf, String> {
    let dir = tables_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("创建地址表目录失败：{e}"))?;
    let path = table_path(data_dir, &table.process_name)?;
    table.updated_at = Utc::now().to_rfc3339();
    let json = serde_json::to_string_pretty(table).map_err(|e| format!("序列化地址表失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("写入地址表临时文件失败：{e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("替换保存地址表失败：{e}"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AddressSpec, MemoryEntry, ValueType};

    #[test]
    fn sanitizes_process_stem_and_persists_roundtrip() {
        assert_eq!(process_stem("HollowKnight.exe").unwrap(), "hollowknight");
        assert_eq!(
            process_stem(r"C:\Games\Stardew Valley.exe").unwrap(),
            "stardew_valley"
        );
        assert!(process_stem("..\\..\\").is_err());

        let tmp = std::env::temp_dir().join(format!("kotone-trainer-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut table = load_or_empty_table(&tmp, "HollowKnight.exe").unwrap();
        table.entries.push(MemoryEntry {
            id: "geo".to_string(),
            label: "吉欧".to_string(),
            aliases: vec!["钱".to_string(), "金币".to_string()],
            value_type: ValueType::I32,
            address: AddressSpec::Module {
                module: "HollowKnight.exe".to_string(),
                offset: "0x1A2B3C".to_string(),
            },
            notes: None,
            min_value: Some(0.0),
            max_value: Some(999999.0),
            ephemeral: false,
        });
        save_table(&tmp, &mut table).unwrap();

        let loaded = load_table(&tmp, "HollowKnight.exe").unwrap().unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].id, "geo");
        let _ = fs::remove_dir_all(&tmp);
    }
}

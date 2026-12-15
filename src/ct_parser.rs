//! Cheat Engine `.CT` XML 地址表洁净室解析器（MIT 独立编写）。
//!
//! 安全原则：
//! - 仅解析静态模块偏移、多级指针链与绝对数据地址条目；
//! - **自动跳过全部 `<AssemblerScript>` 与 `Auto Assembler Script` 注入条目**并统计跳过数量；
//! - 正确反转 CE `.CT` 中 `<Offsets>` 的倒序存储（XML 顶部为末级偏移，底部为首级偏移）。

use std::collections::HashSet;

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::model::{AddressSpec, MemoryEntry, ValueType};

/// `.CT` XML 解析输出。
#[derive(Debug, Clone)]
pub struct ParsedCtTable {
    pub entries: Vec<MemoryEntry>,
    pub skipped_scripts: usize,
    pub skipped_unsupported: usize,
}

#[derive(Default)]
struct RawEntry {
    description: String,
    variable_type: String,
    address: String,
    offsets: Vec<String>,
    has_assembler_script: bool,
    group_header: bool,
    signed: Option<bool>,
}

/// 解析标准 Cheat Engine `.CT` XML 文本。
pub fn parse_ct_xml(xml: &str) -> Result<ParsedCtTable, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut stack: Vec<RawEntry> = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut finished: Vec<RawEntry> = Vec::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "CheatEntry" {
                    stack.push(RawEntry::default());
                }
                tag_stack.push(tag);
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "AssemblerScript" {
                    if let Some(cur) = stack.last_mut() {
                        cur.has_assembler_script = true;
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.unescape().unwrap_or_default().trim().to_string();
                if text.is_empty() {
                    buf.clear();
                    continue;
                }
                if let (Some(cur), Some(tag)) = (stack.last_mut(), tag_stack.last()) {
                    apply_field_text(cur, tag, &text);
                }
            }
            Ok(Event::CData(e)) => {
                let text = String::from_utf8_lossy(e.as_ref()).trim().to_string();
                if !text.is_empty() {
                    if let (Some(cur), Some(tag)) = (stack.last_mut(), tag_stack.last()) {
                        apply_field_text(cur, tag, &text);
                    }
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "CheatEntry" {
                    if let Some(done) = stack.pop() {
                        finished.push(done);
                    }
                }
                tag_stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(format!("解析 .CT XML 失败：{err}"));
            }
            _ => {}
        }
        buf.clear();
    }

    let mut entries = Vec::new();
    let mut skipped_scripts = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut used_ids: HashSet<String> = HashSet::new();

    for raw in finished {
        let vt_lower = raw.variable_type.trim().to_ascii_lowercase();
        if raw.has_assembler_script || vt_lower.contains("auto assembler") {
            skipped_scripts += 1;
            continue;
        }
        if raw.group_header || raw.address.trim().is_empty() {
            continue;
        }
        let Some(value_type) = map_ce_variable_type(&raw.variable_type, raw.signed) else {
            skipped_unsupported += 1;
            continue;
        };
        let Some((address, ephemeral)) = parse_ce_address(&raw.address, &raw.offsets) else {
            skipped_unsupported += 1;
            continue;
        };
        let label = strip_ce_quotes(&raw.description);
        let label = if label.is_empty() {
            format!("条目 {}", entries.len() + 1)
        } else {
            label
        };
        let id = unique_slug(&label, entries.len() + 1, &mut used_ids);
        entries.push(MemoryEntry {
            id,
            label,
            aliases: Vec::new(),
            value_type,
            address,
            notes: Some("从 .CT 表安全导入".to_string()),
            min_value: None,
            max_value: None,
            ephemeral,
        });
    }

    Ok(ParsedCtTable {
        entries,
        skipped_scripts,
        skipped_unsupported,
    })
}

fn apply_field_text(cur: &mut RawEntry, tag: &str, text: &str) {
    match tag {
        "Description" => cur.description = text.to_string(),
        "VariableType" => cur.variable_type = text.to_string(),
        "Address" => cur.address = text.to_string(),
        "Offset" => cur.offsets.push(text.to_string()),
        "AssemblerScript" => {
            if !text.trim().is_empty() {
                cur.has_assembler_script = true;
            }
        }
        "GroupHeader" => cur.group_header = text == "1" || text.eq_ignore_ascii_case("true"),
        "ShowAsSigned" | "Signed" => {
            cur.signed = Some(text == "1" || text.eq_ignore_ascii_case("true"));
        }
        _ => {}
    }
}

fn strip_ce_quotes(s: &str) -> String {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(t)
        .trim()
        .to_string()
}

fn map_ce_variable_type(raw: &str, signed: Option<bool>) -> Option<ValueType> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "byte" => Some(if signed == Some(true) {
            ValueType::I8
        } else {
            ValueType::U8
        }),
        "2 bytes" => Some(if signed == Some(true) {
            ValueType::I16
        } else {
            ValueType::U16
        }),
        "4 bytes" => Some(if signed == Some(false) {
            ValueType::U32
        } else {
            ValueType::I32
        }),
        "8 bytes" => Some(if signed == Some(false) {
            ValueType::U64
        } else {
            ValueType::I64
        }),
        "float" => Some(ValueType::F32),
        "double" => Some(ValueType::F64),
        _ => None,
    }
}

/// 解析 CE `<Address>` 和 `<Offsets>`。
/// 返回 `(AddressSpec, ephemeral)`。
fn parse_ce_address(raw_addr: &str, raw_offsets: &[String]) -> Option<(AddressSpec, bool)> {
    let trimmed = raw_addr.trim();
    if trimmed.is_empty() {
        return None;
    }

    // CE XML 中 `<Offsets>` 列表是从末级偏移到首级偏移倒序排列的，反转后转为自然遍历顺序
    let ordered_offsets: Vec<String> = raw_offsets
        .iter()
        .rev()
        .filter_map(|o| normalize_hex_offset(o))
        .collect();

    if let Some((module, base_offset)) = split_module_offset(trimmed) {
        if ordered_offsets.is_empty() {
            return Some((
                AddressSpec::Module {
                    module,
                    offset: base_offset,
                },
                false,
            ));
        }
        return Some((
            AddressSpec::Pointer {
                module,
                base_offset,
                offsets: ordered_offsets,
            },
            false,
        ));
    }

    // 纯绝对地址
    let clean_hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if u64::from_str_radix(clean_hex, 16).is_ok() {
        if ordered_offsets.is_empty() {
            return Some((
                AddressSpec::Absolute {
                    address: format!("0x{}", clean_hex.to_ascii_uppercase()),
                },
                true,
            ));
        }
        // 不支持无模块基址的裸指针链，标记为不支持以防偏移漂移
        return None;
    }

    None
}

fn normalize_hex_offset(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(r) = t.strip_prefix('-') {
        (true, r.trim())
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r.trim())
    } else {
        (false, t)
    };
    let hex = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    let val = u64::from_str_radix(hex, 16).ok()?;
    if neg {
        Some(format!("-0x{val:X}"))
    } else {
        Some(format!("0x{val:X}"))
    }
}

/// 解析 `"Game.exe"+01A2B3C0` 或 `Game.exe+1A2B3C0` 或 `UnityPlayer.dll+1234`。
fn split_module_offset(raw: &str) -> Option<(String, String)> {
    let (lhs, rhs) = raw.split_once('+')?;
    let module = strip_ce_quotes(lhs);
    if module.is_empty() {
        return None;
    }
    let offset = normalize_hex_offset(rhs)?;
    Some((module, offset))
}

fn unique_slug(label: &str, index: usize, used: &mut HashSet<String>) -> String {
    let mut base = String::new();
    let mut prev_sep = false;
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !base.is_empty() {
            base.push('_');
            prev_sep = true;
        }
    }
    let base = base.trim_matches('_').to_string();
    let base = if base.is_empty() {
        format!("entry_{index}")
    } else {
        base
    };
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_static_and_pointer_entries_and_skips_assembler_scripts() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="45">
  <CheatEntries>
    <CheatEntry>
      <ID>1</ID>
      <Description>"Player Group"</Description>
      <GroupHeader>1</GroupHeader>
      <CheatEntries>
        <CheatEntry>
          <ID>2</ID>
          <Description>"Gold"</Description>
          <VariableType>4 Bytes</VariableType>
          <Address>"HollowKnight.exe"+01A2B3C0</Address>
        </CheatEntry>
        <CheatEntry>
          <ID>3</ID>
          <Description>"Player HP"</Description>
          <VariableType>Float</VariableType>
          <Address>"GameAssembly.dll"+00223344</Address>
          <Offsets>
            <Offset>108</Offset>
            <Offset>40</Offset>
            <Offset>18</Offset>
          </Offsets>
        </CheatEntry>
        <CheatEntry>
          <ID>4</ID>
          <Description>"God Mode Injection"</Description>
          <VariableType>Auto Assembler Script</VariableType>
          <AssemblerScript>[ENABLE]
alloc(newmem,2048)
[DISABLE]
dealloc(newmem)</AssemblerScript>
        </CheatEntry>
        <CheatEntry>
          <ID>5</ID>
          <Description>"Temp Address"</Description>
          <VariableType>4 Bytes</VariableType>
          <Address>7FF612345678</Address>
        </CheatEntry>
      </CheatEntries>
    </CheatEntry>
  </CheatEntries>
</CheatTable>"#;

        let parsed = parse_ct_xml(xml).unwrap();
        assert_eq!(parsed.skipped_scripts, 1);
        assert_eq!(parsed.skipped_unsupported, 0);
        assert_eq!(parsed.entries.len(), 3);

        let gold = parsed.entries.iter().find(|e| e.id == "gold").unwrap();
        assert_eq!(gold.value_type, ValueType::I32);
        assert_eq!(
            gold.address,
            AddressSpec::Module {
                module: "HollowKnight.exe".to_string(),
                offset: "0x1A2B3C0".to_string()
            }
        );

        let hp = parsed.entries.iter().find(|e| e.id == "player_hp").unwrap();
        assert_eq!(hp.value_type, ValueType::F32);
        // CE XML 倒序 <108, 40, 18> 反转后为自然遍历顺序 ["0x18", "0x40", "0x108"]
        assert_eq!(
            hp.address,
            AddressSpec::Pointer {
                module: "GameAssembly.dll".to_string(),
                base_offset: "0x223344".to_string(),
                offsets: vec!["0x18".to_string(), "0x40".to_string(), "0x108".to_string()],
            }
        );

        let temp = parsed
            .entries
            .iter()
            .find(|e| e.id == "temp_address")
            .unwrap();
        assert!(temp.ephemeral);
    }
}

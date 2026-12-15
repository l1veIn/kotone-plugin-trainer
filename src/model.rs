//! 单机数值修改器核心数据模型：数值类型、寻址方式、地址表、撤销记录、锁值与扫描结果。

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 支持的 10 种标准小端数值类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

impl ValueType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::U16 => "u16",
            Self::I32 => "i32",
            Self::U32 => "u32",
            Self::I64 => "i64",
            Self::U64 => "u64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "i8" => Ok(Self::I8),
            "u8" | "byte" => Ok(Self::U8),
            "i16" => Ok(Self::I16),
            "u16" | "2 bytes" => Ok(Self::U16),
            "i32" | "4 bytes" => Ok(Self::I32),
            "u32" => Ok(Self::U32),
            "i64" | "8 bytes" => Ok(Self::I64),
            "u64" => Ok(Self::U64),
            "f32" | "float" => Ok(Self::F32),
            "f64" | "double" => Ok(Self::F64),
            other => Err(format!("不支持的数值类型：{other}")),
        }
    }

    pub fn byte_len(&self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 8,
        }
    }

    /// 扫描对齐步长（与 CE 默认自然对齐一致）。
    pub fn scan_alignment(&self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 4,
        }
    }

    pub fn is_float(&self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<NumericValue, String> {
        let need = self.byte_len();
        if bytes.len() < need {
            return Err(format!(
                "字节长度不足：类型 {} 需要 {need} 字节，实际仅 {} 字节",
                self.as_str(),
                bytes.len()
            ));
        }
        Ok(match self {
            Self::I8 => NumericValue::Int(i8::from_le_bytes([bytes[0]]) as i64),
            Self::U8 => NumericValue::UInt(bytes[0] as u64),
            Self::I16 => NumericValue::Int(i16::from_le_bytes([bytes[0], bytes[1]]) as i64),
            Self::U16 => NumericValue::UInt(u16::from_le_bytes([bytes[0], bytes[1]]) as u64),
            Self::I32 => {
                NumericValue::Int(
                    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64
                )
            }
            Self::U32 => {
                NumericValue::UInt(
                    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
                )
            }
            Self::I64 => NumericValue::Int(i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])),
            Self::U64 => NumericValue::UInt(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])),
            Self::F32 => {
                let v = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if !v.is_finite() {
                    return Err("读取到的 f32 数值为 NaN 或无穷大".to_string());
                }
                NumericValue::Float(v as f64)
            }
            Self::F64 => {
                let v = f64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                if !v.is_finite() {
                    return Err("读取到的 f64 数值为 NaN 或无穷大".to_string());
                }
                NumericValue::Float(v)
            }
        })
    }

    pub fn encode(&self, val: &NumericValue) -> Result<Vec<u8>, String> {
        let f = val.as_f64();
        if !f.is_finite() {
            return Err("目标数值不能为 NaN 或无穷大".to_string());
        }
        match self {
            Self::I8 => {
                let n = as_checked_i64(val, i8::MIN as i64, i8::MAX as i64, "i8")?;
                Ok((n as i8).to_le_bytes().to_vec())
            }
            Self::U8 => {
                let n = as_checked_u64(val, u8::MAX as u64, "u8")?;
                Ok((n as u8).to_le_bytes().to_vec())
            }
            Self::I16 => {
                let n = as_checked_i64(val, i16::MIN as i64, i16::MAX as i64, "i16")?;
                Ok((n as i16).to_le_bytes().to_vec())
            }
            Self::U16 => {
                let n = as_checked_u64(val, u16::MAX as u64, "u16")?;
                Ok((n as u16).to_le_bytes().to_vec())
            }
            Self::I32 => {
                let n = as_checked_i64(val, i32::MIN as i64, i32::MAX as i64, "i32")?;
                Ok((n as i32).to_le_bytes().to_vec())
            }
            Self::U32 => {
                let n = as_checked_u64(val, u32::MAX as u64, "u32")?;
                Ok((n as u32).to_le_bytes().to_vec())
            }
            Self::I64 => {
                let n = as_checked_i64(val, i64::MIN, i64::MAX, "i64")?;
                Ok(n.to_le_bytes().to_vec())
            }
            Self::U64 => {
                let n = as_checked_u64(val, u64::MAX, "u64")?;
                Ok(n.to_le_bytes().to_vec())
            }
            Self::F32 => {
                let v = f as f32;
                if !v.is_finite() {
                    return Err("目标数值超出 f32 表示范围".to_string());
                }
                Ok(v.to_le_bytes().to_vec())
            }
            Self::F64 => Ok(f.to_le_bytes().to_vec()),
        }
    }

    pub fn from_json_number(&self, v: &Value) -> Result<NumericValue, String> {
        if self.is_float() {
            let f = v
                .as_f64()
                .ok_or_else(|| "目标数值必须为合法数字".to_string())?;
            if !f.is_finite() {
                return Err("目标数值不能为 NaN 或无穷大".to_string());
            }
            Ok(NumericValue::Float(f))
        } else if matches!(self, Self::U8 | Self::U16 | Self::U32 | Self::U64) {
            if let Some(u) = v.as_u64() {
                Ok(NumericValue::UInt(u))
            } else if let Some(i) = v.as_i64() {
                if i < 0 {
                    return Err(format!("无符号类型 {} 不接受负数 {i}", self.as_str()));
                }
                Ok(NumericValue::UInt(i as u64))
            } else if let Some(f) = v.as_f64() {
                if !f.is_finite() || f < 0.0 || f.fract().abs() > 1e-9 {
                    return Err(format!(
                        "无符号整数类型 {} 不接受非整数值 {f}",
                        self.as_str()
                    ));
                }
                Ok(NumericValue::UInt(f as u64))
            } else {
                Err("目标数值必须为合法数字".to_string())
            }
        } else if let Some(i) = v.as_i64() {
            Ok(NumericValue::Int(i))
        } else if let Some(u) = v.as_u64() {
            let i = i64::try_from(u)
                .map_err(|_| format!("数值 {u} 超出有符号整数类型 {} 范围", self.as_str()))?;
            Ok(NumericValue::Int(i))
        } else if let Some(f) = v.as_f64() {
            if !f.is_finite() || f.fract().abs() > 1e-9 {
                return Err(format!("整数类型 {} 不接受小数 {f}", self.as_str()));
            }
            Ok(NumericValue::Int(f as i64))
        } else {
            Err("目标数值必须为合法数字".to_string())
        }
    }

    pub fn apply_delta(&self, current: &NumericValue, delta: f64) -> Result<NumericValue, String> {
        if !delta.is_finite() {
            return Err("增减量 delta 不能为 NaN 或无穷大".to_string());
        }
        match self {
            Self::F32 | Self::F64 => Ok(NumericValue::Float(current.as_f64() + delta)),
            Self::U8 | Self::U16 | Self::U32 | Self::U64 => {
                if delta.fract().abs() > 1e-9 {
                    return Err(format!(
                        "无符号整数类型 {} 不支持小数增量 {delta}",
                        self.as_str()
                    ));
                }
                let base = match current {
                    NumericValue::UInt(u) => *u as i128,
                    NumericValue::Int(i) => *i as i128,
                    NumericValue::Float(f) => *f as i128,
                };
                let next = base + (delta as i128);
                if next < 0 {
                    return Err(format!(
                        "增减后的结果 {next} 小于 0，超出无符号类型 {} 范围",
                        self.as_str()
                    ));
                }
                let u = u64::try_from(next)
                    .map_err(|_| format!("增减后的结果 {next} 超出 u64 范围"))?;
                let candidate = NumericValue::UInt(u);
                // 校验具体位宽范围
                let _ = self.encode(&candidate)?;
                Ok(candidate)
            }
            Self::I8 | Self::I16 | Self::I32 | Self::I64 => {
                if delta.fract().abs() > 1e-9 {
                    return Err(format!("整数类型 {} 不支持小数增量 {delta}", self.as_str()));
                }
                let base = match current {
                    NumericValue::Int(i) => *i as i128,
                    NumericValue::UInt(u) => *u as i128,
                    NumericValue::Float(f) => *f as i128,
                };
                let next = base + (delta as i128);
                let i = i64::try_from(next)
                    .map_err(|_| format!("增减后的结果 {next} 超出 i64 范围"))?;
                let candidate = NumericValue::Int(i);
                let _ = self.encode(&candidate)?;
                Ok(candidate)
            }
        }
    }
}

fn as_checked_i64(val: &NumericValue, min: i64, max: i64, ty: &str) -> Result<i64, String> {
    let n = match val {
        NumericValue::Int(i) => *i,
        NumericValue::UInt(u) => {
            i64::try_from(*u).map_err(|_| format!("数值 {u} 超出 {ty} 范围 [{min}, {max}]"))?
        }
        NumericValue::Float(f) => {
            if !f.is_finite() || f.fract().abs() > 1e-9 {
                return Err(format!("整数类型 {ty} 不接受小数 {f}"));
            }
            if *f < min as f64 || *f > max as f64 {
                return Err(format!("数值 {f} 超出 {ty} 范围 [{min}, {max}]"));
            }
            *f as i64
        }
    };
    if n < min || n > max {
        return Err(format!("数值 {n} 超出 {ty} 范围 [{min}, {max}]"));
    }
    Ok(n)
}

fn as_checked_u64(val: &NumericValue, max: u64, ty: &str) -> Result<u64, String> {
    let n = match val {
        NumericValue::UInt(u) => *u,
        NumericValue::Int(i) => {
            if *i < 0 {
                return Err(format!(
                    "数值 {i} 小于 0，超出无符号类型 {ty} 范围 [0, {max}]"
                ));
            }
            *i as u64
        }
        NumericValue::Float(f) => {
            if !f.is_finite() || *f < 0.0 || f.fract().abs() > 1e-9 {
                return Err(format!("无符号整数类型 {ty} 不接受值 {f}"));
            }
            if *f > max as f64 {
                return Err(format!("数值 {f} 超出 {ty} 范围 [0, {max}]"));
            }
            *f as u64
        }
    };
    if n > max {
        return Err(format!("数值 {n} 超出 {ty} 范围 [0, {max}]"));
    }
    Ok(n)
}

/// 精确数值封装，保持整型无精度丢失与浮点干净序列化。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NumericValue {
    Int(i64),
    UInt(u64),
    Float(f64),
}

impl NumericValue {
    pub fn as_f64(&self) -> f64 {
        match self {
            Self::Int(i) => *i as f64,
            Self::UInt(u) => *u as f64,
            Self::Float(f) => *f,
        }
    }

    pub fn display_str(&self) -> String {
        match self {
            Self::Int(i) => i.to_string(),
            Self::UInt(u) => u.to_string(),
            Self::Float(f) => {
                if (f.fract()).abs() < 1e-6 && f.abs() < 1e12 {
                    format!("{f:.2}")
                } else {
                    format!("{f:.4}")
                        .trim_end_matches('0')
                        .trim_end_matches('.')
                        .to_string()
                }
            }
        }
    }

    pub fn approx_eq(&self, other: &Self, ty: ValueType) -> bool {
        match ty {
            ValueType::F32 => (self.as_f64() - other.as_f64()).abs() <= 1e-3,
            ValueType::F64 => (self.as_f64() - other.as_f64()).abs() <= 1e-6,
            _ => match (self, other) {
                (Self::Int(a), Self::Int(b)) => a == b,
                (Self::UInt(a), Self::UInt(b)) => a == b,
                (Self::Int(a), Self::UInt(b)) | (Self::UInt(b), Self::Int(a)) => {
                    *a >= 0 && (*a as u64) == *b
                }
                _ => (self.as_f64() - other.as_f64()).abs() < 1e-9,
            },
        }
    }
}

/// 三种寻址模式：模块基址+偏移、多级指针链、临时绝对地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AddressSpec {
    Module {
        module: String,
        offset: String,
    },
    Pointer {
        module: String,
        #[serde(rename = "baseOffset")]
        base_offset: String,
        offsets: Vec<String>,
    },
    Absolute {
        address: String,
    },
}

impl AddressSpec {
    pub fn is_absolute(&self) -> bool {
        matches!(self, Self::Absolute { .. })
    }
}

/// 解析十六进制（`0x...` 或默认纯 hex）或十进制偏移量（支持负偏移如 `-0x10`）。
pub fn parse_signed_offset(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("偏移量不能为空".to_string());
    }
    let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, trimmed)
    };
    let mag = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("非法十六进制偏移：{raw}"))?
    } else {
        // 默认按十六进制解析（兼容 CE 格式），若仅数字且非 hex 也兼容
        i64::from_str_radix(body, 16).map_err(|_| format!("非法偏移量：{raw}"))?
    };
    Ok(if neg { -mag } else { mag })
}

/// 解析无符号十六进制绝对地址。
pub fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("内存地址不能为空".to_string());
    }
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(body, 16).map_err(|_| format!("非法十六进制内存地址：{raw}"))
}

pub fn format_hex_addr(addr: u64) -> String {
    format!("0x{addr:X}")
}

pub fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 持久化在 `{data_dir}/tables/<process_stem>.json` 中的单条修改项。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    pub address: AddressSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "minValue")]
    pub min_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "maxValue")]
    pub max_value: Option<f64>,
    #[serde(default)]
    pub ephemeral: bool,
}

/// 单个游戏的本地地址表文件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTable {
    #[serde(rename = "processName")]
    pub process_name: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    pub entries: Vec<MemoryEntry>,
}

/// 后端枚举到的原始窗口进程信息。
#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub window_title: String,
    pub arch_bits: u8,
    pub is_foreground: bool,
}

/// `trainer.processes` 返回的候选进程条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessCandidate {
    pub pid: u32,
    #[serde(rename = "processName")]
    pub process_name: String,
    #[serde(rename = "windowTitle")]
    pub window_title: String,
    #[serde(rename = "archBits")]
    pub arch_bits: u8,
    #[serde(rename = "isForeground")]
    pub is_foreground: bool,
    #[serde(rename = "tableMatched")]
    pub table_matched: bool,
    #[serde(rename = "entryCount")]
    pub entry_count: usize,
    pub blocked: bool,
    #[serde(rename = "blockReason", skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
}

/// 已加载模块信息。
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub path: Option<String>,
    pub base_address: u64,
    pub size: usize,
}

/// 虚拟内存页区域属性（对应 Win32 `MEMORY_BASIC_INFORMATION`）。
#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    pub base_address: u64,
    pub region_size: usize,
    pub state: u32,
    pub protect: u32,
    pub mem_type: u32,
}

/// `trainer.list` 中单条记录的实时视图。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEntryView {
    pub id: String,
    pub label: String,
    pub aliases: Vec<String>,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    pub address: AddressSpec,
    #[serde(rename = "resolvedAddress", skip_serializing_if = "Option::is_none")]
    pub resolved_address: Option<String>,
    #[serde(rename = "currentValue", skip_serializing_if = "Option::is_none")]
    pub current_value: Option<NumericValue>,
    #[serde(rename = "hexBytes", skip_serializing_if = "Option::is_none")]
    pub hex_bytes: Option<String>,
    #[serde(rename = "readError", skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
    pub frozen: bool,
    #[serde(rename = "frozenTarget", skip_serializing_if = "Option::is_none")]
    pub frozen_target: Option<NumericValue>,
    pub ephemeral: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(rename = "minValue", skip_serializing_if = "Option::is_none")]
    pub min_value: Option<f64>,
    #[serde(rename = "maxValue", skip_serializing_if = "Option::is_none")]
    pub max_value: Option<f64>,
}

/// `trainer.list` 完整返回结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListResult {
    #[serde(rename = "processName")]
    pub process_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(rename = "archBits", skip_serializing_if = "Option::is_none")]
    pub arch_bits: Option<u8>,
    pub running: bool,
    #[serde(rename = "entryCount")]
    pub entry_count: usize,
    #[serde(rename = "frozenCount")]
    pub frozen_count: usize,
    #[serde(rename = "undoCount")]
    pub undo_count: usize,
    pub entries: Vec<LiveEntryView>,
}

/// `trainer.read` 返回结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadResult {
    #[serde(rename = "processName")]
    pub process_name: String,
    pub pid: u32,
    #[serde(rename = "entryId", skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    pub label: String,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    #[serde(rename = "resolvedAddress")]
    pub resolved_address: String,
    pub value: NumericValue,
    #[serde(rename = "hexBytes")]
    pub hex_bytes: String,
    pub frozen: bool,
}

/// `trainer.write` 与 `trainer.undo` 返回结果（同时驱动 `ui://trainer/cards/write` 卡片）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteResult {
    pub ok: bool,
    #[serde(rename = "isUndo")]
    pub is_undo: bool,
    #[serde(rename = "processName")]
    pub process_name: String,
    pub pid: u32,
    #[serde(rename = "entryId", skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    pub label: String,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    #[serde(rename = "oldValue")]
    pub old_value: NumericValue,
    #[serde(rename = "newValue")]
    pub new_value: NumericValue,
    #[serde(rename = "verifiedValue")]
    pub verified_value: NumericValue,
    pub verified: bool,
    #[serde(rename = "undoId", skip_serializing_if = "Option::is_none")]
    pub undo_id: Option<String>,
    #[serde(rename = "resolvedAddress")]
    pub resolved_address: String,
    #[serde(rename = "undoRemaining")]
    pub undo_remaining: usize,
}

/// 内存撤销栈条目（最多保留最近 50 步）。
#[derive(Debug, Clone)]
pub struct UndoRecord {
    pub undo_id: String,
    pub pid: u32,
    pub process_name: String,
    pub entry_id: Option<String>,
    pub label: String,
    pub resolved_address: String,
    pub resolved_addr_u64: u64,
    pub value_type: ValueType,
    pub old_bytes: Vec<u8>,
    pub old_value: NumericValue,
    pub new_value: NumericValue,
    pub timestamp: String,
}

/// 锁值条目公开视图。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeItemView {
    #[serde(rename = "processName")]
    pub process_name: String,
    pub pid: u32,
    #[serde(rename = "entryId")]
    pub entry_id: String,
    pub label: String,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    #[serde(rename = "targetValue")]
    pub target_value: NumericValue,
    #[serde(rename = "resolvedAddress")]
    pub resolved_address: String,
    pub active: bool,
}

/// `trainer.freeze` 返回结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeResult {
    pub action: String,
    #[serde(rename = "frozenCount")]
    pub frozen_count: usize,
    pub items: Vec<FreezeItemView>,
    pub message: String,
}

/// 扫描模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Exact,
    Range,
    Increased,
    Decreased,
    Changed,
    Unchanged,
}

impl ScanMode {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exact" => Ok(Self::Exact),
            "range" => Ok(Self::Range),
            "increased" => Ok(Self::Increased),
            "decreased" => Ok(Self::Decreased),
            "changed" => Ok(Self::Changed),
            "unchanged" => Ok(Self::Unchanged),
            other => Err(format!("不支持的扫描模式：{other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Range => "range",
            Self::Increased => "increased",
            Self::Decreased => "decreased",
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
        }
    }
}

/// 扫描候选展示条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCandidateView {
    pub address: String,
    #[serde(rename = "valueType")]
    pub value_type: ValueType,
    #[serde(rename = "previousValue", skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<NumericValue>,
    #[serde(rename = "currentValue")]
    pub current_value: NumericValue,
    #[serde(rename = "hexBytes")]
    pub hex_bytes: String,
}

/// `trainer.scan` 返回结果（驱动 `ui://trainer/cards/scan` 卡片）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub action: String,
    pub mode: String,
    #[serde(rename = "processName", skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(rename = "valueType", skip_serializing_if = "Option::is_none")]
    pub value_type: Option<ValueType>,
    pub round: u32,
    #[serde(rename = "totalMatches")]
    pub total_matches: usize,
    pub truncated: bool,
    pub candidates: Vec<ScanCandidateView>,
    pub message: String,
}

/// `.CT` 导入结果统计。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportCtResult {
    #[serde(rename = "processName")]
    pub process_name: String,
    #[serde(rename = "importedCount")]
    pub imported_count: usize,
    #[serde(rename = "updatedCount")]
    pub updated_count: usize,
    #[serde(rename = "skippedScripts")]
    pub skipped_scripts: usize,
    #[serde(rename = "skippedUnsupported")]
    pub skipped_unsupported: usize,
    #[serde(rename = "totalEntries")]
    pub total_entries: usize,
    pub entries: Vec<MemoryEntry>,
}

/// 当前锁定进程摘要（对应 `[state].attachedProcess`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedProcessSummary {
    pub pid: u32,
    #[serde(rename = "processName")]
    pub process_name: String,
    #[serde(rename = "archBits")]
    pub arch_bits: u8,
}

/// 推送给 Kotone `[state]` 的世界状态快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainerStateSnapshot {
    #[serde(rename = "attachedProcess")]
    pub attached_process: Option<AttachedProcessSummary>,
    #[serde(rename = "entryCount")]
    pub entry_count: usize,
    #[serde(rename = "frozenCount")]
    pub frozen_count: usize,
    #[serde(rename = "scanMatches")]
    pub scan_matches: usize,
    #[serde(rename = "undoCount")]
    pub undo_count: usize,
}

/// 插件可配置运行参数。
#[derive(Debug, Clone)]
pub struct PluginConfig {
    pub freeze_interval_ms: u64,
    pub max_scan_candidates: usize,
    pub scan_timeout_ms: u64,
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            freeze_interval_ms: 200,
            max_scan_candidates: 100_000,
            scan_timeout_ms: 8_000,
        }
    }
}

impl PluginConfig {
    pub fn apply_kotone_settings(&mut self, values: Option<&serde_json::Map<String, Value>>) {
        let Some(map) = values else {
            return;
        };
        if let Some(v) = map.get("freeze_interval_ms").and_then(Value::as_u64) {
            self.freeze_interval_ms = v.clamp(100, 2000);
        }
        if let Some(v) = map.get("max_scan_candidates").and_then(Value::as_u64) {
            self.max_scan_candidates = (v as usize).clamp(1_000, 500_000);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encodes_decodes_and_applies_delta_for_all_value_types() {
        let cases: &[(ValueType, Value, f64, f64)] = &[
            (ValueType::I8, json!(-10), 5.0, -5.0),
            (ValueType::U8, json!(200), 10.0, 210.0),
            (ValueType::I16, json!(-1000), 250.0, -750.0),
            (ValueType::U16, json!(5000), -500.0, 4500.0),
            (ValueType::I32, json!(1200), 50000.0, 51200.0),
            (
                ValueType::U32,
                json!(3_000_000_000u64),
                100.0,
                3_000_000_100.0,
            ),
            (
                ValueType::I64,
                json!(-9_000_000_000i64),
                1_000.0,
                -8_999_999_000.0,
            ),
            (
                ValueType::U64,
                json!(10_000_000_000u64),
                500.0,
                10_000_000_500.0,
            ),
            (ValueType::F32, json!(100.5), -20.25, 80.25),
            (ValueType::F64, json!(1234.5678), 0.4322, 1235.0),
        ];
        for (vt, init_json, delta, expected) in cases {
            let v = vt.from_json_number(init_json).unwrap();
            let bytes = vt.encode(&v).unwrap();
            assert_eq!(bytes.len(), vt.byte_len());
            let decoded = vt.decode(&bytes).unwrap();
            assert!(decoded.approx_eq(&v, *vt));
            let next = vt.apply_delta(&decoded, *delta).unwrap();
            assert!(
                (next.as_f64() - expected).abs() < 1e-2,
                "type {:?} delta mismatch: got {}, expected {}",
                vt,
                next.as_f64(),
                expected
            );
        }

        // 无符号减到负数必须报错
        assert!(ValueType::U32
            .apply_delta(&NumericValue::UInt(10), -20.0)
            .is_err());
    }
}

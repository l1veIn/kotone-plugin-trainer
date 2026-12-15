//! Kotone 插件清单（标准 0.2）与工具/页面/卡片元数据及严格自检单测。

use serde_json::{json, Value};

pub const URI: &str = "kotone://manifest";
pub const MIME: &str = "application/json";
pub const APP_MIME: &str = "text/html;profile=mcp-app";
pub const HOME_URI: &str = "ui://trainer/home";
pub const TABLE_CARD_URI: &str = "ui://trainer/cards/table";
pub const WRITE_CARD_URI: &str = "ui://trainer/cards/write";
pub const SCAN_CARD_URI: &str = "ui://trainer/cards/scan";

pub const TOML: &str = include_str!("../plugin.toml");
pub const EN_MESSAGES: &str = include_str!("../messages/en.json");
const HOME_HTML_TEMPLATE: &str = include_str!("../app/home.html");
const TABLE_CARD_HTML_TEMPLATE: &str = include_str!("../app/cards/table.html");
const WRITE_CARD_HTML_TEMPLATE: &str = include_str!("../app/cards/write.html");
const SCAN_CARD_HTML_TEMPLATE: &str = include_str!("../app/cards/scan.html");

/// 解析 `plugin.toml` 为 JSON 清单。
pub fn manifest() -> Value {
    let table: toml::Value = toml::from_str(TOML).expect("plugin.toml 应当是合法 TOML");
    serde_json::to_value(&table).expect("plugin.toml 应当能转成 JSON")
}

/// `kotone://manifest` 资源的格式化 JSON 文本。
pub fn text() -> String {
    serde_json::to_string_pretty(&manifest()).expect("清单应当能序列化为 JSON")
}

/// 从 `plugin.toml` 生成 MCP `tools/list` 工具数组，附加聊天内嵌卡片 `_meta`。
pub fn tools_list() -> Vec<Value> {
    let m = manifest();
    let Some(tools) = m.get("tools").and_then(Value::as_array) else {
        return Vec::new();
    };
    tools
        .iter()
        .map(|t| {
            let name = t["name"].as_str().unwrap_or_default();
            let title = t["title"].as_str().unwrap_or(name);
            let description = t["description"].as_str().unwrap_or_default();
            let effect = t["effect"].as_str().unwrap_or("read");
            let read_only = effect == "read";
            let input_schema = t
                .get("input_schema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            let mut item = json!({
                "name": name,
                "title": title,
                "description": description,
                "inputSchema": input_schema,
                "annotations": {
                    "title": title,
                    "readOnlyHint": read_only,
                    "destructiveHint": false,
                    "idempotentHint": read_only,
                    "openWorldHint": false
                }
            });
            if let Some(card_uri) = t.get("result_card").and_then(Value::as_str) {
                item["_meta"] = json!({
                    "ui": { "resourceUri": card_uri },
                    "ui/resourceUri": card_uri
                });
            }
            item
        })
        .collect()
}

fn render_app_html(template: &str, version: &str) -> String {
    let escaped_en = EN_MESSAGES.trim().replace("</", "<\\/");
    template
        .replace("{{VERSION}}", version)
        .replace("{{EN_MESSAGES}}", &escaped_en)
}

pub fn home_html(version: &str) -> String {
    render_app_html(HOME_HTML_TEMPLATE, version)
}

pub fn table_card_html(version: &str) -> String {
    render_app_html(TABLE_CARD_HTML_TEMPLATE, version)
}

pub fn write_card_html(version: &str) -> String {
    render_app_html(WRITE_CARD_HTML_TEMPLATE, version)
}

pub fn scan_card_html(version: &str) -> String {
    render_app_html(SCAN_CARD_HTML_TEMPLATE, version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_name(id: &str, s: &str) -> bool {
        let Some((prefix, rest)) = s.split_once('.') else {
            return false;
        };
        prefix == id
            && !rest.is_empty()
            && rest.split('.').all(|seg| {
                let mut chars = seg.chars();
                chars.next().is_some_and(|c| c.is_ascii_lowercase())
                    && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            })
    }

    fn camel(s: &str) -> bool {
        s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && s.chars().all(|c| c.is_ascii_alphanumeric())
    }

    #[test]
    fn manifest_matches_kotone_standard_02() {
        let m = manifest();
        assert_eq!(m["manifest_version"], 2);
        assert_eq!(m["kotone"], ">=0.2");
        assert_eq!(m["bridge_api"], 1);
        assert_eq!(m["id"], "trainer");
        assert_eq!(m["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(m["activation"], "always");

        let id = m["id"].as_str().unwrap();
        let tools = m["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 8);

        let mut effect_map = std::collections::HashMap::new();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            assert!(full_name(id, name), "工具名不合规：{name}");
            let effect = tool["effect"].as_str().unwrap();
            effect_map.insert(name.to_string(), effect.to_string());
        }
        assert_eq!(effect_map["trainer.processes"], "read");
        assert_eq!(effect_map["trainer.list"], "read");
        assert_eq!(effect_map["trainer.read"], "read");
        assert_eq!(effect_map["trainer.scan"], "read");
        assert_eq!(effect_map["trainer.write"], "game");
        assert_eq!(effect_map["trainer.undo"], "game");
        assert_eq!(effect_map["trainer.freeze"], "game");
        assert_eq!(effect_map["trainer.entries"], "local");

        let events = m["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        for event in events {
            let name = event["name"].as_str().unwrap();
            assert!(full_name(id, name), "事件名不合规：{name}");
            let props = event["schema"]["properties"].as_object().unwrap();
            for (field, spec) in props {
                assert!(camel(field), "事件字段 {field} 不是 camelCase");
                assert!(
                    spec["description"].is_string(),
                    "事件字段 {field} 缺少 description"
                );
            }
        }

        let state_props = m["state"]["schema"]["properties"].as_object().unwrap();
        for key in [
            "attachedProcess",
            "entryCount",
            "frozenCount",
            "scanMatches",
            "undoCount",
        ] {
            assert!(state_props.contains_key(key), "缺少状态字段 {key}");
        }

        let cards = m["cards"].as_array().unwrap();
        assert_eq!(cards.len(), 3);
        for card in cards {
            assert!(
                card.get("page").is_none(),
                "第三方插件 [[cards]] 不应写 page 字段：{card}"
            );
        }
        assert_eq!(cards[0]["uri"], TABLE_CARD_URI);
        assert_eq!(cards[1]["uri"], WRITE_CARD_URI);
        assert_eq!(cards[2]["uri"], SCAN_CARD_URI);

        assert!(!m["notices"].as_array().unwrap().is_empty());
        assert!(!m["sources"].as_array().unwrap().is_empty());

        let mcp_tools = tools_list();
        let check_card = |tool_name: &str, expected_uri: &str| {
            let t = mcp_tools
                .iter()
                .find(|t| t["name"] == tool_name)
                .expect("tool missing");
            assert_eq!(t["_meta"]["ui"]["resourceUri"], expected_uri);
            assert_eq!(t["_meta"]["ui/resourceUri"], expected_uri);
        };
        check_card("trainer.list", TABLE_CARD_URI);
        check_card("trainer.write", WRITE_CARD_URI);
        check_card("trainer.undo", WRITE_CARD_URI);
        check_card("trainer.scan", SCAN_CARD_URI);
    }

    #[test]
    fn html_pages_embed_version_and_en_messages_without_remote_urls() {
        for (label, html, needle) in [
            ("home", home_html(env!("CARGO_PKG_VERSION")), "trainer.list"),
            (
                "table card",
                table_card_html(env!("CARGO_PKG_VERSION")),
                "ui/notifications/tool-result",
            ),
            (
                "write card",
                write_card_html(env!("CARGO_PKG_VERSION")),
                "trainer.undo",
            ),
            (
                "scan card",
                scan_card_html(env!("CARGO_PKG_VERSION")),
                "ui/notifications/tool-result",
            ),
        ] {
            assert!(html.contains(env!("CARGO_PKG_VERSION")), "{label} 缺少版本");
            assert!(!html.contains("{{VERSION}}"), "{label} 残留 VERSION 占位");
            assert!(
                !html.contains("{{EN_MESSAGES}}"),
                "{label} 残留 EN_MESSAGES 占位"
            );
            assert!(html.contains(needle), "{label} 缺少特征串 {needle}");
            for bad in ["http://", "https://", "src=\"//", "<link"] {
                assert!(!html.contains(bad), "{label} 里不应包含外链 {bad}");
            }
        }
    }

    #[test]
    fn no_banned_glossary_terms_in_user_facing_files() {
        let banned = [
            "授权",
            "密钥",
            "API Key",
            "API 密钥",
            "凭据",
            "脚本",
            "会话",
            "推送",
            "离线",
            "云端",
            "AI 助手",
            "TTS",
            "ASR",
            "快捷键",
        ];
        let files = [
            ("plugin.toml", TOML),
            ("messages/en.json", EN_MESSAGES),
            (
                "messages/zh-CN.json",
                include_str!("../messages/zh-CN.json"),
            ),
            (
                "skills/trainer/SKILL.md",
                include_str!("../skills/trainer/SKILL.md"),
            ),
            ("app/home.html", HOME_HTML_TEMPLATE),
            ("app/cards/table.html", TABLE_CARD_HTML_TEMPLATE),
            ("app/cards/write.html", WRITE_CARD_HTML_TEMPLATE),
            ("app/cards/scan.html", SCAN_CARD_HTML_TEMPLATE),
            ("README.md", include_str!("../README.md")),
        ];
        for (name, content) in files {
            for word in banned {
                assert!(!content.contains(word), "{name} 包含禁用术语：{word}");
            }
        }
    }
}

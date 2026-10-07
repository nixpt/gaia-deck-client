//! Canonical JSON, as GAIA.md section 13 and SECURITY.md define it: sorted keys, no whitespace,
//! integers only. For the ASCII documents gaia signs this coincides with RFC 8785 (JCS); we
//! implement the JCS rules (UTF-16 key order, JCS string escaping) so the two never diverge.

use anyhow::{bail, Result};
use serde_json::Value;

/// Serialize a JSON value canonically. Floats are refused: the family is integers only.
pub fn to_canonical(v: &Value) -> Result<String> {
    let mut out = String::new();
    write_value(v, &mut out)?;
    Ok(out)
}

/// Parse `text` and check it is byte-for-byte canonical. Duplicate keys, whitespace, unsorted
/// keys or floats all fail, because re-serializing would not reproduce `text`.
pub fn parse_canonical(text: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(text).map_err(|e| anyhow::anyhow!("not JSON: {e}"))?;
    let again = to_canonical(&v)?;
    if again != text {
        bail!("document is not in canonical form");
    }
    Ok(v)
}

fn write_value(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                bail!("non-integer number in a signed document");
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(&m[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_and_compacts() {
        let v = json!({"b": 1, "a": [true, null, "x"], "c": {"z": 0, "y": -3}});
        assert_eq!(to_canonical(&v).unwrap(), r#"{"a":[true,null,"x"],"b":1,"c":{"y":-3,"z":0}}"#);
    }

    #[test]
    fn rejects_floats_and_noncanonical_text() {
        assert!(to_canonical(&json!({"a": 1.5})).is_err());
        assert!(parse_canonical(r#"{"b":1,"a":2}"#).is_err());
        assert!(parse_canonical(r#"{"a": 2}"#).is_err());
        assert!(parse_canonical(r#"{"a":1,"a":1}"#).is_err());
        assert!(parse_canonical(r#"{"a":2}"#).is_ok());
    }

    #[test]
    fn jcs_escapes() {
        let v = json!({"s": "q\"\\\n\u{1}é/"});
        assert_eq!(to_canonical(&v).unwrap(), "{\"s\":\"q\\\"\\\\\\n\\u0001é/\"}");
    }

    #[test]
    fn utf16_key_order() {
        // U+E000 sorts before U+1F600 in UTF-16 (0xE000 < 0xD83D is false) -- JCS example
        let v = json!({"\u{1F600}": 1, "\u{E000}": 2});
        let s = to_canonical(&v).unwrap();
        assert!(s.find('\u{1F600}').unwrap() < s.find('\u{E000}').unwrap());
    }
}

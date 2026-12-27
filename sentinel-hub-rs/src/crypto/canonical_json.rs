use serde::Serialize;
use serde_json::{Number, Value};
use std::cmp::Ordering;

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Serializes any `Serialize` value into its deterministic RFC 8785 JCS canonical string.
pub fn canonicalize<T: Serialize>(value: &T) -> Result<String, String> {
    let v = serde_json::to_value(value).map_err(|e| format!("JSON serialize error: {e}"))?;
    canonicalize_value(&v)
}

pub fn canonicalize_utf8<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    Ok(canonicalize(value)?.into_bytes())
}

pub fn canonicalize_value(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 Section 3.2.3: sort object keys strictly by UTF-16 code units.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(LOWER_HEX[((b >> 4) & 0x0F) as usize] as char);
                out.push(LOWER_HEX[(b & 0x0F) as usize] as char);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn write_number(n: &Number, out: &mut String) -> Result<(), String> {
    if let Some(i) = n.as_i64() {
        out.push_str(&i.to_string());
        return Ok(());
    }
    if let Some(u) = n.as_u64() {
        out.push_str(&u.to_string());
        return Ok(());
    }
    if let Some(f) = n.as_f64() {
        format_ecma_double(f, out)?;
        return Ok(());
    }
    Err(format!("Unsupported JSON number: {n}"))
}

/// Formats an IEEE 754 binary64 `f64` according to ECMAScript `Number::toString`
/// as required by RFC 8785 Section 3.2.2.3.
pub fn format_ecma_double(mut d: f64, out: &mut String) -> Result<(), String> {
    if !d.is_finite() {
        return Err(format!("RFC 8785 forbids non-finite JSON numbers: {d}"));
    }
    if d == 0.0 {
        out.push('0');
        return Ok(());
    }
    if d < 0.0 {
        out.push('-');
        d = -d;
    }

    // ryu produces shortest round-trip IEEE 754 decimal representation with round-to-nearest-even.
    let mut buf = ryu::Buffer::new();
    let raw = buf.format_finite(d);

    let (mantissa, mut exp): (&str, i32) = match raw.find(['e', 'E']) {
        Some(pos) => {
            let e: i32 = raw[pos + 1..]
                .parse()
                .map_err(|err| format!("Failed parsing ryu exponent in {raw}: {err}"))?;
            (&raw[..pos], e)
        }
        None => (raw, 0),
    };

    let mut raw_digits = String::with_capacity(mantissa.len());
    let dot_pos = mantissa.find('.');
    if let Some(dp) = dot_pos {
        raw_digits.push_str(&mantissa[..dp]);
        raw_digits.push_str(&mantissa[dp + 1..]);
    } else {
        raw_digits.push_str(mantissa);
    }

    let first_non_zero = raw_digits
        .bytes()
        .position(|b| b != b'0')
        .unwrap_or(0);
    let last_non_zero = raw_digits
        .bytes()
        .rposition(|b| b != b'0')
        .unwrap_or(first_non_zero);

    if let Some(dp) = dot_pos {
        exp += (dp as i32) - 1 - (first_non_zero as i32);
    } else {
        exp += (raw_digits.len() as i32) - 1 - (first_non_zero as i32);
    }

    let digits = &raw_digits[first_non_zero..=last_non_zero];
    let k = digits.len() as i32;

    if (-6..=20).contains(&exp) {
        if exp >= k - 1 {
            out.push_str(digits);
            for _ in 0..(exp - (k - 1)) {
                out.push('0');
            }
        } else if exp >= 0 {
            let split = (exp + 1) as usize;
            out.push_str(&digits[..split]);
            out.push('.');
            out.push_str(&digits[split..]);
        } else {
            out.push_str("0.");
            for _ in 0..(-exp - 1) {
                out.push('0');
            }
            out.push_str(digits);
        }
    } else {
        let bytes = digits.as_bytes();
        out.push(bytes[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        }
        out.push_str(&exp.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc8785_numbers_and_utf16_sorting() {
        let mut s = String::new();
        format_ecma_double(-0.0, &mut s).unwrap();
        assert_eq!(s, "0");

        let check_num = |v: f64, expected: &str| {
            let mut buf = String::new();
            format_ecma_double(v, &mut buf).unwrap();
            assert_eq!(buf, expected, "for {v}");
        };
        check_num(1.0, "1");
        check_num(1e20, "100000000000000000000");
        check_num(1e21, "1e+21");
        check_num(1e-6, "0.000001");
        check_num(1e-7, "1e-7");
        check_num(0.00000123, "0.00000123");
        check_num(-42.5, "-42.5");

        // UTF-16 sorting: U+1F600 (surrogate 0xD83D 0xDE00) comes BEFORE U+E000 (0xE000) in UTF-16!
        let obj = json!({
            "\u{E000}": 1,
            "\u{1F600}": 2,
            "b": 3,
            "a": 4
        });
        let canon = canonicalize_value(&obj).unwrap();
        assert_eq!(canon, "{\"a\":4,\"b\":3,\"\u{1F600}\":2,\"\u{E000}\":1}");
    }
}

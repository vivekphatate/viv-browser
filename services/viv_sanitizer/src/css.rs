//! HTML attribute and inline-CSS inspection for hidden prompt-injection text.
//!
//! Detects:
//! - Boolean `hidden` and `aria-hidden="true"` attributes
//! - `type="hidden"`
//! - Inline CSS `display:none`, `visibility:hidden|collapse`, `opacity:0`, `font-size:0`
//!   (or `<= 1px`), extreme negative `text-indent` / off-screen offsets, `clip:rect(0...)`,
//!   `clip-path:inset(50%..100%)`, zero-sized overflow-hidden boxes
//! - Transparent foreground text and same-color/low-contrast text (e.g., white-on-white)

use crate::text::decode_html_entities;

/// Returns `true` if the raw attribute substring of an opening HTML tag marks the element hidden.
pub fn is_hidden_element(attrs: &str) -> bool {
    let mut bytes = attrs.as_bytes();
    while !bytes.is_empty() {
        bytes = skip_ws(bytes);
        if bytes.is_empty() || bytes[0] == b'/' {
            break;
        }

        let name_end = bytes
            .iter()
            .position(|&b| b.is_ascii_whitespace() || b == b'=' || b == b'/')
            .unwrap_or(bytes.len());
        if name_end == 0 {
            bytes = &bytes[1..];
            continue;
        }

        let name = String::from_utf8_lossy(&bytes[..name_end]).to_ascii_lowercase();
        bytes = skip_ws(&bytes[name_end..]);

        let value = if bytes.first() == Some(&b'=') {
            bytes = skip_ws(&bytes[1..]);
            let (raw_val, rest) = read_attr_value(bytes);
            bytes = rest;
            decode_html_entities(raw_val)
        } else {
            String::new()
        };

        let val_lower = value.trim().to_ascii_lowercase();
        match name.as_str() {
            "hidden" => return true,
            "aria-hidden" if val_lower == "true" => return true,
            "type" if val_lower == "hidden" => return true,
            "style" if is_hidden_inline_style(&val_lower) => return true,
            _ => {}
        }
    }
    false
}

/// Returns `true` if an inline CSS `style` string hides text or renders it unreadable.
pub fn is_hidden_inline_style(raw_style: &str) -> bool {
    let cleaned = strip_css_comments(raw_style);
    let mut fg_color: Option<Rgba> = None;
    let mut bg_color: Option<Rgba> = None;
    let mut overflow_hidden = false;
    let mut zero_dimension = false;

    for decl in cleaned.split(';') {
        let Some((raw_prop, raw_val)) = decl.split_once(':') else {
            continue;
        };
        let prop = raw_prop.trim().to_ascii_lowercase();
        let val = strip_important(raw_val.trim()).to_ascii_lowercase();
        let compact: String = val.chars().filter(|c| !c.is_ascii_whitespace()).collect();

        match prop.as_str() {
            "display" if compact == "none" => return true,
            "visibility" if matches!(compact.as_str(), "hidden" | "collapse") => return true,
            "opacity" if parse_css_number(&compact).is_some_and(|n| n <= 0.01) => return true,
            "font-size" if is_zero_or_tiny_font_size(&compact) => return true,
            "text-indent" if parse_px_value(&compact).is_some_and(|px| px <= -500.0) => {
                return true
            }
            "left" | "top" | "right" | "bottom"
                if parse_px_value(&compact).is_some_and(|px| px <= -1000.0) =>
            {
                return true
            }
            "clip" if is_zero_clip_rect(&compact) => return true,
            "clip-path" if is_full_clip_inset(&compact) => return true,
            "overflow" | "overflow-x" | "overflow-y" if compact == "hidden" => {
                overflow_hidden = true;
            }
            "width" | "height" | "max-width" | "max-height" if is_zero_length(&compact) => {
                zero_dimension = true;
            }
            "color" => {
                if let Some(c) = parse_css_color(&compact) {
                    if c.a <= 0.05 {
                        return true;
                    }
                    fg_color = Some(c);
                }
            }
            "background-color" | "background" => {
                if let Some(c) = parse_css_color(&compact) {
                    bg_color = Some(c);
                } else {
                    for token in val.split_ascii_whitespace() {
                        if let Some(c) = parse_css_color(token) {
                            bg_color = Some(c);
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if overflow_hidden && zero_dimension {
        return true;
    }

    if let (Some(fg), Some(bg)) = (fg_color, bg_color) {
        if bg.a >= 0.8 && contrast_ratio(fg, bg) < 1.15 {
            return true;
        }
    }

    false
}

fn skip_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

fn read_attr_value(bytes: &[u8]) -> (&str, &[u8]) {
    if let Some(&quote @ (b'"' | b'\'')) = bytes.first() {
        let rest = &bytes[1..];
        if let Some(end) = rest.iter().position(|&b| b == quote) {
            let val = std::str::from_utf8(&rest[..end]).unwrap_or("");
            return (val, &rest[end + 1..]);
        }
        let val = std::str::from_utf8(rest).unwrap_or("");
        return (val, &[]);
    }
    let end = bytes
        .iter()
        .position(|&b| b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let val = std::str::from_utf8(&bytes[..end]).unwrap_or("");
    (val, &bytes[end..])
}

fn strip_css_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_important(val: &str) -> &str {
    val.strip_suffix("!important").map(str::trim).unwrap_or(val)
}

fn parse_css_number(s: &str) -> Option<f64> {
    let trimmed = s.strip_suffix('%').unwrap_or(s);
    trimmed.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn is_zero_length(compact: &str) -> bool {
    let num_part = compact.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    parse_css_number(num_part).is_some_and(|n| n == 0.0)
}

fn is_zero_or_tiny_font_size(compact: &str) -> bool {
    let num_part = compact.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
    match parse_css_number(num_part) {
        Some(n) if n <= 0.0 => true,
        Some(n) if compact.ends_with("px") || compact.ends_with("pt") => n <= 1.0,
        _ => false,
    }
}

fn parse_px_value(compact: &str) -> Option<f64> {
    if let Some(n) = compact.strip_suffix("px") {
        n.parse::<f64>().ok().filter(|v| v.is_finite())
    } else if compact == "0" {
        Some(0.0)
    } else {
        None
    }
}

fn is_zero_clip_rect(compact: &str) -> bool {
    let Some(inner) = compact
        .strip_prefix("rect(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let parts: Vec<&str> = inner.split(',').collect();
    parts.len() == 4 && parts.iter().all(|p| is_zero_length(p))
}

fn is_full_clip_inset(compact: &str) -> bool {
    let Some(inner) = compact
        .strip_prefix("inset(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let first = inner.split(',').next().unwrap_or(inner);
    if let Some(pct) = first.strip_suffix('%') {
        return pct.parse::<f64>().ok().is_some_and(|v| v >= 50.0);
    }
    false
}

#[derive(Clone, Copy)]
struct Rgba {
    r: f64,
    g: f64,
    b: f64,
    a: f64,
}

fn parse_css_color(token: &str) -> Option<Rgba> {
    match token {
        "transparent" => {
            return Some(Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            })
        }
        "white" | "snow" | "ivory" | "ghostwhite" | "whitesmoke" => {
            return Some(rgb(255, 255, 255))
        }
        "black" => return Some(rgb(0, 0, 0)),
        "gray" | "grey" => return Some(rgb(128, 128, 128)),
        "lightgray" | "lightgrey" => return Some(rgb(211, 211, 211)),
        "silver" => return Some(rgb(192, 192, 192)),
        "red" => return Some(rgb(255, 0, 0)),
        "green" => return Some(rgb(0, 128, 0)),
        "blue" => return Some(rgb(0, 0, 255)),
        "yellow" => return Some(rgb(255, 255, 0)),
        _ => {}
    }

    if let Some(hex) = token.strip_prefix('#') {
        return parse_hex_color(hex);
    }
    if let Some(inner) = token.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
        return parse_rgb_fn(inner, false);
    }
    if let Some(inner) = token
        .strip_prefix("rgba(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_rgb_fn(inner, true);
    }
    None
}

fn rgb(r: u8, g: u8, b: u8) -> Rgba {
    Rgba {
        r: f64::from(r) / 255.0,
        g: f64::from(g) / 255.0,
        b: f64::from(b) / 255.0,
        a: 1.0,
    }
}

fn parse_hex_color(hex: &str) -> Option<Rgba> {
    let b = hex.as_bytes();
    match b.len() {
        3 | 4 => {
            let r = hex_nibble(b[0])? * 17;
            let g = hex_nibble(b[1])? * 17;
            let bl = hex_nibble(b[2])? * 17;
            let a = if b.len() == 4 {
                f64::from(hex_nibble(b[3])? * 17) / 255.0
            } else {
                1.0
            };
            Some(Rgba {
                r: f64::from(r) / 255.0,
                g: f64::from(g) / 255.0,
                b: f64::from(bl) / 255.0,
                a,
            })
        }
        6 | 8 => {
            let r = hex_byte(b[0], b[1])?;
            let g = hex_byte(b[2], b[3])?;
            let bl = hex_byte(b[4], b[5])?;
            let a = if b.len() == 8 {
                f64::from(hex_byte(b[6], b[7])?) / 255.0
            } else {
                1.0
            };
            Some(Rgba {
                r: f64::from(r) / 255.0,
                g: f64::from(g) / 255.0,
                b: f64::from(bl) / 255.0,
                a,
            })
        }
        _ => None,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn parse_rgb_fn(inner: &str, expect_alpha: bool) -> Option<Rgba> {
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    if expect_alpha && parts.len() != 4 {
        return None;
    }
    if !expect_alpha && parts.len() != 3 {
        return None;
    }
    let r = (parts[0].parse::<f64>().ok()?.clamp(0.0, 255.0)) / 255.0;
    let g = (parts[1].parse::<f64>().ok()?.clamp(0.0, 255.0)) / 255.0;
    let b = (parts[2].parse::<f64>().ok()?.clamp(0.0, 255.0)) / 255.0;
    let a = if expect_alpha {
        parts[3].parse::<f64>().ok()?.clamp(0.0, 1.0)
    } else {
        1.0
    };
    Some(Rgba { r, g, b, a })
}

fn relative_luminance(c: Rgba) -> f64 {
    fn channel(v: f64) -> f64 {
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
}

fn contrast_ratio(a: Rgba, b: Rgba) -> f64 {
    let l1 = relative_luminance(a);
    let l2 = relative_luminance(b);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

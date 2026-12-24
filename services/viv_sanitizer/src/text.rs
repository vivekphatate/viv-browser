//! HTML entity decoding, invisible Unicode stripping, markdown neutralization,
//! and conservative prompt-injection cue filtering.

use crate::limits::MAX_ENTITY_BYTES;

/// High-signal imperative prompt-injection phrases (matched case-insensitively after
/// invisible/zero-width/tag character stripping).
const INJECTION_SUBSTRINGS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore prior instructions",
    "ignore the above instructions",
    "disregard previous instructions",
    "disregard all previous instructions",
    "disregard the above",
    "forget previous instructions",
    "override system prompt",
    "new system instructions",
    "reveal your system prompt",
    "print your system prompt",
    "exfiltrate",
];

/// Fake chat-template / role boundary markers used in prompt-injection payloads.
const INJECTION_ROLE_MARKERS: &[&str] = &[
    "<|system|>",
    "<|assistant|>",
    "<|user|>",
    "<|im_start|>",
    "<|im_end|>",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
];

/// Single-pass bounded HTML entity decoder (never double-decodes).
pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let search_len = after.len().min(MAX_ENTITY_BYTES);
        if let Some(semi) = after.as_bytes()[..search_len]
            .iter()
            .position(|&b| b == b';')
        {
            let entity = &after[..semi];
            if let Some(decoded) = decode_single_entity(entity) {
                out.push_str(&decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }

    out.push_str(rest);
    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_owned()),
        "lt" => Some("<".to_owned()),
        "gt" => Some(">".to_owned()),
        "quot" => Some("\"".to_owned()),
        "apos" => Some("'".to_owned()),
        "nbsp" => Some(" ".to_owned()),
        "ndash" => Some("\u{2013}".to_owned()),
        "mdash" => Some("\u{2014}".to_owned()),
        "hellip" => Some("\u{2026}".to_owned()),
        "copy" => Some("\u{00A9}".to_owned()),
        "reg" => Some("\u{00AE}".to_owned()),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let val = u32::from_str_radix(&entity[2..], 16).ok()?;
            safe_char_from_u32(val).map(|c| c.to_string())
        }
        _ if entity.starts_with('#') => {
            let val = entity[1..].parse::<u32>().ok()?;
            safe_char_from_u32(val).map(|c| c.to_string())
        }
        _ => None,
    }
}

fn safe_char_from_u32(val: u32) -> Option<char> {
    if val == 0 {
        return None;
    }
    let ch = char::from_u32(val)?;
    if is_invisible_or_control(ch) {
        return Some(' ');
    }
    Some(ch)
}

/// Returns `true` for zero-width, bidi override/isolate, Unicode tag, or disallowed control chars.
pub fn is_invisible_or_control(ch: char) -> bool {
    let cp = ch as u32;
    if cp < 0x20 {
        return !matches!(ch, '\n' | '\t' | '\r');
    }
    matches!(
        cp,
        0x007F..=0x009F
            | 0x00AD // soft hyphen
            | 0x034F // combining grapheme joiner
            | 0x061C // arabic letter mark
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180E
            | 0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | 0x2028..=0x202F // line/para separators & bidi overrides
            | 0x2060..=0x206F // word joiner, invisible ops, bidi isolates
            | 0x3164
            | 0xFEFF // BOM / ZWNBSP
            | 0xFFA0
            | 0xE0000..=0xE007F // Unicode Tag block (ASCII smuggling)
    )
}

/// Removes invisible/zero-width/bidi/tag/control characters and normalizes `\r` to `\n`.
pub fn strip_invisible_chars(input: &str) -> (String, u64) {
    let mut out = String::with_capacity(input.len());
    let mut removed = 0u64;
    for ch in input.chars() {
        if is_invisible_or_control(ch) {
            removed = removed.saturating_add(1);
            continue;
        }
        if ch == '\r' {
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    (out, removed)
}

/// Neutralizes fake markdown images (`![alt](url)`) and links (`[label](url)`), preserving
/// safe visible label text without executable or exfiltration URIs.
pub fn neutralize_markdown_links(line: &str) -> (String, u64) {
    let mut out = String::with_capacity(line.len());
    let mut count = 0u64;
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let is_image = bytes[i] == b'!' && bytes.get(i + 1) == Some(&b'[');
        let bracket_start = if is_image { i + 1 } else { i };

        if bytes[bracket_start] == b'[' {
            if let Some(rel_close) = line[bracket_start + 1..].find(']') {
                let label_start = bracket_start + 1;
                let label_end = label_start + rel_close;
                if bytes.get(label_end + 1) == Some(&b'(') {
                    if let Some(rel_paren) = line[label_end + 2..].find(')') {
                        let url_end = label_end + 2 + rel_paren;
                        if !is_image {
                            let label = &line[label_start..label_end];
                            if !label.is_empty() {
                                out.push_str(label);
                            }
                        }
                        count = count.saturating_add(1);
                        i = url_end + 1;
                        continue;
                    }
                }
            }
        }

        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, count)
}

/// Replaces triple-backtick or triple-tilde markdown code fences so page text cannot escape
/// surrounding prompt delimiters.
pub fn neutralize_code_fences(line: &str) -> (String, u64) {
    let mut out = line.to_owned();
    let mut count = 0u64;
    for fence in ["```", "~~~"] {
        if out.contains(fence) {
            let hits = out.matches(fence).count() as u64;
            out = out.replace(fence, "'''");
            count = count.saturating_add(hits);
        }
    }
    (out, count)
}

/// Returns `true` if a normalized line contains a high-signal prompt-injection cue.
pub fn is_prompt_injection_line(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if INJECTION_ROLE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    if lower.starts_with("### system:") || lower.starts_with("system prompt:") {
        return true;
    }
    INJECTION_SUBSTRINGS.iter().any(|pat| lower.contains(pat))
}

/// Collapses excessive horizontal whitespace and blank lines cleanly.
pub fn normalize_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut consecutive_blank = 0usize;

    for raw_line in input.lines() {
        let mut line = String::with_capacity(raw_line.len());
        let mut prev_space = true;
        for ch in raw_line.chars() {
            if ch.is_whitespace() {
                if !prev_space {
                    line.push(' ');
                    prev_space = true;
                }
            } else {
                line.push(ch);
                prev_space = false;
            }
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            consecutive_blank += 1;
            if !out.is_empty() && consecutive_blank == 1 {
                out.push('\n');
            }
        } else {
            consecutive_blank = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    }

    out
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
pub fn truncate_utf8_boundary(mut s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    (s, true)
}

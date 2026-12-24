//! Non-recursive, bounded pure-Rust HTML/DOM-to-plain-text stripper.
//!
//! Uses an explicit bounded state stack (never recursion), making it immune to
//! stack-overflow attacks from deeply nested adversarial markup.

use crate::css::is_hidden_element;
use crate::limits::{SanitizeOptions, MAX_DOM_DEPTH, MAX_TAG_BYTES};
use crate::text::{
    decode_html_entities, is_prompt_injection_line, neutralize_code_fences,
    neutralize_markdown_links, normalize_whitespace, strip_invisible_chars, truncate_utf8_boundary,
};
use crate::types::{SanitizationReport, SanitizedOutput};
use viv_common_rs::{ErrorCode, VivError, VivResult};

/// Non-content or executable elements whose entire subtree is discarded.
fn is_drop_subtree_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "noscript"
            | "template"
            | "iframe"
            | "frame"
            | "frameset"
            | "object"
            | "embed"
            | "applet"
            | "svg"
            | "math"
            | "head"
            | "title"
            | "meta"
            | "link"
            | "form"
            | "input"
            | "button"
            | "select"
            | "textarea"
            | "canvas"
            | "audio"
            | "video"
            | "noembed"
            | "noframes"
    )
}

/// Tags whose bodies are parsed as raw text until a matching closing tag.
fn is_raw_text_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "textarea" | "title" | "noscript" | "noembed" | "noframes"
    )
}

/// HTML void elements that never have a closing tag.
fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

/// Block-level tags that introduce a newline break in extracted plain text.
fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "br"
            | "dd"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "li"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "tr"
            | "ul"
    )
}

struct StackFrame {
    tag: String,
    hidden: bool,
    dropped_subtree: bool,
}

/// Sanitizes untrusted HTML/DOM text into bounded plain text suitable for `viv_ai`.
pub fn sanitize_html(raw_html: &str, options: &SanitizeOptions) -> VivResult<SanitizedOutput> {
    options.validate()?;

    if raw_html.len() > options.max_raw_bytes {
        return Err(VivError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "raw HTML input ({} bytes) exceeds limit of {} bytes",
                raw_html.len(),
                options.max_raw_bytes
            ),
        )
        .with_field("raw_html"));
    }

    let mut report = SanitizationReport {
        raw_bytes: raw_html.len(),
        ..Default::default()
    };

    let mut extracted = String::with_capacity(raw_html.len().min(options.max_output_bytes));
    let mut stack: Vec<StackFrame> = Vec::new();
    let mut hidden_depth = 0usize;
    let mut drop_depth = 0usize;
    let mut raw_text_end_tag: Option<String> = None;

    let bytes = raw_html.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Inside raw-text non-content element (e.g., <script>, <style>): skip until closing tag.
        if let Some(ref end_tag) = raw_text_end_tag {
            if let Some(rel) = find_closing_tag(&raw_html[pos..], end_tag) {
                pos += rel.end_offset;
                pop_matching(&mut stack, end_tag, &mut hidden_depth, &mut drop_depth);
                raw_text_end_tag = None;
                continue;
            }
            // Fail-closed: unclosed <script>/<style> discards everything to EOF.
            break;
        }

        if bytes[pos] == b'<' {
            let remaining = &raw_html[pos..];

            // HTML comment <!-- ... -->
            if let Some(after_open) = remaining.strip_prefix("<!--") {
                report.stripped_comments = report.stripped_comments.saturating_add(1);
                if let Some(end) = after_open.find("-->") {
                    pos += 4 + end + 3;
                    continue;
                }
                // Fail-closed: unclosed comment discards to EOF.
                break;
            }

            // Declaration <!...> or processing instruction <?...>
            if remaining.starts_with("<!") || remaining.starts_with("<?") {
                if let Some(end) = find_bounded_tag_end(remaining) {
                    pos += end + 1;
                    continue;
                }
                break;
            }

            // Regular opening or closing tag.
            if let Some(tag_end) = find_bounded_tag_end(remaining) {
                let inner = &remaining[1..tag_end];
                pos += tag_end + 1;

                if let Some(close_name) = inner.strip_prefix('/') {
                    let tag = parse_tag_name(close_name.trim_start());
                    if !tag.is_empty() {
                        if is_block_tag(&tag) && hidden_depth == 0 && drop_depth == 0 {
                            extracted.push('\n');
                        }
                        pop_matching(&mut stack, &tag, &mut hidden_depth, &mut drop_depth);
                    }
                    continue;
                }

                let (tag, attrs, self_closing) = parse_open_tag(inner);
                if tag.is_empty() {
                    continue;
                }

                let drop_subtree = is_drop_subtree_tag(&tag);
                let hidden = !drop_subtree && is_hidden_element(attrs);

                if drop_subtree {
                    report.stripped_non_content_blocks =
                        report.stripped_non_content_blocks.saturating_add(1);
                } else if hidden {
                    report.stripped_hidden_elements =
                        report.stripped_hidden_elements.saturating_add(1);
                }

                if is_block_tag(&tag) && hidden_depth == 0 && drop_depth == 0 && !hidden {
                    extracted.push('\n');
                }

                if is_void_tag(&tag) || self_closing {
                    continue;
                }

                if is_raw_text_tag(&tag) {
                    if stack.len() < MAX_DOM_DEPTH {
                        if hidden {
                            hidden_depth += 1;
                        }
                        if drop_subtree {
                            drop_depth += 1;
                        }
                        stack.push(StackFrame {
                            tag: tag.clone(),
                            hidden,
                            dropped_subtree: drop_subtree,
                        });
                    } else {
                        report.nesting_depth_clamped =
                            report.nesting_depth_clamped.saturating_add(1);
                    }
                    raw_text_end_tag = Some(tag);
                    continue;
                }

                if stack.len() < MAX_DOM_DEPTH {
                    if hidden {
                        hidden_depth += 1;
                    }
                    if drop_subtree {
                        drop_depth += 1;
                    }
                    stack.push(StackFrame {
                        tag,
                        hidden,
                        dropped_subtree: drop_subtree,
                    });
                } else {
                    report.nesting_depth_clamped = report.nesting_depth_clamped.saturating_add(1);
                }
                continue;
            }

            // Unclosed or oversized `<` sequence: drop the `<` safely without backtracking.
            pos += 1;
            continue;
        }

        // Plain text run up to the next `<`.
        let next_lt = raw_html[pos..].find('<').unwrap_or(raw_html.len() - pos);
        if hidden_depth == 0 && drop_depth == 0 {
            extracted.push_str(&raw_html[pos..pos + next_lt]);
        }
        pos += next_lt;
    }

    // Post-process extracted text: entity decode -> strip invisible chars -> line-level defenses.
    let decoded = decode_html_entities(&extracted);
    let (visible, removed_chars) = strip_invisible_chars(&decoded);
    report.stripped_invisible_chars = removed_chars;

    let mut filtered_lines = String::with_capacity(visible.len());
    for raw_line in visible.lines() {
        let mut line = raw_line.to_owned();
        if options.neutralize_markdown_links {
            let (neutral, hits) = neutralize_markdown_links(&line);
            line = neutral;
            report.neutralized_markdown_constructs =
                report.neutralized_markdown_constructs.saturating_add(hits);
        }
        if options.neutralize_code_fences {
            let (neutral, hits) = neutralize_code_fences(&line);
            line = neutral;
            report.neutralized_markdown_constructs =
                report.neutralized_markdown_constructs.saturating_add(hits);
        }
        if options.strip_prompt_injection_cues && is_prompt_injection_line(&line) {
            report.stripped_prompt_injection_cues =
                report.stripped_prompt_injection_cues.saturating_add(1);
            continue;
        }
        filtered_lines.push_str(&line);
        filtered_lines.push('\n');
    }

    let normalized = normalize_whitespace(&filtered_lines);
    let (bounded, truncated) = truncate_utf8_boundary(normalized, options.max_output_bytes);
    report.output_bytes = bounded.len();
    report.truncated = truncated;

    Ok(SanitizedOutput {
        text: bounded,
        report,
    })
}

fn find_bounded_tag_end(remaining: &str) -> Option<usize> {
    let limit = remaining.len().min(MAX_TAG_BYTES);
    let mut quote: Option<u8> = None;
    for (idx, &b) in remaining.as_bytes()[..limit].iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn parse_tag_name(raw: &str) -> String {
    let end = raw
        .bytes()
        .position(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
        .unwrap_or(raw.len());
    raw[..end].to_ascii_lowercase()
}

fn parse_open_tag(inner: &str) -> (String, &str, bool) {
    let trimmed = inner.trim_start();
    let name_end = trimmed
        .bytes()
        .position(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
        .unwrap_or(trimmed.len());
    let tag = trimmed[..name_end].to_ascii_lowercase();
    let rest = &trimmed[name_end..];
    let trimmed_end = rest.trim_end();
    if let Some(without_slash) = trimmed_end.strip_suffix('/') {
        (tag, without_slash, true)
    } else {
        (tag, rest, false)
    }
}

struct ClosingTagMatch {
    end_offset: usize,
}

fn find_closing_tag(haystack: &str, tag_name: &str) -> Option<ClosingTagMatch> {
    let bytes = haystack.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = haystack[i..].find("</") {
        let start = i + rel;
        let after = &haystack[start + 2..];
        let trimmed = after.trim_start();
        let ws_len = after.len() - trimmed.len();
        let parsed = parse_tag_name(trimmed);
        if parsed == tag_name {
            let after_name = &trimmed[parsed.len()..];
            if let Some(gt) = after_name.find('>') {
                if after_name[..gt].bytes().all(|b| b.is_ascii_whitespace()) {
                    return Some(ClosingTagMatch {
                        end_offset: start + 2 + ws_len + parsed.len() + gt + 1,
                    });
                }
            }
        }
        i = start + 2;
        if i >= bytes.len() {
            break;
        }
    }
    None
}

fn pop_matching(
    stack: &mut Vec<StackFrame>,
    tag: &str,
    hidden_depth: &mut usize,
    drop_depth: &mut usize,
) {
    if let Some(pos) = stack.iter().rposition(|frame| frame.tag == tag) {
        let drained = stack.drain(pos..);
        for frame in drained {
            if frame.hidden {
                *hidden_depth = hidden_depth.saturating_sub(1);
            }
            if frame.dropped_subtree {
                *drop_depth = drop_depth.saturating_sub(1);
            }
        }
    }
}

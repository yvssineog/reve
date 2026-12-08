//! Zero-dependency parser converting Ghidra C++ `EmitMarkup` `<clang_document>` XML +
//! `PcodeOp::getTime() -> Address` map directly into `reve_model::Decompilation`.

use std::collections::{BTreeSet, HashMap};

use reve_model::{Address, Decompilation, DecompilationStatus, Line, Token, TokenKind};

/// Parse Ghidra `EmitMarkup` XML (`<clang_document>...</clang_document>`) together with its
/// `opref -> instruction address` map into a `reve_model::Decompilation`.
pub fn parse_clang_markup(xml: &str, op_addrs: &HashMap<u32, u64>) -> Decompilation {
    let mut lines: Vec<LineBuilder> = Vec::new();
    let mut current: Option<LineBuilder> = None;
    let mut signature_parts = String::new();
    let mut in_funcproto = false;
    let mut in_function = false;
    let mut in_token = false;
    let mut stmt_addr_stack: Vec<Option<Address>> = Vec::new();
    let mut current_color = TokenKind::Plain;
    let mut current_addr: Option<Address> = None;

    let bytes = xml.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            let Some(rel_end) = xml[pos..].find('>') else {
                break;
            };
            let tag_raw = &xml[pos + 1..pos + rel_end];
            pos += rel_end + 1;

            let trimmed = tag_raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('?') || trimmed.starts_with('!') {
                continue;
            }
            if let Some(close_name) = trimmed.strip_prefix('/') {
                let name = close_name.trim();
                match name {
                    "function" => in_function = false,
                    "funcproto" => in_funcproto = false,
                    "statement" => {
                        stmt_addr_stack.pop();
                    }
                    "variable" | "op" | "funcname" | "type" | "field" | "bitfield" | "comment"
                    | "label" | "syntax" => {
                        in_token = false;
                        current_color = TokenKind::Plain;
                        current_addr = None;
                    }
                    _ => {}
                }
                continue;
            }

            let self_closing = trimmed.ends_with('/');
            let inner = if self_closing {
                trimmed[..trimmed.len() - 1].trim_end()
            } else {
                trimmed
            };
            let (tag_name, attrs_str) = match inner.find(|c: char| c.is_ascii_whitespace()) {
                Some(i) => (&inner[..i], &inner[i..]),
                None => (inner, ""),
            };

            match tag_name {
                "function" => {
                    in_function = true;
                }
                "funcproto" => {
                    in_funcproto = true;
                }
                "break" => {
                    if let Some(prev) = current.take() {
                        lines.push(prev);
                    }
                    let indent = find_attr(attrs_str, "indent")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut lb = LineBuilder::default();
                    if indent > 0 {
                        lb.push_token(" ".repeat(indent), TokenKind::Plain, None);
                    }
                    current = Some(lb);
                    if in_funcproto
                        && !signature_parts.is_empty()
                        && !signature_parts.ends_with(' ')
                    {
                        signature_parts.push(' ');
                    }
                }
                "statement" => {
                    let addr = find_attr(attrs_str, "opref")
                        .and_then(parse_u32_auto)
                        .and_then(|t| op_addrs.get(&t).copied())
                        .map(Address);
                    if !self_closing {
                        stmt_addr_stack.push(addr);
                    }
                }
                "variable" | "op" | "funcname" | "type" | "field" | "bitfield" | "comment"
                | "label" | "syntax" => {
                    let color = find_attr(attrs_str, "color")
                        .and_then(|v| v.parse::<u32>().ok())
                        .map(color_to_token_kind)
                        .unwrap_or(TokenKind::Plain);
                    let addr = find_attr(attrs_str, "opref")
                        .and_then(parse_u32_auto)
                        .and_then(|t| op_addrs.get(&t).copied())
                        .map(Address)
                        .or_else(|| {
                            find_attr(attrs_str, "off")
                                .and_then(parse_u64_auto)
                                .map(Address)
                        });
                    if !self_closing {
                        in_token = true;
                        current_color = color;
                        current_addr = addr;
                    }
                }
                _ => {}
            }
        } else {
            let next_lt = xml[pos..]
                .find('<')
                .map(|rel| pos + rel)
                .unwrap_or(bytes.len());
            let raw_text = &xml[pos..next_lt];
            pos = next_lt;
            if raw_text.is_empty() || !in_function || !in_token {
                continue;
            }
            let text = unescape_xml(raw_text);
            if text.is_empty() {
                continue;
            }
            if in_funcproto {
                signature_parts.push_str(&text);
            }
            let effective_addr =
                current_addr.or_else(|| stmt_addr_stack.iter().rev().find_map(|entry| *entry));
            let lb = current.get_or_insert_with(LineBuilder::default);
            lb.push_token(text, current_color, effective_addr);
        }
    }

    if let Some(last) = current.take() {
        lines.push(last);
    }

    // Drop a leading blank line if `EmitMarkup` emitted `<break indent="0"/>` before the prototype.
    if lines
        .first()
        .is_some_and(|l| l.tokens.is_empty() && l.addresses.is_empty())
    {
        lines.remove(0);
    }

    let model_lines: Vec<Line> = lines.into_iter().map(LineBuilder::finish).collect();
    let mut c_code = String::new();
    for (idx, line) in model_lines.iter().enumerate() {
        if idx > 0 {
            c_code.push('\n');
        }
        for tok in &line.tokens {
            c_code.push_str(&tok.text);
        }
    }
    let signature = collapse_spaces(signature_parts.trim());

    Decompilation {
        status: DecompilationStatus::Succeeded,
        signature,
        c_code,
        error_message: None,
        lines: model_lines,
    }
}

#[derive(Default)]
struct LineBuilder {
    tokens: Vec<Token>,
    addresses: BTreeSet<Address>,
}

impl LineBuilder {
    fn push_token(&mut self, text: String, kind: TokenKind, addr: Option<Address>) {
        if !text.is_empty() {
            self.tokens.push(Token { text, kind });
        }
        if let Some(a) = addr {
            self.addresses.insert(a);
        }
    }

    fn finish(self) -> Line {
        Line {
            tokens: self.tokens,
            addresses: self.addresses.into_iter().collect(),
        }
    }
}

/// Map `ghidra::Emit::syntax_highlight` integer values directly to `reve_model::TokenKind`.
fn color_to_token_kind(color: u32) -> TokenKind {
    match color {
        0 => TokenKind::Keyword,
        1 => TokenKind::Comment,
        2 => TokenKind::Type,
        3 => TokenKind::Function,
        4 => TokenKind::Variable,
        5 => TokenKind::Constant,
        6 => TokenKind::Parameter,
        7 => TokenKind::Global,
        9 => TokenKind::Error,
        10 => TokenKind::Special,
        _ => TokenKind::Plain,
    }
}

fn find_attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = &attrs[val_start..i];
        if i < bytes.len() {
            i += 1;
        }
        if name == key {
            return Some(val);
        }
    }
    None
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        if let Some(semi) = rest.find(';') {
            let entity = &rest[..semi];
            rest = &rest[semi + 1..];
            match entity {
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "amp" => out.push('&'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&entity[2..], 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                _ if entity.starts_with('#') => {
                    if let Ok(code) = entity[1..].parse::<u32>()
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                other => {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
        } else {
            out.push('&');
            break;
        }
    }
    out.push_str(rest);
    out
}

fn collapse_spaces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clang_markup_tokens_signature_and_line_addresses() {
        let xml = r#"<clang_document><function><break indent="0"/><funcproto><type color="2">int</type><syntax> </syntax><funcname color="3">main</funcname><syntax>(</syntax><type color="2">int</type><syntax> </syntax><variable color="6">argc</variable><syntax>)</syntax></funcproto><break indent="0"/><syntax>{</syntax><break indent="2"/><statement opref="0x10"><op color="0" opref="0x10">return</op><syntax> </syntax><variable color="6" opref="0x10">argc</variable><syntax> </syntax><op opref="0x11">&lt;&lt;</op><syntax> </syntax><variable color="5">1</variable><syntax>;</syntax></statement><break indent="0"/><syntax>}</syntax></function></clang_document>"#;
        let ops = HashMap::from([(0x10u32, 0x401004u64), (0x11u32, 0x401008u64)]);
        let decomp = parse_clang_markup(xml, &ops);

        assert_eq!(decomp.status, DecompilationStatus::Succeeded);
        assert_eq!(decomp.signature, "int main(int argc)");
        assert_eq!(
            decomp.c_code,
            "int main(int argc)\n{\n  return argc << 1;\n}"
        );
        assert_eq!(decomp.lines.len(), 4);
        assert_eq!(decomp.lines[0].tokens[0].kind, TokenKind::Type);
        assert_eq!(decomp.lines[0].tokens[2].kind, TokenKind::Function);
        assert_eq!(
            decomp.lines[2].addresses,
            vec![Address(0x401004), Address(0x401008)]
        );
    }
}

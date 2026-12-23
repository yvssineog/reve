use std::collections::{BTreeSet, HashMap};

use reve_model::{Address, Decompilation, Line, Token, TokenKind};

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

pub(crate) struct MarkupParser<'a> {
    op_addrs: &'a HashMap<u32, u64>,
    lines: Vec<LineBuilder>,
    current: Option<LineBuilder>,
    signature_parts: String,
    in_funcproto: bool,
    in_function: bool,
    in_token: bool,
    stmt_addr_stack: Vec<Option<Address>>,
    current_color: TokenKind,
    current_addr: Option<Address>,
}

impl<'a> MarkupParser<'a> {
    pub(crate) fn parse(xml: &str, op_addrs: &'a HashMap<u32, u64>) -> Decompilation {
        let mut parser = Self {
            op_addrs,
            lines: Vec::new(),
            current: None,
            signature_parts: String::new(),
            in_funcproto: false,
            in_function: false,
            in_token: false,
            stmt_addr_stack: Vec::new(),
            current_color: TokenKind::Plain,
            current_addr: None,
        };
        parser.scan(xml);
        parser.finish()
    }

    fn scan(&mut self, xml: &str) {
        let bytes = xml.as_bytes();
        let mut pos = 0usize;

        while pos < bytes.len() {
            if bytes[pos] == b'<' {
                let Some(rel_end) = xml[pos..].find('>') else {
                    break;
                };
                let tag_raw = &xml[pos + 1..pos + rel_end];
                pos += rel_end + 1;
                self.handle_tag(tag_raw.trim());
            } else {
                let next_lt = xml[pos..]
                    .find('<')
                    .map(|rel| pos + rel)
                    .unwrap_or(bytes.len());
                self.handle_text(&xml[pos..next_lt]);
                pos = next_lt;
            }
        }
    }

    fn handle_tag(&mut self, trimmed: &str) {
        if trimmed.is_empty() || trimmed.starts_with('?') || trimmed.starts_with('!') {
            return;
        }
        if let Some(close_name) = trimmed.strip_prefix('/') {
            match close_name.trim() {
                "function" => self.in_function = false,
                "funcproto" => self.in_funcproto = false,
                "statement" => {
                    self.stmt_addr_stack.pop();
                }
                "variable" | "op" | "funcname" | "type" | "field" | "bitfield" | "comment"
                | "label" | "syntax" | "value" => {
                    self.in_token = false;
                    self.current_color = TokenKind::Plain;
                    self.current_addr = None;
                }
                _ => {}
            }
            return;
        }

        let self_closing = trimmed.ends_with('/');
        let inner = if self_closing {
            trimmed[..trimmed.len() - 1].trim_end()
        } else {
            trimmed
        };
        let (tag_name, attrs) = match inner.find(|c: char| c.is_ascii_whitespace()) {
            Some(i) => (&inner[..i], &inner[i..]),
            None => (inner, ""),
        };

        match tag_name {
            "function" => self.in_function = true,
            "funcproto" => self.in_funcproto = true,
            "break" => {
                if let Some(prev) = self.current.take() {
                    self.lines.push(prev);
                }
                let indent = Self::find_attr(attrs, "indent")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut lb = LineBuilder::default();
                if indent > 0 {
                    lb.push_token(" ".repeat(indent), TokenKind::Plain, None);
                }
                self.current = Some(lb);
                if self.in_funcproto
                    && !self.signature_parts.is_empty()
                    && !self.signature_parts.ends_with(' ')
                {
                    self.signature_parts.push(' ');
                }
            }
            "statement" => {
                let addr = Self::find_attr(attrs, "opref")
                    .and_then(Self::parse_u32_auto)
                    .and_then(|t| self.op_addrs.get(&t).copied())
                    .map(Address);
                if !self_closing {
                    self.stmt_addr_stack.push(addr);
                }
            }
            "variable" | "op" | "funcname" | "type" | "field" | "bitfield" | "comment"
            | "label" | "syntax" | "value" => {
                let color = Self::find_attr(attrs, "color")
                    .and_then(Self::parse_u32_auto)
                    .map(Self::color_to_token_kind)
                    .unwrap_or(TokenKind::Plain);
                let addr = Self::find_attr(attrs, "opref")
                    .and_then(Self::parse_u32_auto)
                    .and_then(|t| self.op_addrs.get(&t).copied())
                    .map(Address)
                    .or_else(|| {
                        Self::find_attr(attrs, "off")
                            .and_then(Self::parse_u64_auto)
                            .map(Address)
                    });
                if !self_closing {
                    self.in_token = true;
                    self.current_color = color;
                    self.current_addr = addr;
                }
            }
            _ => {}
        }
    }

    fn handle_text(&mut self, raw_text: &str) {
        if raw_text.is_empty() || !self.in_function || !self.in_token {
            return;
        }
        let text = Self::unescape_xml(raw_text);
        if text.is_empty() {
            return;
        }
        if self.in_funcproto {
            self.signature_parts.push_str(&text);
        }
        let effective_addr = self
            .current_addr
            .or_else(|| self.stmt_addr_stack.iter().rev().find_map(|entry| *entry));
        let lb = self.current.get_or_insert_with(LineBuilder::default);
        lb.push_token(text, self.current_color, effective_addr);
    }

    fn finish(mut self) -> Decompilation {
        if let Some(last) = self.current.take() {
            self.lines.push(last);
        }
        if self
            .lines
            .first()
            .is_some_and(|l| l.tokens.is_empty() && l.addresses.is_empty())
        {
            self.lines.remove(0);
        }

        Decompilation::Succeeded {
            signature: Self::collapse_spaces(self.signature_parts.trim()),
            lines: self.lines.into_iter().map(LineBuilder::finish).collect(),
        }
    }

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

    fn find_attr<'b>(attrs: &'b str, key: &str) -> Option<&'b str> {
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
}

#[cfg(test)]
pub(crate) fn c_text(decompilation: &Decompilation) -> String {
    let Decompilation::Succeeded { lines, .. } = decompilation else {
        panic!("not decompiled: {decompilation:?}");
    };
    let texts = |line: &Line| {
        line.tokens
            .iter()
            .map(|token| token.text.as_str())
            .collect()
    };
    lines.iter().map(texts).collect::<Vec<String>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clang_markup_tokens_signature_and_line_addresses() {
        let xml = r#"<clang_document><function><break indent="0"/><funcproto><type color="0x2">int</type><syntax> </syntax><funcname color="0x3">main</funcname><syntax>(</syntax><type color="0x2">int</type><syntax> </syntax><variable color="0x6">argc</variable><syntax>)</syntax></funcproto><break indent="0"/><syntax>{</syntax><break indent="2"/><statement opref="0x10"><op color="0x0" opref="0x10">return</op><syntax> </syntax><variable color="0x6" opref="0x10">argc</variable><syntax> </syntax><op opref="0x11">&lt;&lt;</op><syntax> </syntax><variable color="0x5">1</variable><syntax>;</syntax></statement><break indent="0"/><syntax>}</syntax></function></clang_document>"#;
        let ops = HashMap::from([(0x10u32, 0x401004u64), (0x11u32, 0x401008u64)]);
        let decomp = MarkupParser::parse(xml, &ops);

        assert_eq!(
            c_text(&decomp),
            "int main(int argc)\n{\n  return argc << 1;\n}"
        );
        let Decompilation::Succeeded { signature, lines } = decomp else {
            unreachable!()
        };
        assert_eq!(signature, "int main(int argc)");
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0].tokens[0].kind, TokenKind::Type);
        assert_eq!(lines[0].tokens[2].kind, TokenKind::Function);
        assert_eq!(
            lines[2].addresses,
            vec![Address(0x401004), Address(0x401008)]
        );
    }
}

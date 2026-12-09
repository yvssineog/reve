use iced_x86::{
    Formatter, FormatterOutput, FormatterTextKind, Instruction as IcedInstruction, IntelFormatter,
    OpKind,
};

#[derive(Default)]
struct SplitOutput {
    prefix: String,
    mnemonic: String,
    operands: String,
    seen_mnemonic: bool,
    in_operands: bool,
}

impl FormatterOutput for SplitOutput {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        if !self.in_operands {
            match kind {
                FormatterTextKind::Prefix => self.prefix.push_str(text),
                FormatterTextKind::Mnemonic => {
                    self.mnemonic.push_str(text);
                    self.seen_mnemonic = true;
                }
                FormatterTextKind::Text if text.trim().is_empty() => {
                    if self.seen_mnemonic {
                        self.in_operands = true;
                    }
                }
                _ => {
                    self.in_operands = true;
                    self.operands.push_str(text);
                }
            }
        } else {
            self.operands.push_str(text);
        }
    }
}

pub(crate) struct InstructionFormatter {
    inner: IntelFormatter,
}

impl InstructionFormatter {
    pub(crate) fn new() -> Self {
        let mut inner = IntelFormatter::new();
        let opts = inner.options_mut();
        opts.set_uppercase_mnemonics(true);
        opts.set_uppercase_registers(true);
        opts.set_uppercase_hex(false);
        opts.set_hex_prefix("0x");
        opts.set_hex_suffix("");
        opts.set_first_operand_char_index(0);
        opts.set_space_after_operand_separator(true);
        opts.set_space_after_memory_bracket(false);
        opts.set_space_between_memory_add_operators(true);
        opts.set_rip_relative_addresses(true);
        opts.set_branch_leading_zeros(false);
        opts.set_small_hex_numbers_in_decimal(false);
        opts.set_add_leading_zero_to_hex_numbers(false);
        opts.set_show_branch_size(false);
        Self { inner }
    }

    pub(crate) fn format(&mut self, instr: &IcedInstruction) -> (String, String) {
        let mut out = SplitOutput::default();
        self.inner.format(instr, &mut out);

        if out.mnemonic == "XCHG"
            && matches!(out.operands.as_str(), "AX, AX" | "EAX, EAX" | "RAX, RAX")
        {
            return ("NOP".to_owned(), String::new());
        }

        let mut mnemonic = Self::normalize_mnemonic(&out.mnemonic);
        let prefix = out.prefix.trim().to_ascii_uppercase();
        match prefix.as_str() {
            "REP" | "REPE" | "REPZ" | "REPNE" | "REPNZ" => {
                let suffix = match prefix.as_str() {
                    "REPE" | "REPZ" => "REPE",
                    "REPNE" | "REPNZ" => "REPNE",
                    _ => "REP",
                };
                mnemonic = format!("{mnemonic}.{suffix}");
            }
            "LOCK" => mnemonic = format!("{mnemonic}.LOCK"),
            _ => {}
        }

        let operands = if instr.op_count() == 1
            && matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
            let target = instr.near_branch_target();
            if target <= u32::MAX as u64 {
                format!("0x{target:08x}")
            } else {
                format!("0x{target:x}")
            }
        } else {
            out.operands
        };

        (mnemonic, operands)
    }

    fn normalize_mnemonic(mnemonic: &str) -> String {
        match mnemonic {
            "JE" => "JZ",
            "JNE" => "JNZ",
            "JB" | "JNAE" => "JC",
            "JAE" | "JNB" => "JNC",
            "SETE" => "SETZ",
            "SETNE" => "SETNZ",
            "SETB" | "SETNAE" => "SETC",
            "SETAE" | "SETNB" => "SETNC",
            "CMOVE" => "CMOVZ",
            "CMOVNE" => "CMOVNZ",
            "CMOVB" | "CMOVNAE" => "CMOVC",
            "CMOVAE" | "CMOVNB" => "CMOVNC",
            other => other,
        }
        .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::{Decoder, DecoderOptions};

    use super::*;

    #[test]
    fn formats_x86_64_instructions() {
        let code = [
            0x48, 0x89, 0xe5, 0x74, 0x04, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x66, 0x90, 0xf3, 0x48,
            0xab, 0xc3,
        ];
        let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
        let mut fmt = InstructionFormatter::new();

        assert_eq!(
            fmt.format(&decoder.decode()),
            ("MOV".into(), "RBP, RSP".into())
        );
        assert_eq!(
            fmt.format(&decoder.decode()),
            ("JZ".into(), "0x00001009".into())
        );
        assert_eq!(
            fmt.format(&decoder.decode()),
            ("CALL".into(), "0x0000100a".into())
        );
        assert_eq!(fmt.format(&decoder.decode()), ("NOP".into(), "".into()));
        assert_eq!(fmt.format(&decoder.decode()).0, "STOSQ.REP");
        assert_eq!(fmt.format(&decoder.decode()), ("RET".into(), "".into()));
    }
}

use iced_x86::{Instruction as IcedInstruction, Mnemonic, OpKind, Register};

/// Maps any x86-64 general-purpose register (8/16/32/64-bit) to its canonical 0..16 slot.
pub(crate) fn gpr_index(reg: Register) -> Option<usize> {
    use Register::*;
    match reg {
        RAX | EAX | AX | AL | AH => Some(0),
        RCX | ECX | CX | CL | CH => Some(1),
        RDX | EDX | DX | DL | DH => Some(2),
        RBX | EBX | BX | BL | BH => Some(3),
        RSP | ESP | SP | SPL => Some(4),
        RBP | EBP | BP | BPL => Some(5),
        RSI | ESI | SI | SIL => Some(6),
        RDI | EDI | DI | DIL => Some(7),
        R8 | R8D | R8W | R8L => Some(8),
        R9 | R9D | R9W | R9L => Some(9),
        R10 | R10D | R10W | R10L => Some(10),
        R11 | R11D | R11W | R11L => Some(11),
        R12 | R12D | R12W | R12L => Some(12),
        R13 | R13D | R13W | R13L => Some(13),
        R14 | R14D | R14W | R14L => Some(14),
        R15 | R15D | R15W | R15L => Some(15),
        _ => Option::None,
    }
}

pub(crate) fn xmm_arg_index(reg: Register) -> Option<usize> {
    use Register::*;
    match reg {
        XMM0 | YMM0 => Some(0),
        XMM1 | YMM1 => Some(1),
        XMM2 | YMM2 => Some(2),
        XMM3 | YMM3 => Some(3),
        XMM4 | YMM4 => Some(4),
        XMM5 | YMM5 => Some(5),
        XMM6 | YMM6 => Some(6),
        XMM7 | YMM7 => Some(7),
        _ => Option::None,
    }
}

pub(crate) fn stack_slot(insn: &IcedInstruction) -> Option<(bool, i64)> {
    if insn.memory_index() != Register::None {
        return None;
    }
    match insn.memory_base() {
        Register::RBP => Some((true, insn.memory_displacement64() as i64)),
        Register::RSP => Some((false, insn.memory_displacement64() as i64)),
        _ => None,
    }
}

pub(crate) fn immediate_u64(insn: &IcedInstruction, op_idx: u32) -> Option<u64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Some(insn.immediate(op_idx)),
        _ => None,
    }
}

pub(crate) fn immediate_i64(insn: &IcedInstruction, op_idx: u32) -> Option<i64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8to64 => Some(insn.immediate8to64()),
        OpKind::Immediate32to64 => Some(insn.immediate32to64()),
        OpKind::Immediate32 => Some(insn.immediate32() as i32 as i64),
        OpKind::Immediate64 => Some(insn.immediate64() as i64),
        OpKind::Immediate8 => Some(insn.immediate8() as i8 as i64),
        _ => None,
    }
}

pub(crate) fn is_read_only_dest(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Push
            | Mnemonic::Comiss
            | Mnemonic::Comisd
            | Mnemonic::Ucomiss
            | Mnemonic::Ucomisd
    )
}

pub(crate) fn is_pure_dest_write(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Lea
            | Mnemonic::Pop
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movups
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movq
            | Mnemonic::Movd
            | Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets
    )
}

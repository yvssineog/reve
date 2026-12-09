use std::ops::Range;

use crate::Address;

const MAX_SHOWN_XREFS: usize = 20;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Reference {
    pub from: Site,
    pub operand: i32,
    pub to: Address,
    pub kind: ReferenceKind,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Site {
    EntryPoint,
    Memory(Address),
    Named(Space, Address),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Space(pub u32);

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ReferenceKind {
    #[default]
    Unspecified,
    Invalid,
    Flow,
    FallThrough,
    UnconditionalJump,
    ConditionalJump,
    UnconditionalCall,
    ConditionalCall,
    Terminator,
    ComputedJump,
    ConditionalTerminator,
    ComputedCall,
    CallTerminator,
    ComputedCallTerminator,
    ConditionalCallTerminator,
    ConditionalComputedCall,
    ConditionalComputedJump,
    JumpTerminator,
    Indirection,
    CallOverrideUnconditional,
    JumpOverrideUnconditional,
    CallotherOverrideCall,
    CallotherOverrideJump,
    Thunk,
    Data,
    Param,
    DataInd,
    Read,
    Write,
    ReadWrite,
    ReadInd,
    WriteInd,
    ReadWriteInd,
    External,
    ThunkReference,
}

impl ReferenceKind {
    pub const ALL: [ReferenceKind; 33] = {
        use ReferenceKind::*;
        [
            Invalid,
            Flow,
            FallThrough,
            UnconditionalJump,
            ConditionalJump,
            UnconditionalCall,
            ConditionalCall,
            Terminator,
            ComputedJump,
            ConditionalTerminator,
            ComputedCall,
            CallTerminator,
            ComputedCallTerminator,
            ConditionalCallTerminator,
            ConditionalComputedCall,
            ConditionalComputedJump,
            JumpTerminator,
            Indirection,
            CallOverrideUnconditional,
            JumpOverrideUnconditional,
            CallotherOverrideCall,
            CallotherOverrideJump,
            Thunk,
            Data,
            Param,
            DataInd,
            Read,
            Write,
            ReadWrite,
            ReadInd,
            WriteInd,
            ReadWriteInd,
            External,
        ]
    };

    pub fn name(self) -> &'static str {
        use ReferenceKind::*;
        match self {
            Unspecified => "UNSPECIFIED",
            Invalid => "INVALID",
            Flow => "FLOW",
            FallThrough => "FALL_THROUGH",
            UnconditionalJump => "UNCONDITIONAL_JUMP",
            ConditionalJump => "CONDITIONAL_JUMP",
            UnconditionalCall => "UNCONDITIONAL_CALL",
            ConditionalCall => "CONDITIONAL_CALL",
            Terminator => "TERMINATOR",
            ComputedJump => "COMPUTED_JUMP",
            ConditionalTerminator => "CONDITIONAL_TERMINATOR",
            ComputedCall => "COMPUTED_CALL",
            CallTerminator => "CALL_TERMINATOR",
            ComputedCallTerminator => "COMPUTED_CALL_TERMINATOR",
            ConditionalCallTerminator => "CONDITIONAL_CALL_TERMINATOR",
            ConditionalComputedCall => "CONDITIONAL_COMPUTED_CALL",
            ConditionalComputedJump => "CONDITIONAL_COMPUTED_JUMP",
            JumpTerminator => "JUMP_TERMINATOR",
            Indirection => "INDIRECTION",
            CallOverrideUnconditional => "CALL_OVERRIDE_UNCONDITIONAL",
            JumpOverrideUnconditional => "JUMP_OVERRIDE_UNCONDITIONAL",
            CallotherOverrideCall => "CALLOTHER_OVERRIDE_CALL",
            CallotherOverrideJump => "CALLOTHER_OVERRIDE_JUMP",
            Thunk | ThunkReference => "THUNK",
            Data => "DATA",
            Param => "PARAM",
            DataInd => "DATA_IND",
            Read => "READ",
            Write => "WRITE",
            ReadWrite => "READ_WRITE",
            ReadInd => "READ_IND",
            WriteInd => "WRITE_IND",
            ReadWriteInd => "READ_WRITE_IND",
            External => "EXTERNAL",
        }
    }

    pub fn mark(self) -> &'static str {
        use ReferenceKind::*;
        match self {
            _ if self.is_call() => "(c)",
            _ if self.is_jump() => "(j)",
            ThunkReference => "(T)",
            Thunk | Data | Param | External => "(*)",
            DataInd | Read | ReadInd | WriteInd => "(R)",
            Write => "(W)",
            ReadWrite | ReadWriteInd => "(RW)",
            _ => "",
        }
    }

    pub fn is_call(self) -> bool {
        use ReferenceKind::*;
        matches!(
            self,
            UnconditionalCall
                | ConditionalCall
                | ComputedCall
                | CallTerminator
                | ComputedCallTerminator
                | ConditionalCallTerminator
                | ConditionalComputedCall
                | CallOverrideUnconditional
                | CallotherOverrideCall
        )
    }

    pub fn is_jump(self) -> bool {
        use ReferenceKind::*;
        matches!(
            self,
            UnconditionalJump
                | ConditionalJump
                | ComputedJump
                | ConditionalComputedJump
                | JumpTerminator
                | JumpOverrideUnconditional
                | CallotherOverrideJump
        )
    }

    pub fn is_computed(self) -> bool {
        use ReferenceKind::*;
        matches!(
            self,
            ComputedJump
                | ComputedCall
                | ComputedCallTerminator
                | ConditionalComputedCall
                | ConditionalComputedJump
        )
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct XrefField<'a> {
    pub count: usize,
    pub offcuts: usize,
    pub shown: Vec<&'a Reference>,
    pub more: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct References {
    by_from: Vec<Reference>,
    by_to: Vec<u32>,
    spaces: Vec<String>,
}

impl References {
    pub fn new(mut references: Vec<Reference>, spaces: Vec<String>) -> Self {
        references.retain(|reference| match reference.from {
            Site::Named(space, _) => (space.0 as usize) < spaces.len(),
            Site::EntryPoint | Site::Memory(_) => true,
        });
        debug_assert!(references.len() <= u32::MAX as usize);
        let mut made: Vec<(Reference, u32)> = references.into_iter().zip(0..).collect();
        made.sort_unstable();
        let mut by_to: Vec<u32> = (0..made.len() as u32).collect();
        by_to.sort_unstable_by_key(|&ix| {
            let (reference, order) = made[ix as usize];
            (reference.to, order)
        });
        Self {
            by_from: made.into_iter().map(|(reference, _)| reference).collect(),
            by_to,
            spaces,
        }
    }

    pub fn space(&self, space: Space) -> &str {
        &self.spaces[space.0 as usize]
    }

    pub fn spaces(&self) -> &[String] {
        &self.spaces
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Reference> {
        self.by_from.iter()
    }

    pub fn from(&self, from: Address) -> impl Iterator<Item = &Reference> {
        let from = Site::Memory(from);
        let start = self.by_from.partition_point(|r| r.from < from);
        let len = self.by_from[start..].partition_point(|r| r.from == from);
        self.by_from[start..start + len]
            .iter()
            .filter(|r| r.kind != ReferenceKind::ThunkReference)
    }

    pub fn to(&self, to: Address) -> impl ExactSizeIterator<Item = &Reference> {
        let start = self.first_to(to);
        let len = self.by_to[start..].partition_point(|&ix| self.by_from[ix as usize].to == to);
        self.listed(start..start + len)
    }

    pub fn inside(
        &self,
        start: Address,
        end: Address,
    ) -> impl ExactSizeIterator<Item = &Reference> {
        let start = self.first_to(start);
        self.listed(start..self.first_to(end).max(start))
    }

    pub fn to_unit(&self, at: Address, len: u64) -> impl Iterator<Item = &Reference> {
        self.to(at).chain(self.offcuts(at, len))
    }

    pub fn flow(&self, from: Address) -> Option<&Reference> {
        only(
            self.from(from)
                .filter(|r| r.kind.is_call() || r.kind.is_jump()),
        )
    }

    pub fn target(&self, from: Address) -> Option<Address> {
        self.flow(from)
            .or_else(|| only(self.from(from)))
            .map(|r| r.to)
    }

    pub fn xref_field(&self, entry: Address, len: u64) -> XrefField<'_> {
        let (to, offcuts) = (self.to(entry), self.offcuts(entry, len));
        let (count, offcut) = (to.len(), offcuts.len());
        let mut shown: Vec<_> = to.take(MAX_SHOWN_XREFS).collect();
        shown.sort();
        let mut rest: Vec<_> = offcuts.take(MAX_SHOWN_XREFS - shown.len()).collect();
        rest.sort();
        shown.extend(rest);
        XrefField {
            count,
            offcuts: offcut.min(MAX_SHOWN_XREFS),
            shown,
            more: count + offcut > MAX_SHOWN_XREFS,
        }
    }

    fn offcuts(&self, at: Address, len: u64) -> impl ExactSizeIterator<Item = &Reference> {
        self.inside(
            Address(at.0.saturating_add(1)),
            Address(at.0.saturating_add(len)),
        )
    }

    fn first_to(&self, to: Address) -> usize {
        self.by_to
            .partition_point(|&ix| self.by_from[ix as usize].to < to)
    }

    fn listed(&self, range: Range<usize>) -> impl ExactSizeIterator<Item = &Reference> {
        self.by_to[range]
            .iter()
            .map(|&ix| &self.by_from[ix as usize])
    }
}

fn only<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    let item = items.next()?;
    items.next().is_none().then_some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(from: u64, to: u64, kind: ReferenceKind) -> Reference {
        Reference {
            from: Site::Memory(Address(from)),
            operand: 0,
            to: Address(to),
            kind,
        }
    }

    fn thunk(from: u64, to: u64) -> Reference {
        Reference {
            from: Site::Memory(Address(from)),
            operand: -2,
            to: Address(to),
            kind: ReferenceKind::ThunkReference,
        }
    }

    fn made(references: &References, from: u64) -> Vec<Reference> {
        references.from(Address(from)).copied().collect()
    }

    #[test]
    fn references_are_found_by_either_end() {
        use ReferenceKind::*;
        let named = Reference {
            from: Site::Named(Space(0), Address(0x50)),
            operand: 0,
            to: Address(0x2000),
            kind: Data,
        };
        let exported = Reference {
            from: Site::EntryPoint,
            operand: 0,
            to: Address(0x2000),
            kind: External,
        };
        let references = References::new(
            vec![
                reference(0x1010, 0x2002, Read),
                reference(0x1008, 0x2000, UnconditionalCall),
                reference(0x1000, 0x2000, UnconditionalCall),
                exported,
                reference(0x1004, 0x3000, Read),
                named,
                reference(0x1004, 0x2000, Data),
                reference(0x1000, 0x2000, UnconditionalCall),
                reference(0x1014, 0x2001, Read),
            ],
            vec![".gnu.build.attributes".into()],
        );
        let listed = |found: &mut dyn ExactSizeIterator<Item = &Reference>| {
            (found.len(), found.copied().collect::<Vec<_>>())
        };
        assert_eq!(
            listed(&mut references.to(Address(0x2000))),
            (
                6,
                vec![
                    reference(0x1008, 0x2000, UnconditionalCall),
                    reference(0x1000, 0x2000, UnconditionalCall),
                    exported,
                    named,
                    reference(0x1004, 0x2000, Data),
                    reference(0x1000, 0x2000, UnconditionalCall),
                ]
            ),
        );
        assert_eq!(listed(&mut references.to(Address(0x1000))), (0, Vec::new()));
        assert_eq!(
            listed(&mut references.inside(Address(0x2001), Address(0x2004))),
            (
                2,
                vec![
                    reference(0x1014, 0x2001, Read),
                    reference(0x1010, 0x2002, Read),
                ]
            ),
        );
        assert_eq!(references.inside(Address(0x2001), Address(0x2001)).len(), 0);
        assert_eq!(
            made(&references, 0x1004),
            [
                reference(0x1004, 0x2000, Data),
                reference(0x1004, 0x3000, Read),
            ],
        );
        assert!(made(&references, 0x1002).is_empty());
        assert!(made(&references, 0x50).is_empty());
        assert_eq!(references.space(Space(0)), ".gnu.build.attributes");
        let sites: Vec<_> = references.iter().map(|r| r.from).collect();
        assert_eq!(sites.len(), 9);
        assert_eq!((sites[0], sites[8]), (exported.from, named.from));
    }

    #[test]
    fn to_unit_lists_references_to_start_then_offcuts() {
        use ReferenceKind::*;
        let references = References::new(
            vec![
                reference(0x1000, 0x2003, Read),
                reference(0x1004, 0x2004, Read),
                reference(0x1008, 0x2001, Read),
                reference(0x100c, 0x2000, Data),
                reference(0x1010, 0x1fff, Read),
            ],
            Vec::new(),
        );
        let unit = |len| {
            references
                .to_unit(Address(0x2000), len)
                .map(|r| r.from)
                .collect::<Vec<_>>()
        };
        let at = |from| Site::Memory(Address(from));
        assert_eq!(unit(4), [at(0x100c), at(0x1008), at(0x1000)]);
        assert_eq!(unit(0), [at(0x100c)]);
        assert_eq!(unit(1), [at(0x100c)]);
    }

    #[test]
    fn new_drops_references_in_unknown_spaces() {
        use ReferenceKind::*;
        let named = |space| Reference {
            from: Site::Named(Space(space), Address(0x50)),
            operand: 0,
            to: Address(0x2000),
            kind: Data,
        };
        let references = References::new(
            vec![
                named(1),
                named(u32::MAX),
                named(0),
                reference(0x1000, 0x2000, Data),
            ],
            vec![".symtab".into()],
        );
        let from: Vec<_> = references.iter().map(|r| r.from).collect();
        assert_eq!(
            from,
            [
                Site::Memory(Address(0x1000)),
                Site::Named(Space(0), Address(0x50)),
            ]
        );
    }

    #[test]
    fn target_prefers_unique_flow_over_other_references() {
        use ReferenceKind::*;
        let references = References::new(
            vec![
                reference(0x1000, 0x2000, UnconditionalCall),
                reference(0x1000, 0x5000, Param),
                reference(0x1004, 0x1010, ConditionalJump),
                reference(0x1008, 0x6000, Data),
                reference(0x100c, 0x1020, ComputedJump),
                reference(0x100c, 0x1030, ComputedJump),
                reference(0x1010, 0x6000, Read),
                reference(0x1010, 0x6008, Write),
            ],
            Vec::new(),
        );
        let flow = |from| references.flow(Address(from)).map(|r| r.to.0);
        let target = |from| references.target(Address(from)).map(|to| to.0);
        assert_eq!(flow(0x1000), Some(0x2000));
        assert_eq!(target(0x1000), Some(0x2000));
        assert_eq!(target(0x1004), Some(0x1010));
        assert_eq!(flow(0x1008), None);
        assert_eq!(target(0x1008), Some(0x6000));
        assert_eq!(flow(0x100c), None);
        assert_eq!(target(0x100c), None);
        assert_eq!(target(0x1010), None);
        assert_eq!(flow(0x1014), None);
        assert_eq!(target(0x1014), None);
    }

    #[test]
    fn thunk_references_are_indexed_by_target_only() {
        use ReferenceKind::*;
        let references = References::new(
            vec![
                reference(0x1000, 0x1010, UnconditionalCall),
                thunk(0x1020, 0x1010),
                thunk(0x1030, 0x1010),
                reference(0x1030, 0x1040, Read),
            ],
            Vec::new(),
        );
        assert_eq!(references.to(Address(0x1010)).len(), 3);
        assert!(made(&references, 0x1020).is_empty());
        assert_eq!(made(&references, 0x1030), [reference(0x1030, 0x1040, Read)]);
        assert_eq!(references.target(Address(0x1020)), None);
        assert_eq!(references.target(Address(0x1030)), Some(Address(0x1040)));
        assert_eq!(
            (ThunkReference.name(), ThunkReference.mark()),
            ("THUNK", "(T)")
        );
        assert!(
            !ThunkReference.is_call() && !ThunkReference.is_jump() && !ThunkReference.is_computed()
        );
    }

    fn field(references: &References, len: u64) -> (usize, usize, Vec<Site>, bool) {
        let XrefField {
            count,
            offcuts,
            shown,
            more,
        } = references.xref_field(Address(0x1000), len);
        (count, offcuts, shown.iter().map(|r| r.from).collect(), more)
    }

    #[test]
    fn xref_field_caps_at_20_sorted_by_source() {
        let latest_first = (0..25)
            .rev()
            .map(|n| reference(0x4000 + n, 0x1000, ReferenceKind::Data));
        let references = References::new(latest_first.collect(), Vec::new());
        let (count, offcuts, shown, more) = field(&references, 4);
        let expected: Vec<_> = (5..25).map(|n| Site::Memory(Address(0x4000 + n))).collect();
        assert_eq!((count, offcuts), (25, 0));
        assert_eq!(shown, expected);
        assert!(more);
    }

    #[test]
    fn xref_field_appends_offcuts_after_direct_references() {
        use ReferenceKind::*;
        let references = References::new(
            vec![
                reference(0x1014, 0x1003, Read),
                reference(0x1020, 0x1001, Read),
                reference(0x1008, 0x1000, UnconditionalJump),
                reference(0x1010, 0x1000, UnconditionalCall),
                thunk(0x1010, 0x1000),
                reference(0x1004, 0x1004, Read),
            ],
            Vec::new(),
        );
        let (count, offcuts, shown, more) = field(&references, 4);
        assert_eq!((count, offcuts), (3, 2));
        let at = |from| Site::Memory(Address(from));
        assert_eq!(
            shown,
            [at(0x1008), at(0x1010), at(0x1010), at(0x1014), at(0x1020)]
        );
        assert_eq!(
            references.xref_field(Address(0x1000), 4).shown[1].kind,
            ThunkReference
        );
        assert!(!more);
        assert_eq!(field(&references, 0), (3, 0, shown[..3].to_vec(), false));
    }

    #[test]
    fn xref_field_counts_at_most_20_offcuts() {
        let offcuts = (0..30).map(|n| reference(0x4000 + n, 0x1001 + n, ReferenceKind::Read));
        let to = (0..15).map(|n| reference(0x5000 + n, 0x1000, ReferenceKind::Read));
        let references = References::new(to.chain(offcuts).collect(), Vec::new());
        let (count, offcuts, shown, more) = field(&references, 0x100);
        assert_eq!((count, offcuts), (15, 20));
        assert_eq!(shown.len(), 20);
        assert_eq!(
            shown[15..],
            [0x4000, 0x4001, 0x4002, 0x4003, 0x4004].map(|n| Site::Memory(Address(n)))
        );
        assert!(more);

        let exactly = References::new(
            (0..20)
                .map(|n| reference(0x5000 + n, 0x1000, ReferenceKind::Read))
                .collect(),
            Vec::new(),
        );
        assert!(!field(&exactly, 4).3);
    }

    const EXPECTED_REF_TYPES: &str = "\
REFTYPE INVALID name=INVALID value=-2 mark= call=false jump=false computed=false
REFTYPE FLOW name=FLOW value=-1 mark= call=false jump=false computed=false
REFTYPE FALL_THROUGH name=FALL_THROUGH value=0 mark= call=false jump=false computed=false
REFTYPE UNCONDITIONAL_JUMP name=UNCONDITIONAL_JUMP value=1 mark=(j) call=false jump=true computed=false
REFTYPE CONDITIONAL_JUMP name=CONDITIONAL_JUMP value=2 mark=(j) call=false jump=true computed=false
REFTYPE UNCONDITIONAL_CALL name=UNCONDITIONAL_CALL value=3 mark=(c) call=true jump=false computed=false
REFTYPE CONDITIONAL_CALL name=CONDITIONAL_CALL value=4 mark=(c) call=true jump=false computed=false
REFTYPE TERMINATOR name=TERMINATOR value=5 mark= call=false jump=false computed=false
REFTYPE COMPUTED_JUMP name=COMPUTED_JUMP value=6 mark=(j) call=false jump=true computed=true
REFTYPE CONDITIONAL_TERMINATOR name=CONDITIONAL_TERMINATOR value=7 mark= call=false jump=false computed=false
REFTYPE COMPUTED_CALL name=COMPUTED_CALL value=8 mark=(c) call=true jump=false computed=true
REFTYPE CALL_TERMINATOR name=CALL_TERMINATOR value=10 mark=(c) call=true jump=false computed=false
REFTYPE COMPUTED_CALL_TERMINATOR name=COMPUTED_CALL_TERMINATOR value=15 mark=(c) call=true jump=false computed=true
REFTYPE CONDITIONAL_CALL_TERMINATOR name=CONDITIONAL_CALL_TERMINATOR value=14 mark=(c) call=true jump=false computed=false
REFTYPE CONDITIONAL_COMPUTED_CALL name=CONDITIONAL_COMPUTED_CALL value=13 mark=(c) call=true jump=false computed=true
REFTYPE CONDITIONAL_COMPUTED_JUMP name=CONDITIONAL_COMPUTED_JUMP value=12 mark=(j) call=false jump=true computed=true
REFTYPE JUMP_TERMINATOR name=JUMP_TERMINATOR value=11 mark=(j) call=false jump=true computed=false
REFTYPE INDIRECTION name=INDIRECTION value=9 mark= call=false jump=false computed=false
REFTYPE CALL_OVERRIDE_UNCONDITIONAL name=CALL_OVERRIDE_UNCONDITIONAL value=16 mark=(c) call=true jump=false computed=false
REFTYPE JUMP_OVERRIDE_UNCONDITIONAL name=JUMP_OVERRIDE_UNCONDITIONAL value=17 mark=(j) call=false jump=true computed=false
REFTYPE CALLOTHER_OVERRIDE_CALL name=CALLOTHER_OVERRIDE_CALL value=18 mark=(c) call=true jump=false computed=false
REFTYPE CALLOTHER_OVERRIDE_JUMP name=CALLOTHER_OVERRIDE_JUMP value=19 mark=(j) call=false jump=true computed=false
REFTYPE THUNK name=THUNK value=127 mark=(*) call=false jump=false computed=false
REFTYPE DATA name=DATA value=100 mark=(*) call=false jump=false computed=false
REFTYPE PARAM name=PARAM value=107 mark=(*) call=false jump=false computed=false
REFTYPE DATA_IND name=DATA_IND value=114 mark=(R) call=false jump=false computed=false
REFTYPE READ name=READ value=101 mark=(R) call=false jump=false computed=false
REFTYPE WRITE name=WRITE value=102 mark=(W) call=false jump=false computed=false
REFTYPE READ_WRITE name=READ_WRITE value=103 mark=(RW) call=false jump=false computed=false
REFTYPE READ_IND name=READ_IND value=104 mark=(R) call=false jump=false computed=false
REFTYPE WRITE_IND name=WRITE_IND value=105 mark=(R) call=false jump=false computed=false
REFTYPE READ_WRITE_IND name=READ_WRITE_IND value=106 mark=(RW) call=false jump=false computed=false
REFTYPE EXTERNAL_REF name=EXTERNAL value=113 mark=(*) call=false jump=false computed=false
";

    #[test]
    fn reference_kind_metadata_matches_table() {
        let lines: Vec<_> = EXPECTED_REF_TYPES.lines().collect();
        assert_eq!(lines.len(), ReferenceKind::ALL.len());
        for (line, kind) in lines.into_iter().zip(ReferenceKind::ALL) {
            let field = |key: &str| {
                line.split_whitespace()
                    .find_map(|field| field.strip_prefix(key)?.strip_prefix('='))
                    .unwrap()
            };
            assert_eq!(kind.name(), field("name"), "{line}");
            assert_eq!(kind.mark(), field("mark"), "{line}");
            assert_eq!(kind.is_call().to_string(), field("call"), "{line}");
            assert_eq!(kind.is_jump().to_string(), field("jump"), "{line}");
            assert_eq!(kind.is_computed().to_string(), field("computed"), "{line}");
        }
    }
}

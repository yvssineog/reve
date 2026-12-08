//! Read and convert the binary Protocol Buffers export written by `Export.java`.

use std::{fs, io, path::Path};

use prost::Message;
use reve_model::{
    Address, Changes, Decompilation, DecompilationStatus, Function, FunctionChange, Instruction,
    Line, Program, Reference, ReferenceKind, References, Signature, Site, Space, Token, TokenKind,
};
use reve_model::{Import, Imports, Library, LibraryEntry};

use crate::proto::reve::engine::v1 as wire;

/// Errors encountered while reading or decoding a Ghidra export.
#[derive(Debug)]
pub enum ExportError {
    /// The export file could not be read from disk.
    Io(io::Error),
    /// The file did not contain a valid `reve.engine.v1.Program` message.
    Protobuf(prost::DecodeError),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "could not read protobuf export: {error}"),
            Self::Protobuf(error) => write!(formatter, "invalid protobuf export: {error}"),
        }
    }
}

impl std::error::Error for ExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Protobuf(error) => Some(error),
        }
    }
}

impl From<io::Error> for ExportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<prost::DecodeError> for ExportError {
    fn from(error: prost::DecodeError) -> Self {
        Self::Protobuf(error)
    }
}

/// Read a binary protobuf `Program` file and convert it to `reve_model::Program`.
pub fn read_export(path: impl AsRef<Path>) -> Result<Program, ExportError> {
    let bytes = fs::read(path)?;
    let message = wire::Program::decode(bytes.as_slice())?;
    Ok(into_model(message))
}

/// Convert generated protobuf wire types into the model shared with the UI.
pub fn into_model(message: wire::Program) -> Program {
    let namespaces = namespace_paths(message.namespaces);
    Program {
        name: message.name,
        format: message.format,
        architecture: message.architecture,
        address_size_bits: message.address_size_bits,
        functions: message
            .functions
            .into_iter()
            .map(|function| function_into_model(function, &namespaces))
            .collect(),
        bookmarks: message.bookmarks.into_iter().map(Address).collect(),
        references: References::new(
            message
                .references
                .into_iter()
                .filter_map(reference_into_model)
                .collect(),
            message.spaces,
        ),
        imports: imports_into_model(message.libraries),
        sha256: [0; 32],
        start: message.start.map(Address),
    }
}

/// Convert Ghidra's answer to an edit into what changed, or its reason for refusing the edit.
pub(crate) fn changes_into_model(message: wire::Changes) -> Result<Changes, String> {
    if let Some(error) = message.error {
        return Err(error);
    }
    Ok(Changes {
        functions: message
            .functions
            .into_iter()
            .map(|function| FunctionChange {
                entry: Address(function.entry),
                name: function.name,
                decompilation: function.decompilation.map(decompilation_into_model),
            })
            .collect(),
        comments: message
            .comments
            .into_iter()
            .map(|comment| {
                let text = (!comment.text.is_empty()).then_some(comment.text);
                (Address(comment.address), text)
            })
            .collect(),
        bookmarks: message
            .bookmarks
            .into_iter()
            .map(|bookmark| (Address(bookmark.address), bookmark.on))
            .collect(),
        imports: message
            .imports
            .map(|imports| imports_into_model(imports.libraries)),
        strings: message
            .strings
            .into_iter()
            .map(|at| (Address(at.address), at.lines))
            .collect(),
        start: message.start.map(Address),
    })
}

fn namespace_paths(namespaces: Vec<wire::Namespace>) -> Vec<Vec<String>> {
    let mut paths: Vec<Vec<String>> = Vec::with_capacity(namespaces.len());
    for namespace in namespaces {
        let mut path = namespace
            .parent
            .and_then(|parent| paths.get(parent as usize))
            .cloned()
            .unwrap_or_default();
        path.push(namespace.name);
        paths.push(path);
    }
    paths
}

fn function_into_model(message: wire::Function, namespaces: &[Vec<String>]) -> Function {
    Function {
        name: message.name,
        namespace: message
            .namespace
            .and_then(|ix| namespaces.get(ix as usize))
            .cloned()
            .unwrap_or_default(),
        entry: Address(message.entry),
        size: message.size,
        instructions: message
            .instructions
            .into_iter()
            .map(instruction_into_model)
            .collect(),
        plate: message.plate,
        signature: message.signature.map(|signature| Signature {
            head: signature.head,
            parameters: signature.parameters,
        }),
        decompilation: message.decompilation.map(decompilation_into_model),
    }
}

pub(crate) fn decompilation_into_model(message: wire::Decompilation) -> Decompilation {
    let status = match wire::decompilation::Status::try_from(message.status) {
        Ok(wire::decompilation::Status::Succeeded) => DecompilationStatus::Succeeded,
        Ok(wire::decompilation::Status::Failed) => DecompilationStatus::Failed,
        Ok(wire::decompilation::Status::TimedOut) => DecompilationStatus::TimedOut,
        Ok(wire::decompilation::Status::NotAttempted) => DecompilationStatus::NotAttempted,
        Ok(wire::decompilation::Status::Unspecified) | Err(_) => DecompilationStatus::Unspecified,
    };

    Decompilation {
        status,
        signature: message.signature,
        c_code: message.c_code,
        error_message: message.error_message,
        lines: message.lines.into_iter().map(line_into_model).collect(),
    }
}

fn line_into_model(message: wire::Line) -> Line {
    Line {
        tokens: message.tokens.into_iter().map(token_into_model).collect(),
        addresses: message.addresses.into_iter().map(Address).collect(),
    }
}

fn token_into_model(message: wire::Token) -> Token {
    use wire::token::Kind;
    let kind = match Kind::try_from(message.kind) {
        Ok(Kind::Keyword) => TokenKind::Keyword,
        Ok(Kind::Comment) => TokenKind::Comment,
        Ok(Kind::Type) => TokenKind::Type,
        Ok(Kind::Function) => TokenKind::Function,
        Ok(Kind::Variable) => TokenKind::Variable,
        Ok(Kind::Constant) => TokenKind::Constant,
        Ok(Kind::Parameter) => TokenKind::Parameter,
        Ok(Kind::Global) => TokenKind::Global,
        Ok(Kind::Error) => TokenKind::Error,
        Ok(Kind::Special) => TokenKind::Special,
        Ok(Kind::Plain) | Err(_) => TokenKind::Plain,
    };
    Token {
        text: message.text,
        kind,
    }
}

fn instruction_into_model(message: wire::Instruction) -> Instruction {
    Instruction {
        address: Address(message.address),
        size: message.size,
        mnemonic: message.mnemonic,
        operands: message.operands,
        bytes: message.bytes,
        comment: message.comment,
        strings: message.strings,
    }
}

fn reference_into_model(message: wire::Reference) -> Option<Reference> {
    use wire::reference::From as Made;
    let to = Address(message.to);
    let from = match message.from? {
        Made::Address(at) => Site::Memory(Address(at)),
        Made::Spaced(at) => Site::Named(Space(at.space), Address(at.address)),
        Made::EntryPoint(_) => Site::EntryPoint,
        Made::Thunk(entry) => {
            return Some(Reference {
                from: Site::Memory(Address(entry)),
                operand: -2,
                to,
                kind: ReferenceKind::ThunkReference,
            });
        }
    };
    Some(Reference {
        from,
        operand: message.operand,
        to,
        kind: kind_into_model(message.kind),
    })
}

fn imports_into_model(libraries: Vec<wire::Library>) -> Imports {
    Imports::new(libraries.into_iter().map(library_into_model).collect())
}

fn library_into_model(message: wire::Library) -> Library {
    use wire::library_entry::Entry;
    Library {
        name: message.name,
        entries: message
            .entries
            .into_iter()
            .filter_map(|entry| match entry.entry? {
                Entry::Namespace(inner) => Some(LibraryEntry::Namespace(library_into_model(inner))),
                Entry::Import(import) => Some(LibraryEntry::Import(import_into_model(import))),
                Entry::Symbol(symbol) => Some(LibraryEntry::Symbol {
                    name: symbol.name,
                    address: Address(symbol.address),
                }),
            })
            .collect(),
    }
}

fn import_into_model(message: wire::Import) -> Import {
    let mut thunks: Vec<Address> = message.thunks.into_iter().map(Address).collect();
    thunks.sort_unstable();
    thunks.dedup();
    Import {
        name: message.name,
        original: message.original,
        thunks,
    }
}

fn kind_into_model(kind: i32) -> ReferenceKind {
    let Ok(kind) = wire::reference::Kind::try_from(kind) else {
        return ReferenceKind::Unspecified;
    };
    ReferenceKind::ALL
        .into_iter()
        .find(|ours| ours.name() == kind.as_str_name())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{proto::reve::engine::v1 as wire, test_support::TempDirectory};
    use prost::Message;

    fn sample_message() -> wire::Program {
        wire::Program {
            name: "firmware.elf".into(),
            format: "ELF".into(),
            architecture: "x86:LE:64:default".into(),
            address_size_bits: 64,
            functions: vec![wire::Function {
                name: "entry".into(),
                entry: u64::MAX,
                size: 5,
                instructions: vec![wire::Instruction {
                    address: u64::MAX - 1,
                    size: 2,
                    mnemonic: "mov".into(),
                    operands: "rax, rbx".into(),
                    bytes: vec![0x48, 0x89],
                    comment: None,
                    strings: Vec::new(),
                }],
                decompilation: None,
                plate: None,
                signature: None,
                namespace: None,
            }],
            bookmarks: Vec::new(),
            references: Vec::new(),
            spaces: Vec::new(),
            namespaces: Vec::new(),
            libraries: Vec::new(),
            start: None,
        }
    }

    fn sample_decompilation(
        status: wire::decompilation::Status,
        signature: &str,
        c_code: &str,
        error_message: Option<&str>,
    ) -> wire::Decompilation {
        wire::Decompilation {
            status: status as i32,
            signature: signature.into(),
            c_code: c_code.into(),
            error_message: error_message.map(str::to_owned),
            lines: Vec::new(),
        }
    }

    #[test]
    fn into_model_preserves_unsigned_addresses_and_instruction_data() {
        let model = into_model(sample_message());

        assert_eq!(model.name, "firmware.elf");
        assert_eq!(model.format, "ELF");
        assert_eq!(model.architecture, "x86:LE:64:default");
        assert_eq!(model.address_size_bits, 64);
        assert_eq!(model.functions.len(), 1);
        assert_eq!(model.functions[0].entry, Address(u64::MAX));
        assert_eq!(model.functions[0].size, 5);
        assert_eq!(model.functions[0].instructions.len(), 1);
        assert_eq!(
            model.functions[0].instructions[0].address,
            Address(u64::MAX - 1)
        );
        assert_eq!(model.functions[0].instructions[0].bytes, [0x48, 0x89]);
        assert!(model.functions[0].decompilation.is_none());
    }

    #[test]
    fn into_model_keeps_comments_and_bookmarks() {
        let mut message = sample_message();
        message.functions[0].instructions[0].comment = Some("checks the magic".into());
        message.bookmarks = vec![0x1000, u64::MAX - 1];

        let model = into_model(message);

        assert_eq!(
            model.functions[0].instructions[0].comment.as_deref(),
            Some("checks the magic")
        );
        assert_eq!(model.bookmarks, [Address(0x1000), Address(u64::MAX - 1)]);
    }

    #[test]
    fn into_model_keeps_strings_in_ghidras_order() {
        let mut message = sample_message();
        let lines = ["= \"INT_AND\"", "= \"INT_SREM\"", "= \"\""];
        message.functions[0].instructions[0].strings = lines.map(String::from).to_vec();

        let model = into_model(message);

        assert_eq!(model.functions[0].instructions[0].strings, lines);
    }

    #[test]
    fn into_model_keeps_a_start_of_zero_apart_from_none() {
        assert_eq!(into_model(sample_message()).start, None);
        let mut message = sample_message();
        message.start = Some(0);
        assert_eq!(into_model(message).start, Some(Address(0)));
        message = sample_message();
        message.start = Some(0x413540);
        assert_eq!(into_model(message).start, Some(Address(0x413540)));
    }

    #[test]
    fn into_model_reads_namespace_paths_plates_and_signatures() {
        let mut message = sample_message();
        let namespace = |name: &str, parent| wire::Namespace {
            name: name.into(),
            parent,
        };
        message.namespaces = vec![
            namespace("ghidra", None),
            namespace("Sleigh", Some(0)),
            namespace("ahead", Some(3)),
            namespace("std", None),
        ];
        let function = |namespace| wire::Function {
            namespace,
            ..message.functions[0].clone()
        };
        message.functions = vec![
            wire::Function {
                plate: Some("ghidra::Sleigh::reset".into()),
                signature: Some(wire::Signature {
                    head: "int __stdcall ".into(),
                    parameters: "EVP_PKEY_CTX * ctx".into(),
                }),
                ..function(Some(1))
            },
            function(None),
            function(Some(2)),
            function(Some(4)),
        ];

        let model = into_model(message);

        let namespaces: Vec<_> = model
            .functions
            .iter()
            .map(|f| f.namespace.clone())
            .collect();
        assert_eq!(
            namespaces,
            [vec!["ghidra", "Sleigh"], vec![], vec!["ahead"], vec![]],
            "a parent that isn't earlier, or an index past the table, reads as the global namespace"
        );
        assert_eq!(
            model.functions[0].plate.as_deref(),
            Some("ghidra::Sleigh::reset")
        );
        assert_eq!(model.functions[1].plate, None);
        assert_eq!(
            model.functions[0].signature,
            Some(Signature {
                head: "int __stdcall ".into(),
                parameters: "EVP_PKEY_CTX * ctx".into(),
            })
        );
        assert_eq!(
            model.functions[1].signature, None,
            "an older export has none"
        );
    }

    #[test]
    fn into_model_reads_imports_as_ghidra_nests_them() {
        use wire::library_entry::Entry;
        let import = |name: &str, original: Option<&str>, thunks: &[u64]| wire::LibraryEntry {
            entry: Some(Entry::Import(wire::Import {
                name: name.into(),
                original: original.map(str::to_owned),
                thunks: thunks.to_vec(),
            })),
        };
        let mut message = sample_message();
        message.libraries = vec![
            wire::Library {
                name: "<EXTERNAL>".into(),
                entries: vec![
                    import("sqrt", None, &[0x404790]),
                    wire::LibraryEntry {
                        entry: Some(Entry::Namespace(wire::Library {
                            name: "std".into(),
                            entries: vec![import("operator.delete", Some("_ZdlPv"), &[])],
                        })),
                    },
                    wire::LibraryEntry { entry: None },
                    import("strlen", None, &[0x6be120, 0x4047a0, 0x4047a0]),
                    wire::LibraryEntry {
                        entry: Some(Entry::Symbol(wire::LibrarySymbol {
                            name: "probe_name".into(),
                            address: 0x4043d0,
                        })),
                    },
                ],
            },
            wire::Library {
                name: "libc.so.6".into(),
                entries: Vec::new(),
            },
        ];

        let model = into_model(message);

        let import = |name: &str, original: Option<&str>, thunks: &[u64]| {
            LibraryEntry::Import(Import {
                name: name.into(),
                original: original.map(str::to_owned),
                thunks: thunks.iter().copied().map(Address).collect(),
            })
        };
        assert_eq!(
            model.imports.libraries(),
            [
                Library {
                    name: "<EXTERNAL>".into(),
                    entries: vec![
                        import("sqrt", None, &[0x404790]),
                        LibraryEntry::Namespace(Library {
                            name: "std".into(),
                            entries: vec![import("operator.delete", Some("_ZdlPv"), &[])],
                        }),
                        import("strlen", None, &[0x4047a0, 0x6be120]),
                        LibraryEntry::Symbol {
                            name: "probe_name".into(),
                            address: Address(0x4043d0),
                        },
                    ],
                },
                Library {
                    name: "libc.so.6".into(),
                    entries: Vec::new(),
                },
            ],
            "in the order given, an entry with neither dropped, thunks ascending and unique"
        );
    }

    #[test]
    fn into_model_keeps_the_order_references_come_in() {
        use wire::reference::{From as Made, Kind};
        let wire_reference = |from, operand, kind: i32| wire::Reference {
            from,
            to: 0x2000,
            kind,
            operand,
        };
        let mut message = sample_message();
        message.spaces = vec![".gnu.build.attributes".into()];
        message.references = vec![
            wire_reference(
                Some(Made::Address(0x1004)),
                0,
                Kind::UnconditionalCall as i32,
            ),
            wire_reference(
                Some(Made::Spaced(wire::Spaced {
                    space: 0,
                    address: 0x50,
                })),
                -1,
                Kind::Data as i32,
            ),
            wire_reference(None, 0, Kind::Data as i32),
            wire_reference(Some(Made::EntryPoint(true)), 0, Kind::External as i32),
            wire_reference(Some(Made::Address(0x1000)), 0, i32::MAX),
            wire_reference(Some(Made::Thunk(0x1010)), 0, 0),
        ];

        let model = into_model(message);

        let to: Vec<_> = model.references.to(Address(0x2000)).copied().collect();
        let reference = |from, operand, kind| Reference {
            from,
            operand,
            to: Address(0x2000),
            kind,
        };
        assert_eq!(
            to,
            [
                reference(
                    Site::Memory(Address(0x1004)),
                    0,
                    ReferenceKind::UnconditionalCall
                ),
                reference(
                    Site::Named(Space(0), Address(0x50)),
                    -1,
                    ReferenceKind::Data
                ),
                reference(Site::EntryPoint, 0, ReferenceKind::External),
                reference(Site::Memory(Address(0x1000)), 0, ReferenceKind::Unspecified),
                reference(
                    Site::Memory(Address(0x1010)),
                    -2,
                    ReferenceKind::ThunkReference
                ),
            ],
            "one made nowhere is dropped, and unknown kinds read as unspecified"
        );
        assert_eq!(model.references.space(Space(0)), ".gnu.build.attributes");
    }

    #[test]
    fn every_wire_kind_reads_as_the_kind_of_its_name() {
        let kinds: Vec<_> = (1..)
            .map_while(|kind| wire::reference::Kind::try_from(kind).ok())
            .collect();
        assert_eq!(kinds.len(), ReferenceKind::ALL.len());
        for kind in kinds {
            assert_eq!(
                kind_into_model(kind as i32).name(),
                kind.as_str_name(),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn changes_into_model_reads_changes_or_the_refusal() {
        let changes = changes_into_model(wire::Changes {
            error: None,
            functions: vec![wire::Function {
                name: "parse".into(),
                entry: 0x2000,
                ..wire::Function::default()
            }],
            comments: vec![
                wire::Comment {
                    address: 0x1000,
                    text: "checks the magic".into(),
                },
                wire::Comment {
                    address: 0x1004,
                    text: String::new(),
                },
            ],
            bookmarks: vec![wire::Bookmark {
                address: 0x1000,
                on: true,
            }],
            imports: Some(wire::Imports {
                libraries: vec![wire::Library {
                    name: "<EXTERNAL>".into(),
                    entries: Vec::new(),
                }],
            }),
            strings: vec![
                wire::Strings {
                    address: 0x1000,
                    lines: Vec::new(),
                },
                wire::Strings {
                    address: 0x1004,
                    lines: vec!["= \"off\"".into(), "= \"on\"".into()],
                },
            ],
            start: Some(0x415160),
        })
        .unwrap();

        assert_eq!(changes.functions[0].entry, Address(0x2000));
        assert_eq!(changes.functions[0].name, "parse");
        assert_eq!(changes.functions[0].decompilation, None);
        assert_eq!(
            changes.comments,
            [
                (Address(0x1000), Some("checks the magic".into())),
                (Address(0x1004), None)
            ],
            "empty text is no comment"
        );
        assert_eq!(changes.bookmarks, [(Address(0x1000), true)]);
        assert_eq!(
            changes.imports,
            Some(Imports::new(vec![Library {
                name: "<EXTERNAL>".into(),
                entries: Vec::new(),
            }]))
        );
        assert_eq!(
            changes.strings,
            [
                (Address(0x1000), Vec::new()),
                (Address(0x1004), vec!["= \"off\"".into(), "= \"on\"".into()])
            ]
        );
        assert_eq!(changes.start, Some(Address(0x415160)));

        let refused = changes_into_model(wire::Changes {
            error: Some("Duplicate name: parse".into()),
            ..wire::Changes::default()
        });
        assert_eq!(refused, Err("Duplicate name: parse".into()));
    }

    #[test]
    fn into_model_preserves_successful_decompilation() {
        let mut message = sample_message();
        message.functions[0].decompilation = Some(sample_decompilation(
            wire::decompilation::Status::Succeeded,
            "int entry(void)",
            "int entry(void) { return 42; }",
            None,
        ));

        let model = into_model(message);
        let decompilation = model.functions[0].decompilation.as_ref().unwrap();

        assert_eq!(decompilation.status, DecompilationStatus::Succeeded);
        assert_eq!(decompilation.signature, "int entry(void)");
        assert_eq!(decompilation.c_code, "int entry(void) { return 42; }");
        assert_eq!(decompilation.error_message, None);
    }

    #[test]
    fn into_model_keeps_token_kinds_and_line_addresses() {
        let token = |text: &str, kind: wire::token::Kind| wire::Token {
            text: text.into(),
            kind: kind as i32,
        };
        let mut decompilation = sample_decompilation(
            wire::decompilation::Status::Succeeded,
            "",
            "  return 42;",
            None,
        );
        decompilation.lines = vec![wire::Line {
            tokens: vec![
                token("  ", wire::token::Kind::Plain),
                token("return", wire::token::Kind::Keyword),
                token(" ", wire::token::Kind::Plain),
                token("42", wire::token::Kind::Constant),
                wire::Token {
                    text: ";".into(),
                    kind: i32::MAX,
                },
            ],
            addresses: vec![0x1004, u64::MAX],
        }];
        let mut message = sample_message();
        message.functions[0].decompilation = Some(decompilation);

        let model = into_model(message);
        let line = &model.functions[0].decompilation.as_ref().unwrap().lines[0];

        let kinds: Vec<_> = line.tokens.iter().map(|token| token.kind).collect();
        assert_eq!(
            kinds,
            [
                TokenKind::Plain,
                TokenKind::Keyword,
                TokenKind::Plain,
                TokenKind::Constant,
                TokenKind::Plain,
            ],
            "unknown kinds read as plain",
        );
        let text: String = line
            .tokens
            .iter()
            .map(|token| token.text.as_str())
            .collect();
        assert_eq!(text, "  return 42;");
        assert_eq!(line.addresses, [Address(0x1004), Address(u64::MAX)]);
    }

    #[test]
    fn into_model_preserves_failed_decompilation_diagnostic() {
        let mut message = sample_message();
        message.functions[0].decompilation = Some(sample_decompilation(
            wire::decompilation::Status::Failed,
            "",
            "",
            Some("Decompiler failed to build the function body."),
        ));

        let model = into_model(message);
        let decompilation = model.functions[0].decompilation.as_ref().unwrap();

        assert_eq!(decompilation.status, DecompilationStatus::Failed);
        assert_eq!(
            decompilation.error_message.as_deref(),
            Some("Decompiler failed to build the function body.")
        );
        assert!(decompilation.c_code.is_empty());
    }

    #[test]
    fn into_model_preserves_decompilation_timeout() {
        let mut message = sample_message();
        message.functions[0].decompilation = Some(sample_decompilation(
            wire::decompilation::Status::TimedOut,
            "",
            "",
            Some("Decompilation exceeded the time limit."),
        ));

        let model = into_model(message);
        let decompilation = model.functions[0].decompilation.as_ref().unwrap();

        assert_eq!(decompilation.status, DecompilationStatus::TimedOut);
        assert_eq!(
            decompilation.error_message.as_deref(),
            Some("Decompilation exceeded the time limit.")
        );
    }

    #[test]
    fn into_model_preserves_explicit_not_attempted_status() {
        let mut message = sample_message();
        message.functions[0].decompilation = Some(sample_decompilation(
            wire::decompilation::Status::NotAttempted,
            "",
            "",
            None,
        ));

        let model = into_model(message);

        assert_eq!(
            model.functions[0].decompilation.as_ref().unwrap().status,
            DecompilationStatus::NotAttempted
        );
    }

    #[test]
    fn into_model_maps_unknown_decompilation_status_to_unspecified() {
        let mut message = sample_message();
        message.functions[0].decompilation = Some(wire::Decompilation {
            status: i32::MAX,
            signature: String::new(),
            c_code: String::new(),
            error_message: None,
            lines: Vec::new(),
        });

        let model = into_model(message);

        assert_eq!(
            model.functions[0].decompilation.as_ref().unwrap().status,
            DecompilationStatus::Unspecified
        );
    }

    #[test]
    fn read_export_decodes_a_valid_message_and_ignores_unknown_fields() {
        let temp = TempDirectory::new("export-valid").unwrap();
        let path = temp.path().join("result.pb");
        let mut bytes = sample_message().encode_to_vec();
        // Protobuf field 100, varint value 1. Older readers must skip it.
        bytes.extend_from_slice(&[0xA0, 0x06, 0x01]);
        fs::write(&path, bytes).unwrap();

        let model = read_export(&path).unwrap();
        assert_eq!(model.name, "firmware.elf");
        assert_eq!(model.functions[0].instructions[0].mnemonic, "mov");
        assert!(model.functions[0].decompilation.is_none());
    }

    #[test]
    fn read_export_reports_a_missing_file() {
        let temp = TempDirectory::new("export-missing").unwrap();

        assert!(matches!(
            read_export(temp.path().join("missing.pb")),
            Err(ExportError::Io(_))
        ));
    }

    #[test]
    fn read_export_reports_truncated_protobuf() {
        let temp = TempDirectory::new("export-malformed").unwrap();
        let path = temp.path().join("malformed.pb");
        fs::write(&path, [0x0A, 0x04, b'x']).unwrap();

        assert!(matches!(read_export(&path), Err(ExportError::Protobuf(_))));
    }

    #[test]
    fn empty_proto3_message_decodes_to_default_model() {
        let temp = TempDirectory::new("export-empty-message").unwrap();
        let path = temp.path().join("empty.pb");
        fs::write(&path, b"").unwrap();

        let model = read_export(&path).unwrap();
        assert!(model.name.is_empty());
        assert!(model.functions.is_empty());
    }
}

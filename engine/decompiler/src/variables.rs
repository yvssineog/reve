use std::collections::HashSet;

use reve_model::{Decompilation, EditError, TokenKind, VariableChange};

use crate::declaration::{Found, FunctionDeclaration, name_problem, type_problem};

/// New names and types for variables of one function, by the names in its C.
pub(crate) struct VariableEdit {
    changes: Vec<VariableChange>,
}

impl VariableEdit {
    /// Refuses names and types that cannot be.
    pub(crate) fn new(changes: &[VariableChange]) -> Result<Self, EditError> {
        let trimmed = |text: &Option<String>| text.as_ref().map(|text| text.trim().to_owned());
        let changes = changes.iter().map(|change| VariableChange {
            variable: change.variable.clone(),
            name: trimmed(&change.name),
            ty: trimmed(&change.ty),
        });
        let edit = Self {
            changes: changes.collect(),
        };
        let mut taken = HashSet::new();
        for change in &edit.changes {
            let name = Self::new_name(change);
            let problem = name.and_then(name_problem);
            if let Some(why) = problem.or_else(|| change.ty.as_deref().and_then(type_problem)) {
                return Err(EditError::Refused(why));
            }
            if let Some(name) = name.filter(|name| !taken.insert(*name)) {
                return Err(Self::name_is_taken(name));
            }
        }
        Ok(edit)
    }

    /// The variables to change, then the names that must not be taken by others.
    pub(crate) fn names(&self) -> Vec<&str> {
        let old = self.changes.iter().map(|change| change.variable.as_str());
        let mut names: Vec<_> = old.collect();
        let new = self.changes.iter().filter_map(Self::new_name);
        let new: Vec<_> = new.filter(|name| !names.contains(name)).collect();
        names.extend(new);
        names
    }

    /// `declaration` with the changes made, and the names the C must then show. `found` says what
    /// each of `names` is.
    pub(crate) fn declare(
        &self,
        mut declaration: FunctionDeclaration,
        found: Vec<Option<Found>>,
    ) -> Result<(FunctionDeclaration, Vec<String>), EditError> {
        let names = self.names();
        let mut others = names.iter().zip(&found).skip(self.changes.len());
        if let Some((name, _)) = others.find(|(_, other)| other.is_some()) {
            return Err(Self::name_is_taken(name));
        }
        let mut shown = Vec::new();
        let mut new_prototype = None;
        for (change, found) in self.changes.iter().zip(found) {
            let is_reset = change.name.as_deref() == Some("");
            match found {
                None => {
                    let name = &change.variable;
                    let why = format!("No variable `{name}` here that can take a name or a type.");
                    return Err(EditError::Refused(why));
                }
                Some(Found::Parameter { index, prototype }) => {
                    let prototype = new_prototype.get_or_insert(prototype);
                    let parameter = &mut prototype.parameters[index].declared;
                    parameter.change(change);
                    if is_reset {
                        parameter.name = format!("param_{}", index + 1);
                    }
                    shown.push(parameter.name.clone());
                }
                Some(Found::Local(mut local)) => {
                    let variables = &mut declaration.variables;
                    variables.retain(|other| other.storage != local.storage);
                    if !is_reset {
                        local.declared.change(change);
                        shown.push(local.declared.name.clone());
                        variables.push(local);
                    }
                }
            }
        }
        declaration.prototype = new_prototype.or(declaration.prototype);
        Ok((declaration, shown))
    }

    fn new_name(change: &VariableChange) -> Option<&str> {
        change.name.as_deref().filter(|name| !name.is_empty())
    }

    fn name_is_taken(name: &str) -> EditError {
        EditError::Refused(format!("This function already has a variable `{name}`."))
    }
}

/// Why the C is not what was declared: the decompiler can merge a variable into another one, or
/// need its storage for a value of another size.
pub(crate) fn dropped(decompilation: &Decompilation, shown: &[String]) -> Option<String> {
    let lines = match decompilation {
        Decompilation::Succeeded { lines, .. } => lines,
        Decompilation::Failed(why) => return Some(why.clone()),
    };
    let tokens = lines.iter().flat_map(|line| &line.tokens);
    let names: HashSet<_> = tokens
        .filter(|token| matches!(token.kind, TokenKind::Variable | TokenKind::Parameter))
        .map(|token| token.text.as_str())
        .collect();
    let name = shown.iter().find(|name| !names.contains(name.as_str()))?;
    Some(format!(
        "The decompiler cannot keep `{name}` apart with that name and type."
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use reve_model::{Address, Changes, Edit, EngineSession as _, HistoryChange};
    use tempfile::tempdir;

    use super::*;
    use crate::{
        engine::{OpenedProgram, SAMPLE_ELF, test_engine},
        markup::c_text,
    };

    fn variable(function: Address, variable: &str, name: Option<&str>, ty: Option<&str>) -> Edit {
        Edit::Variables {
            function,
            changes: vec![VariableChange {
                variable: variable.into(),
                name: name.map(str::to_owned),
                ty: ty.map(str::to_owned),
            }],
        }
    }

    fn code(changes: &Changes, ix: usize) -> String {
        c_text(changes.functions[ix].decompilation.as_ref().unwrap())
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_parameter_changes_the_signature_and_the_callers() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let entry = |name: &str| {
            let mut functions = program.functions.iter();
            functions
                .find(|function| function.name == name)
                .unwrap()
                .entry
        };
        let (mix, main) = (entry("mix"), entry("main"));
        let original = engine.analyze(SAMPLE_ELF).unwrap();
        let original = original
            .functions
            .iter()
            .find(|function| function.entry == mix);
        let untouched = c_text(original.unwrap().decompilation.as_ref().unwrap());

        let edit = variable(mix, "param_1", Some("seed"), Some("char *"));
        let changes = session.edit(&edit).unwrap();
        assert!(
            code(&changes, 0).contains("mix(char *seed,"),
            "{}",
            code(&changes, 0)
        );
        let signature = changes.functions[0].signature.as_ref().unwrap();
        let parameters = signature.parameters.as_ref().unwrap();
        assert_eq!(parameters.items[0].name, "seed");
        let caller = changes
            .functions
            .iter()
            .position(|change| change.entry == main);
        let caller = code(&changes, caller.expect("callers are decompiled again"));
        assert!(caller.contains("mix((char *)"), "{caller}");

        for (old, new, ty) in [
            ("missing", Some("x"), None),
            ("seed", Some("two words"), None),
            ("seed", Some("param_2"), None),
            ("seed", None, Some("request")),
        ] {
            let refused = session.edit(&variable(mix, old, new, ty));
            assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");
        }

        drop(session);
        let undone = engine.open(SAMPLE_ELF).unwrap().session.undo(1).unwrap();
        assert_eq!(code(&undone, 0), untouched);
        let mut session = engine.open(SAMPLE_ELF).unwrap().session;
        session.edit(&edit).unwrap();
        drop(session);

        let reopened = engine.analyze(SAMPLE_ELF).unwrap();
        let again = reopened
            .functions
            .iter()
            .find(|function| function.entry == mix);
        let again = c_text(again.unwrap().decompilation.as_ref().unwrap());
        assert_eq!(again, code(&changes, 0));
        assert_eq!(reopened.history.len(), 1);
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn one_edit_names_several_variables_from_the_same_code() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        let OpenedProgram {
            program,
            mut session,
        } = engine.open(SAMPLE_ELF).unwrap();
        let mut functions = program.functions.iter();
        let main = functions
            .find(|function| function.name == "main")
            .unwrap()
            .entry;
        let names = [
            ("uVar1", "picked"),
            ("uVar2", "uVar1"),
            ("param_1", "count"),
        ];
        let changes = names.map(|(variable, name)| VariableChange {
            variable: variable.into(),
            name: Some(name.into()),
            ty: None,
        });
        let edit = Edit::Variables {
            function: main,
            changes: changes.to_vec(),
        };
        let changes = session.edit(&edit).unwrap();
        let after = code(&changes, 0);
        assert!(after.contains("uVar1 = mix(count,picked);"), "{after}");

        let first = changes.history.clone();
        session
            .edit(&variable(main, "picked", Some("chosen"), None))
            .unwrap();
        let Some(HistoryChange::Made(first)) = first else {
            panic!("the edit is in the history");
        };
        let refused = session.undo(first.id);
        assert!(matches!(refused, Err(EditError::Refused(_))), "{refused:?}");
    }

    /// The lines without the numbers of unnamed variables, which change with each name given.
    /// Declarations are in the order of the names.
    fn unnumbered(code: &str) -> Vec<String> {
        let mut parts = code.split("Var");
        let first = parts.next().unwrap_or_default().to_owned();
        let code = parts.fold(first, |code, part| {
            code + "Var" + part.trim_start_matches(|c: char| c.is_ascii_digit())
        });
        let mut lines: Vec<_> = code.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    }

    #[test]
    #[cfg_attr(windows, ignore = "the worker is not built on Windows")]
    fn a_name_changes_nothing_else_and_can_be_taken_back() {
        let dir = tempdir().unwrap();
        let Some(engine) = test_engine(dir.path()) else {
            return;
        };
        for sample in ["sample-nopie", "sample-debug"] {
            let sample = SAMPLE_ELF.replace("sample-nopie", sample);
            let mut session = engine.open(&sample).unwrap().session;
            for function in engine.analyze(&sample).unwrap().functions {
                let before = function.decompilation.as_ref().unwrap();
                let Decompilation::Succeeded { lines, .. } = before else {
                    continue;
                };
                let tokens = lines.iter().flat_map(|line| &line.tokens);
                let names: BTreeSet<_> = tokens
                    .filter(|t| matches!(t.kind, TokenKind::Variable | TokenKind::Parameter))
                    .map(|t| (t.text.as_str(), t.kind == TokenKind::Variable))
                    .collect();
                for (name, is_local) in names {
                    let edit = variable(function.entry, name, Some("renamed"), None);
                    let changes = match session.edit(&edit) {
                        Ok(changes) => changes,
                        Err(why) => panic!("{} {name}: {why:?}", function.name),
                    };
                    let after = code(&changes, 0);
                    assert!(after.contains("renamed"), "{name}: {after}");
                    if is_local {
                        let same = unnumbered(&after.replace("renamed", name));
                        assert_eq!(same, unnumbered(&c_text(before)), "{name}");
                    }
                    let Some(HistoryChange::Made(made)) = changes.history else {
                        panic!("the edit is in the history");
                    };
                    let undone = session.undo(made.id).unwrap();
                    assert_eq!(code(&undone, 0), c_text(before), "{} {name}", function.name);
                }
            }
        }
    }
}

use reve_model::{Address, Function, Reference};

/// A function together with what its code refers to.
pub(crate) struct AnalyzedFunction {
    pub(crate) function: Function,
    pub(crate) references: Vec<Reference>,
    /// Jumps through tables whose size the code does not check.
    pub(crate) unbounded_switches: Vec<Address>,
}

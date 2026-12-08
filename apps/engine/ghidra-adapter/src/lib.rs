//! Rust types generated from the shared Protocol Buffers schema.
//!
//! These wire types are kept separate from `reve-model`; the adapter will
//! convert between them when it reads Ghidra's exported analysis result.

/// Types generated from `reve.engine.v1` in `apps/engine/ghidra-adapter/proto/engine.proto`.
pub mod proto {
    pub mod reve {
        pub mod engine {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/reve.engine.v1.rs"));
            }
        }
    }
}

/// Configuration for locating and running Ghidra Headless.
pub mod config;

/// Cooperative cancellation for a running Ghidra analysis.
pub mod cancellation;

/// Errors returned by the Ghidra adapter.
pub mod error;

/// Read Ghidra's protobuf export and convert it to the shared Rust model.
pub mod export;

/// Opening a binary in Ghidra: the program to show, and the Ghidra that edits it.
pub mod adapter;

/// A Ghidra process kept open on one binary's project, making the user's edits.
pub mod session;

/// The decompilations Ghidra sends after a program that came without them.
pub mod stream;

/// Where one binary's Ghidra projects live, and which one is kept.
pub(crate) mod project;

/// Launch Ghidra Headless with `Serve.java`, and wait on it.
pub(crate) mod headless;

pub use adapter::{GhidraAdapter, Opened};
pub use cancellation::CancellationToken;
pub use config::GhidraConfig;
pub use error::ParserError;
pub use session::{EditError, GhidraSession, Stopper};
pub use stream::{Decompilations, Outcome, Steer};

#[cfg(test)]
mod test_support;

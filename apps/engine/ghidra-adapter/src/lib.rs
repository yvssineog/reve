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

/// High-level Ghidra analysis operation.
pub mod adapter;

/// A Ghidra process kept open on one binary's project, making the user's edits.
pub mod session;

/// Per-analysis temporary project and export files.
pub(crate) mod job;

/// Launch and wait for Ghidra Headless.
pub(crate) mod headless;

pub use adapter::GhidraAdapter;
pub use cancellation::CancellationToken;
pub use config::GhidraConfig;
pub use error::ParserError;
pub use session::{EditError, GhidraSession, Stopper};

#[cfg(test)]
mod test_support;

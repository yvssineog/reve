//! Errors produced while validating or running a Ghidra analysis.

use std::{error::Error, fmt, io, path::PathBuf, process::ExitStatus, time::Duration};

use crate::{config::ConfigError, export::ExportError};

/// Top-level error returned by the Ghidra adapter.
#[derive(Debug)]
pub enum ParserError {
    /// The input binary does not exist or cannot be inspected.
    InputNotFound(PathBuf),
    /// The input exists but is not a regular file.
    InputNotFile(PathBuf),
    /// The Ghidra configuration is invalid.
    Configuration(ConfigError),
    /// Preparing or reading the binary's project directory failed.
    ProjectDirectory { path: PathBuf, source: io::Error },
    /// The Ghidra process could not be started.
    ProcessStart(io::Error),
    /// Capturing Ghidra's standard output or standard error failed.
    ProcessOutput(io::Error),
    /// Ghidra reported a non-success exit status.
    GhidraFailed {
        status: ExitStatus,
        stdout: String,
        stderr: String,
    },
    /// Ghidra did not finish before the configured timeout.
    TimedOut(Duration),
    /// The caller requested that the running Ghidra analysis stop.
    Cancelled,
    /// Reading or decoding Ghidra's protobuf export failed.
    Export(ExportError),
}

impl fmt::Display for ParserError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputNotFound(path) => {
                write!(
                    formatter,
                    "input binary does not exist or cannot be accessed: {}",
                    path.display()
                )
            }
            Self::InputNotFile(path) => {
                write!(formatter, "input binary is not a file: {}", path.display())
            }
            Self::Configuration(error) => {
                write!(formatter, "invalid Ghidra configuration: {error}")
            }
            Self::ProjectDirectory { path, source } => write!(
                formatter,
                "could not use the Ghidra project directory {}: {source}",
                path.display()
            ),
            Self::ProcessStart(error) => {
                write!(formatter, "could not start Ghidra Headless: {error}")
            }
            Self::ProcessOutput(error) => {
                write!(
                    formatter,
                    "could not capture Ghidra Headless output: {error}"
                )
            }
            Self::GhidraFailed {
                status,
                stdout,
                stderr,
            } => write!(
                formatter,
                "Ghidra Headless exited with {status}; stdout: {}; stderr: {}",
                stdout.trim(),
                stderr.trim()
            ),
            Self::TimedOut(timeout) => write!(
                formatter,
                "Ghidra analysis exceeded the timeout of {} seconds",
                timeout.as_secs_f64()
            ),
            Self::Cancelled => write!(formatter, "Ghidra analysis was cancelled"),
            Self::Export(error) => write!(formatter, "could not read Ghidra export: {error}"),
        }
    }
}

impl Error for ParserError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Configuration(error) => Some(error),
            Self::ProjectDirectory { source, .. }
            | Self::ProcessStart(source)
            | Self::ProcessOutput(source) => Some(source),
            Self::Export(error) => Some(error),
            Self::InputNotFound(_)
            | Self::InputNotFile(_)
            | Self::GhidraFailed { .. }
            | Self::TimedOut(_)
            | Self::Cancelled => None,
        }
    }
}

impl From<ConfigError> for ParserError {
    fn from(error: ConfigError) -> Self {
        Self::Configuration(error)
    }
}

impl From<ExportError> for ParserError {
    fn from(error: ExportError) -> Self {
        Self::Export(error)
    }
}

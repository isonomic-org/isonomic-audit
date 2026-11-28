// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What C2's lint crate takes from the rest of its repository, supplied
//! here so the copied source needs only its `use` paths changed.
//!
//! `comments/`, `iter.rs` and `lint.rs` are C2's own files (its common and
//! config crates) with the terminal-colour and argument-parser derives
//! removed. The rest is the small part of each API the linter calls.

#[rustfmt::skip]
pub mod comments;
#[rustfmt::skip]
pub mod iter;
#[rustfmt::skip]
pub mod lint;

thread_local! {
    static CAPTURE: std::cell::RefCell<Option<Capture>> = const { std::cell::RefCell::new(None) };
}

/// Where a run's JSON diagnostics go, and whether it renders them the
/// way C2's tests expect (line numbers blanked).
#[derive(Clone, Default)]
pub struct Capture {
    pub buffer: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    pub ui_testing: bool,
}

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.buffer.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs `f` with the linter's output captured on this thread.
pub fn with_capture<T>(capture: Capture, f: impl FnOnce() -> T) -> T {
    let before = CAPTURE.with(|c| c.replace(Some(capture)));
    let out = f();
    CAPTURE.with(|c| *c.borrow_mut() = before);
    out
}

/// The linter's JSON writer: the capture when one is set, else stderr.
pub fn output() -> Box<dyn std::io::Write + Send> {
    match CAPTURE.with(|c| c.borrow().clone()) {
        Some(capture) => Box::new(capture),
        None => Box::new(std::io::stderr()),
    }
}

pub fn ui_testing() -> bool {
    CAPTURE.with(|c| c.borrow().as_ref().is_some_and(|c| c.ui_testing))
}

/// Stands in for C2's error crate, on top of `anyhow`.
pub mod eyre {
    pub use anyhow::{Error as Report, Result, bail, ensure};
}

/// C2's common crate, as far as the linter uses it.
pub mod common {
    pub use super::comments;

    /// C2 prints a shell warning here; the analyzer logs it.
    macro_rules! sh_warn {
        ($($arg:tt)*) => {{
            tracing::warn!($($arg)*);
            Ok::<(), std::io::Error>(())
        }};
    }
    use alloy_primitives::{B256, U256, keccak256};
    pub(crate) use sh_warn;

    /// C2's `erc7201`: `keccak256(keccak256(id) - 1) & ~0xff`.
    pub fn erc7201(id: &str) -> B256 {
        let x = Into::<U256>::into(keccak256(id)) - U256::ONE;
        keccak256(B256::from(x)) & B256::from(!U256::from(0xff))
    }

    pub mod errors {
        use crate::host::eyre;

        /// C2's `convert_solar_errors`.
        pub fn convert_solar_errors(
            dcx: &solar::interface::diagnostics::DiagCtxt,
        ) -> eyre::Result<()> {
            match dcx.emitted_errors() {
                Some(Ok(())) => Ok(()),
                Some(Err(e)) if !e.is_empty() => {
                    eyre::bail!("solar reported errors:\n\n{e}");
                }
                _ if dcx.has_errors().is_err() => {
                    let n = dcx.err_count();
                    let plural = if n == 1 { "" } else { "s" };
                    eyre::bail!(
                        "solar reported {n} error{plural}; see the diagnostic{plural} printed above"
                    );
                }
                _ => Ok(()),
            }
        }
    }

    pub mod fs {
        use std::path::{Path, PathBuf};

        pub fn canonicalize_path(path: impl AsRef<Path>) -> std::io::Result<PathBuf> {
            path.as_ref().canonicalize()
        }
    }

    pub mod namespaced_storage {
        use crate::host::eyre::{self, Result};
        use solar::{
            ast::NatSpecKind,
            sema::{Gcx, hir},
        };

        const ANNOTATION: &str = "erc7201";

        /// C2's `storage_namespace`: the ERC-7201 namespace declared by a
        /// struct's `@custom:storage-location` tag.
        pub fn storage_namespace<'a>(
            gcx: Gcx<'a>,
            strukt: &hir::Struct<'_>,
        ) -> Result<Option<&'a str>> {
            let mut namespace = None;
            for doc in gcx.hir.doc(strukt.doc).ast_comments().iter() {
                for tag in doc.natspec.iter() {
                    if let NatSpecKind::Custom { name } = tag.kind
                        && name.as_str() == "storage-location"
                        && let Some(id) = parse_namespace(tag.content())?
                        && namespace.replace(id).is_some()
                    {
                        eyre::bail!("multiple ERC-7201 annotations on struct `{}`", strukt.name);
                    }
                }
            }
            Ok(namespace)
        }

        fn parse_namespace(annotation: &str) -> Result<Option<&str>> {
            let annotation = annotation.trim();
            let Some(id) = annotation.strip_prefix("erc7201:") else {
                eyre::ensure!(
                    annotation.split_whitespace().next() != Some(ANNOTATION),
                    "expected `erc7201:<namespace>` storage location"
                );
                return Ok(None);
            };
            eyre::ensure!(
                !id.is_empty() && !id.contains(char::is_whitespace),
                "ERC-7201 namespace must be nonempty and contain no whitespace"
            );
            Ok(Some(id))
        }
    }
}

/// C2's config crate, as far as the linter uses it.
pub mod config {
    pub use super::lint;

    /// When lint output fails the run. The analyzer never exits on it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum DenyLevel {
        #[default]
        Never,
        Warnings,
        Notes,
    }
}

/// The project-layout types the linter takes from C2's compiler crate.
pub mod compilers {
    use std::path::{Path, PathBuf};

    pub trait Language: Send + Sync {}

    pub mod solc {
        #[derive(Clone, Copy, Debug, Default)]
        pub struct SolcLanguage;
        impl super::Language for SolcLanguage {}
    }

    /// Where a project keeps its tests and scripts: most lints skip both.
    #[derive(Clone, Debug)]
    pub struct ProjectPathsConfig {
        pub root: PathBuf,
        pub tests: PathBuf,
        pub scripts: PathBuf,
    }

    impl ProjectPathsConfig {
        pub fn new(root: PathBuf, tests: &str, scripts: &str) -> Self {
            Self { tests: root.join(tests), scripts: root.join(scripts), root }
        }

        pub fn is_test_or_script(&self, path: &Path) -> bool {
            path.starts_with(&self.tests) || path.starts_with(&self.scripts)
        }
    }
}

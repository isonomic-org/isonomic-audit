// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs C2's linter over a set of files in-process and returns its JSON
//! diagnostics. This is the part of C2's lint command the analyzer needs:
//! no compiler download, no build, imports resolved by C1 from the
//! project's remappings and include paths.

use std::io;
use std::path::{Path, PathBuf};

use solar::interface::config::{CompileOpts, ErrorFormat, ImportRemapping};
use solar::interface::diagnostics::{JsonEmitter, SilentEmitter};
use solar::interface::source_map::FileLoader;
use solar::interface::{ColorChoice, Session};

use crate::host::compilers::ProjectPathsConfig;
use crate::host::config::DenyLevel;
use crate::host::config::lint::{LintSpecificConfig, Severity};
use crate::host::{Capture, with_capture};
use crate::linter::Linter;
use crate::sol::{SolLint, SolidityLinter};
use crate::syntax_lints::SYNTAX_LINTS;
use solar_lint::{Lint as _, LintRunContext, run_lints};

/// One lint run. Paths are absolute.
#[derive(Clone, Debug)]
pub struct Options {
    pub paths: ProjectPathsConfig,
    pub remappings: Vec<ImportRemapping>,
    pub include_paths: Vec<PathBuf>,
    /// `None` runs every severity.
    pub severity: Option<Vec<Severity>>,
    /// Lint IDs to run alone; bypasses `severity`, as in C2.
    pub only: Option<Vec<String>>,
    pub exclude: Vec<String>,
    pub lint_specific: LintSpecificConfig,
    pub report_unused_suppressions: bool,
    /// Render as C2's tests expect.
    pub ui_testing: bool,
    /// A canonical directory no read may leave: a source or an import
    /// that resolves outside it, through `..`, an absolute path or a
    /// symbolic link, is treated as missing. `None` reads anything.
    pub boundary: Option<PathBuf>,
}

impl Options {
    /// C2's defaults: high, medium and low; `test/` and `script/`.
    pub fn new(root: PathBuf) -> Self {
        Options {
            paths: ProjectPathsConfig::new(root, "test", "script"),
            remappings: Vec::new(),
            include_paths: Vec::new(),
            severity: Some(vec![Severity::High, Severity::Med, Severity::Low]),
            only: None,
            exclude: Vec::new(),
            lint_specific: LintSpecificConfig::default(),
            report_unused_suppressions: false,
            ui_testing: false,
            boundary: None,
        }
    }
}

/// The largest source file a confined run reads.
pub const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// Reads regular files under `root` only, up to [`MAX_SOURCE_BYTES`].
struct Confined {
    root: PathBuf,
}

impl Confined {
    fn inside(&self, path: &Path) -> io::Result<PathBuf> {
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&self.root) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "outside the scanned directory"));
        }
        Ok(canonical)
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let bytes = read_capped(&self.inside(path)?, MAX_SOURCE_BYTES)?;
        if too_deep(&bytes) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "nesting too deep"));
        }
        Ok(bytes)
    }
}

/// A regular file's bytes, if there are at most `cap` of them.
pub(crate) fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut bytes = Vec::new();
    // The length can change after a check of it; the cap holds regardless.
    io::Read::read_to_end(&mut io::Read::take(std::fs::File::open(path)?, cap + 1), &mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(bytes)
}

/// The deepest nesting of brackets, and the longest run of array suffixes,
/// a source may have. No contract comes near either.
const MAX_NESTING: usize = 256;

/// Whether a source nests deeper than [`MAX_NESTING`]. C1 walks types by
/// recursion, so a type nested tens of thousands deep would end the
/// process. This is a cheap first refusal of the plain cases, not the
/// guard: the guard is the process each run gets (`worker.rs`).
fn too_deep(src: &[u8]) -> bool {
    let (mut depth, mut suffixes, mut after_close) = (0usize, 0usize, false);
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        i += 1;
        match c {
            b'/' if src.get(i) == Some(&b'/') => {
                let end = src[i..].iter().position(|&b| b == b'\n' || b == b'\r');
                i += end.unwrap_or(src.len() - i);
            }
            b'/' if src.get(i) == Some(&b'*') => {
                let rest = &src[i + 1..];
                i += 1 + rest.windows(2).position(|w| w == b"*/").map_or(rest.len(), |p| p + 2);
            }
            b'"' | b'\'' => {
                while i < src.len() && src[i] != c {
                    i += if src[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                after_close = false;
            }
            b'(' | b'{' | b'[' => {
                suffixes = if c == b'[' && after_close { suffixes + 1 } else { 0 };
                depth += 1;
                after_close = false;
                if depth > MAX_NESTING || suffixes > MAX_NESTING {
                    return true;
                }
            }
            b')' | b'}' | b']' => {
                depth = depth.saturating_sub(1);
                after_close = c == b']';
            }
            c if c.is_ascii_whitespace() => {}
            _ => after_close = false,
        }
    }
    false
}

impl FileLoader for Confined {
    fn canonicalize_path(&self, path: &Path) -> io::Result<PathBuf> {
        self.inside(path)
    }

    fn load_stdin(&self) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no standard input"))
    }

    fn load_file(&self, path: &Path) -> io::Result<String> {
        String::from_utf8(self.read(path)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn load_binary_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.read(path)
    }
}

fn confine(session: &Session, o: &Options) {
    if let Some(root) = &o.boundary {
        session.source_map().set_file_loader(Confined { root: root.clone() });
    }
}

/// What a run produced: the JSON diagnostics, one per line, and the error
/// that stopped it, if one did (the diagnostics before it are kept).
#[derive(Debug, Default)]
pub struct Output {
    pub json: Vec<u8>,
    pub error: Option<String>,
}

fn parse(ids: &[String]) -> Result<Vec<SolLint>, String> {
    ids.iter().map(|s| s.parse::<SolLint>().map_err(|e| e.to_string())).collect()
}

pub fn lint(input: &[PathBuf], o: &Options) -> Output {
    let capture = Capture { ui_testing: o.ui_testing, ..Capture::default() };
    let buffer = capture.buffer.clone();
    let error = with_capture(capture.clone(), || run(input, o, capture)).err();
    let json = std::mem::take(&mut *buffer.lock().unwrap_or_else(|e| e.into_inner()));
    Output { json, error }
}

fn run(input: &[PathBuf], o: &Options, capture: Capture) -> Result<(), String> {
    // C2: `--only-lint` bypasses the severity filter and the exclusions.
    let (include, exclude, severity) = match &o.only {
        Some(only) => (Some(parse(only)?), None, None),
        None => (None, Some(parse(&o.exclude)?), o.severity.clone().filter(|s| !s.is_empty())),
    };
    let linter = SolidityLinter::new(o.paths.clone())
        .with_json_emitter(true)
        .with_json_emitter_stdout(true)
        .with_description(true)
        .with_lints(include)
        .without_lints(exclude)
        .with_severity(severity)
        .with_report_unused_suppressions(o.report_unused_suppressions)
        .with_lint_specific(&o.lint_specific);

    let opts = CompileOpts { error_format: ErrorFormat::RustcJson, ..Default::default() };
    let session = Session::builder().opts(opts).build();
    confine(&session, o);
    let emitter = JsonEmitter::new(
        Box::new(std::io::BufWriter::new(capture)),
        session.clone_source_map(),
        ColorChoice::Never,
    )
    .rustc_like(true)
    .ui_testing(o.ui_testing);
    session.dcx.set_emitter(Box::new(emitter));
    let mut compiler = solar::sema::Compiler::new(session);

    compiler.enter_mut(|compiler| -> Result<(), String> {
        let mut pcx = compiler.parse();
        pcx.dcx().set_allowed_diagnostic_codes(["5333".into()]);
        pcx.file_resolver.set_base_path(&o.paths.root);
        pcx.file_resolver.set_current_dir(&o.paths.root);
        for r in &o.remappings {
            pcx.file_resolver.add_import_remapping(r.clone());
        }
        pcx.file_resolver.add_include_paths(o.include_paths.iter().cloned());
        pcx.set_resolve_imports(true);
        let loaded = pcx.load_files(input);
        pcx.parse();
        loaded.map_err(|_| "a source file could not be loaded".to_owned())
    })?;
    linter.lint(input, DenyLevel::Never, &mut compiler).map_err(|e| e.to_string())
}

/// The syntax-level lints alone, for files whose imports cannot be resolved
/// (spec 5.10): each file is parsed on its own, nothing is imported, and
/// only the lints C2 runs on the syntax tree are created, so no lint reads
/// the incomplete semantic model.
pub fn lint_syntax(input: &[PathBuf], o: &Options) -> Output {
    let capture = Capture { ui_testing: o.ui_testing, ..Capture::default() };
    let buffer = capture.buffer.clone();
    let error = with_capture(capture.clone(), || run_syntax(input, o, capture)).err();
    let json = std::mem::take(&mut *buffer.lock().unwrap_or_else(|e| e.into_inner()));
    Output { json, error }
}

/// The syntax-level lints the options select.
fn syntax_selection(o: &Options) -> Result<Vec<SolLint>, String> {
    let all = parse(&SYNTAX_LINTS.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())?;
    let excluded = parse(&o.exclude)?;
    Ok(all
        .into_iter()
        .filter(|lint| match &o.only {
            Some(only) => only.iter().any(|id| id == lint.id()),
            None => {
                o.severity.as_ref().is_none_or(|s| s.is_empty() || s.contains(&lint.severity()))
                    && !excluded.contains(lint)
            }
        })
        .collect())
}

fn run_syntax(input: &[PathBuf], o: &Options, capture: Capture) -> Result<(), String> {
    let selected = syntax_selection(o)?;
    if selected.is_empty() {
        return Ok(());
    }
    let linter = SolidityLinter::new(o.paths.clone())
        .with_description(true)
        .with_lints(Some(selected))
        .with_lint_specific(&o.lint_specific);
    let opts = CompileOpts { error_format: ErrorFormat::RustcJson, ..Default::default() };
    let session = Session::builder().opts(opts).build();
    confine(&session, o);
    // Errors from the missing imports are expected and not reported.
    session.dcx.set_emitter(Box::new(SilentEmitter::new_boxed(None)));
    let mut compiler = solar::sema::Compiler::new(session);
    compiler.enter_mut(|compiler| {
        let mut pcx = compiler.parse();
        pcx.dcx().set_allowed_diagnostic_codes(["5333".into()]);
        pcx.set_resolve_imports(false);
        let _ = pcx.load_files(input);
        pcx.parse();
        let _ = compiler.lower_asts();
    });
    let emitter = JsonEmitter::new(
        Box::new(std::io::BufWriter::new(capture)),
        compiler.sess().clone_source_map(),
        ColorChoice::Never,
    )
    .rustc_like(true)
    .ui_testing(o.ui_testing);
    compiler.dcx().set_emitter(Box::new(emitter));
    compiler.enter(|compiler| {
        let context = LintRunContext {
            gcx: compiler.gcx(),
            targets: input,
            with_description: true,
            with_ansi_help: false,
        };
        run_lints(&linter.to_suite(), context).map(|_| ()).map_err(|e| e.to_string())
    })
}

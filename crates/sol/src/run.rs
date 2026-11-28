// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs C2's linter over a set of files in-process and returns its JSON
//! diagnostics. This is the part of C2's lint command the analyzer needs:
//! no compiler download, no build, imports resolved by C1 from the
//! project's remappings and include paths.

use std::path::PathBuf;

use solar::interface::config::{CompileOpts, ErrorFormat, ImportRemapping};
use solar::interface::diagnostics::JsonEmitter;
use solar::interface::{ColorChoice, Session};

use crate::host::compilers::ProjectPathsConfig;
use crate::host::config::DenyLevel;
use crate::host::config::lint::{LintSpecificConfig, Severity};
use crate::host::{Capture, with_capture};
use crate::linter::Linter;
use crate::sol::{SolLint, SolidityLinter};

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
        }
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

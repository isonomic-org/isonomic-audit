// Copied from C2 (THIRD_PARTY_NOTICES.md) at 4be7c860532e: crates/lint/src/sol/mod.rs
// Copyright the C2 contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::linter::{Lint, LintPolicy, Linter};
use crate::host::common::{
    comments::{
        Comments,
        inline_config::{InlineConfig, InlineConfigItem},
    },
    errors::convert_solar_errors,
    fs::canonicalize_path,
    sh_warn,
};
use crate::host::compilers::{ProjectPathsConfig, solc::SolcLanguage};
use crate::host::config::{
    DenyLevel,
    lint::{LintSpecificConfig, Severity},
};
use solar::{
    ast,
    interface::{
        ColorChoice, Session,
        diagnostics::{HumanEmitter, JsonEmitter, Level, SilentEmitter},
    },
    sema::Compiler,
};
use solar_lint::{LintRegistry, LintRunContext, LintRunError, LintSource, LintSuite, run_lints};
use std::{
    collections::{HashMap, hash_map::Entry},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, LazyLock},
};
use thiserror::Error;

#[macro_use]
pub mod macros;

pub mod analysis;
pub mod codesize;
pub mod gas;
pub mod high;
pub mod info;
pub mod low;
pub mod med;
pub mod naming;

// C3's detectors ported onto this framework (Isonomic addition).
#[path = "../c3/mod.rs"]
pub mod c3;

// The hook through which another crate adds lints (Isonomic addition).
#[path = "../extension.rs"]
pub mod extension;

/// Every registered lint, in severity-group order.
fn c2_lints() -> impl Iterator<Item = &'static SolLint> {
    [
        high::REGISTERED_LINTS,
        med::REGISTERED_LINTS,
        low::REGISTERED_LINTS,
        info::REGISTERED_LINTS,
        gas::REGISTERED_LINTS,
        codesize::REGISTERED_LINTS,
    ]
    .into_iter()
    .flatten()
}

/// C2's lints and the C3 ports.
fn all_lints() -> impl Iterator<Item = &'static SolLint> {
    c2_lints().chain(c3::REGISTERED_LINTS).chain(extension::lints())
}

static ALL_REGISTERED_LINTS: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| all_lints().map(|lint| lint.id).collect());

static DEFAULT_LINT_SPECIFIC_CONFIG: LazyLock<LintSpecificConfig> =
    LazyLock::new(LintSpecificConfig::default);

struct OwnedLintPolicy {
    inline: Option<Arc<InlineConfig<Vec<String>>>>,
    active: Arc<Vec<&'static str>>,
    sources: Option<Arc<Vec<SourceLintPolicy>>>,
}

struct SourceLintPolicy {
    file: Arc<solar::interface::source_map::SourceFile>,
    inline: Arc<InlineConfig<Vec<String>>>,
    active: Vec<&'static str>,
}

impl LintPolicy for OwnedLintPolicy {
    fn is_lint_enabled(&self, id: &str) -> bool {
        self.active.contains(&id)
    }

    fn is_lint_suppressed(&self, id: &str, span: solar::interface::Span) -> bool {
        if !span.is_dummy()
            && let Some(sources) = &self.sources
        {
            // Late passes can follow inheritance or calls into another file. Apply the policy of
            // the file that owns the diagnostic span, not the file whose visitor emitted it.
            let source = sources
                .partition_point(|source| source.file.start_pos <= span.lo())
                .checked_sub(1)
                .map(|idx| &sources[idx])
                .filter(|source| source.file.contains(span.lo()));
            return source.is_none_or(|source| {
                !source.active.contains(&id) || source.inline.is_id_disabled(span, id)
            });
        }
        self.inline.as_ref().is_some_and(|inline| inline.is_id_disabled(span, id))
    }
}

/// A reusable collection of Forge lint passes and policy.
#[derive(Clone)]
pub struct ForgeLintSuite {
    path_config: ProjectPathsConfig,
    severity: Option<Vec<Severity>>,
    lints_included: Option<Vec<SolLint>>,
    lints_excluded: Option<Vec<SolLint>>,
    registry: Arc<LintRegistry>,
    sources: Option<Arc<Vec<SourceLintPolicy>>>,
    run_active: Option<Arc<Vec<&'static str>>>,
}

impl std::fmt::Debug for ForgeLintSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeLintSuite")
            .field("path_config", &self.path_config)
            .field("severity", &self.severity)
            .field("lints_included", &self.lints_included)
            .field("lints_excluded", &self.lints_excluded)
            .finish_non_exhaustive()
    }
}

impl ForgeLintSuite {
    fn include_lint(&self, lint: SolLint) -> bool {
        self.severity.as_ref().is_none_or(|sev| sev.contains(&lint.severity()))
            && self.lints_included.as_ref().is_none_or(|incl| incl.contains(&lint))
            && self.lints_excluded.as_ref().is_none_or(|excl| !excl.contains(&lint))
    }

    fn active_lints(&self, path: Option<&Path>) -> Vec<&'static str> {
        all_lints()
            .filter(|lint| {
                self.include_lint(**lint)
                    && path.is_none_or(|path| {
                        !self.path_config.is_test_or_script(path)
                            || matches!(
                                lint.id,
                                "unsafe-cheatcode" | "environment-read-across-mutation"
                            )
                    })
            })
            .map(|lint| lint.id)
            .collect()
    }
}

impl LintSuite for ForgeLintSuite {
    fn registry(&self) -> &LintRegistry {
        &self.registry
    }

    fn source_policy(&self, source: LintSource<'_, '_>) -> Arc<dyn LintPolicy> {
        let inline = self
            .sources
            .as_ref()
            .and_then(|sources| {
                sources
                    .binary_search_by_key(&source.file.start_pos, |source| source.file.start_pos)
                    .ok()
                    .map(|idx| sources[idx].inline.clone())
            })
            .unwrap_or_else(|| {
                let comments =
                    Comments::new(source.file, source.session.source_map(), false, false, None);
                Arc::new(parse_inline_config(source.session, &comments, source.ast))
            });
        Arc::new(OwnedLintPolicy {
            inline: Some(inline),
            active: self
                .run_active
                .clone()
                .unwrap_or_else(|| Arc::new(self.active_lints(Some(source.path)))),
            sources: self.sources.clone(),
        })
    }

    fn project_policy(&self) -> Arc<dyn LintPolicy> {
        Arc::new(OwnedLintPolicy {
            inline: None,
            active: Arc::new(self.active_lints(None)),
            sources: None,
        })
    }
}

/// Linter implementation to analyze Solidity source code responsible for identifying
/// vulnerabilities gas optimizations, and best practices.
#[derive(Debug)]
pub struct SolidityLinter<'a> {
    path_config: ProjectPathsConfig,
    severity: Option<Vec<Severity>>,
    lints_included: Option<Vec<SolLint>>,
    lints_excluded: Option<Vec<SolLint>>,
    with_description: bool,
    with_json_emitter: bool,
    json_emitter_stdout: bool,
    report_unused_suppressions: bool,
    // lint-specific configuration
    lint_specific: &'a LintSpecificConfig,
}

impl<'a> SolidityLinter<'a> {
    pub fn new(path_config: ProjectPathsConfig) -> Self {
        Self {
            path_config,
            with_description: true,
            severity: None,
            lints_included: None,
            lints_excluded: None,
            with_json_emitter: false,
            json_emitter_stdout: false,
            report_unused_suppressions: false,
            lint_specific: &DEFAULT_LINT_SPECIFIC_CONFIG,
        }
    }

    pub fn with_severity(mut self, severity: Option<Vec<Severity>>) -> Self {
        self.severity = severity;
        self
    }

    pub fn with_lints(mut self, lints: Option<Vec<SolLint>>) -> Self {
        self.lints_included = lints;
        self
    }

    pub fn without_lints(mut self, lints: Option<Vec<SolLint>>) -> Self {
        self.lints_excluded = lints;
        self
    }

    pub const fn with_description(mut self, with: bool) -> Self {
        self.with_description = with;
        self
    }

    pub const fn with_json_emitter(mut self, with: bool) -> Self {
        self.with_json_emitter = with;
        self
    }

    pub const fn with_json_emitter_stdout(mut self, with: bool) -> Self {
        self.json_emitter_stdout = with;
        self
    }

    pub const fn with_report_unused_suppressions(mut self, with: bool) -> Self {
        self.report_unused_suppressions = with;
        self
    }

    pub const fn with_lint_specific(mut self, lint_specific: &'a LintSpecificConfig) -> Self {
        self.lint_specific = lint_specific;
        self
    }

    /// Returns an owned lint suite suitable for CLI or LSP execution.
    pub fn to_suite(&self) -> ForgeLintSuite {
        let lint_specific = Arc::new(self.lint_specific.clone());
        let mut registry = LintRegistry::new();
        high::register_lints(&mut registry, &lint_specific);
        med::register_lints(&mut registry, &lint_specific);
        low::register_lints(&mut registry, &lint_specific);
        info::register_lints(&mut registry, &lint_specific);
        gas::register_lints(&mut registry, &lint_specific);
        codesize::register_lints(&mut registry, &lint_specific);
        c3::register_lints(&mut registry, &lint_specific);
        extension::register(&mut registry, &lint_specific);

        ForgeLintSuite {
            path_config: self.path_config.clone(),
            severity: self.severity.clone(),
            lints_included: self.lints_included.clone(),
            lints_excluded: self.lints_excluded.clone(),
            registry: Arc::new(registry),
            sources: None,
            run_active: None,
        }
    }
}

impl<'a> Linter for SolidityLinter<'a> {
    type Language = SolcLanguage;
    type Lint = SolLint;

    fn lint(
        &self,
        input: &[PathBuf],
        deny: DenyLevel,
        compiler: &mut Compiler,
    ) -> crate::host::eyre::Result<()> {
        convert_solar_errors(compiler.dcx())?;

        // Cache diagnostic count before linting to isolate from the build phase.
        let mut warn_count_before = compiler.dcx().warn_count();
        let mut note_count_before = compiler.dcx().note_count();

        let ui_testing = crate::host::ui_testing();

        let sm = compiler.sess().clone_source_map();
        let prev_emitter = compiler.dcx().set_emitter(if self.with_json_emitter {
            let writer: Box<dyn std::io::Write + Send> =
                Box::new(std::io::BufWriter::new(crate::host::output()));
            let json_emitter = JsonEmitter::new(writer, sm, ColorChoice::Never)
                .rustc_like(true)
                .ui_testing(ui_testing);
            Box::new(json_emitter)
        } else {
            Box::new(HumanEmitter::stderr(Default::default()).source_map(Some(sm)))
        });
        let sess = compiler.sess_mut();
        sess.dcx.set_flags_mut(|f| f.track_diagnostics = false);
        if ui_testing {
            sess.opts.unstable.ui_testing = true;
            sess.reconfigure();
        }

        // Solar's supported version does not constrain projects linted by Foundry.
        compiler.dcx().set_allowed_diagnostic_codes(["5333".into()]);
        compiler.enter_mut(|compiler| -> crate::host::eyre::Result<()> {
            if compiler.gcx().stage() < Some(solar::config::CompilerStage::Lowering) {
                let _ = compiler.lower_asts();
            }
            convert_solar_errors(compiler.dcx())?;
            if compiler.gcx().stage() < Some(solar::config::CompilerStage::Analysis) {
                // Typeck is used as a data source for lints. Its diagnostics are still
                // experimental and should not leak into `forge lint` output.
                let prev_emitter =
                    compiler.dcx().set_emitter(Box::new(SilentEmitter::new_boxed(None)));
                let _ = compiler.analysis();
                compiler.dcx().set_emitter(prev_emitter);
            }
            warn_count_before = compiler.dcx().warn_count();
            note_count_before = compiler.dcx().note_count();

            let gcx = compiler.gcx();
            let mut suite = self.to_suite();
            let mut targets = Vec::with_capacity(input.len());
            let mut sources = Vec::<SourceLintPolicy>::with_capacity(input.len());
            let mut seen_sources = HashMap::<_, usize>::new();
            for path in input {
                let path = self.path_config.root.join(path);
                // Sources are loaded under canonical paths, so resolve symlinks for the lookup
                // but keep the given path for lint policy.
                let canonical = canonicalize_path(&path).unwrap_or_else(|_| path.clone());
                let Some((_, source)) = gcx.get_ast_source(&canonical) else {
                    // Issue a warning rather than panicking when some input files use old
                    // Solidity versions that Solar does not support.
                    _ = sh_warn!("AST source not found for {}", path.display());
                    continue;
                };
                let active = suite.active_lints(Some(&path));
                // Inputs that resolve to the same source share one target with their combined
                // lints.
                match seen_sources.entry(source.file.start_pos) {
                    Entry::Occupied(entry) => {
                        let policy = &mut sources[*entry.get()];
                        for id in active {
                            if !policy.active.contains(&id) {
                                policy.active.push(id);
                            }
                        }
                        continue;
                    }
                    Entry::Vacant(entry) => _ = entry.insert(sources.len()),
                }
                let ast = source.ast.as_ref().expect("AST source has an AST");
                let comments =
                    Comments::new(&source.file, gcx.sess.source_map(), false, false, None);
                sources.push(SourceLintPolicy {
                    file: source.file.clone(),
                    inline: Arc::new(parse_inline_config(gcx.sess, &comments, ast)),
                    active,
                });
                targets.push(canonical);
            }
            sources.sort_unstable_by_key(|source| source.file.start_pos);
            suite.run_active = Some(Arc::new(
                suite
                    .active_lints(None)
                    .into_iter()
                    .filter(|id| sources.iter().any(|source| source.active.contains(id)))
                    .collect(),
            ));
            suite.sources = Some(Arc::new(sources));
            run_lints(
                &suite,
                LintRunContext {
                    gcx,
                    targets: &targets,
                    with_description: self.with_description,
                    with_ansi_help: !self.with_json_emitter,
                },
            )
            .unwrap_or_else(|error| match error {
                LintRunError::MissingAstSource(path) => {
                    unreachable!("prevalidated AST source missing for {}", path.display())
                }
                LintRunError::MissingAst(path) => {
                    panic!("AST missing for {}", path.display())
                }
                LintRunError::MissingHir(path) => {
                    panic!("HIR source not found for {}", path.display())
                }
                error => panic!("lint run failed: {error}"),
            });

            if self.report_unused_suppressions
                && let Some(sources) = &suite.sources
            {
                for source in sources.iter() {
                    for (span, id) in source.inline.unused_suppressions(&source.active) {
                        gcx.sess
                            .dcx
                            .warn(format!("unused lint suppression for '{id}'"))
                            .span(span)
                            .emit();
                    }
                }
            }

            Ok(())
        })?;

        let sess = compiler.sess_mut();
        sess.dcx.set_emitter(prev_emitter);
        if ui_testing {
            sess.opts.unstable.ui_testing = false;
            sess.reconfigure();
        }

        let lint_warn_count = compiler.dcx().warn_count().saturating_sub(warn_count_before);
        let lint_note_count = compiler.dcx().note_count().saturating_sub(note_count_before);

        let (w, n) = (lint_warn_count, lint_note_count);
        let denied = match deny {
            DenyLevel::Warnings if w > 0 && n > 0 => {
                format!("{w} linter warning(s); {n} note(s) were also emitted")
            }
            DenyLevel::Warnings if w > 0 => format!("{w} linter warning(s)"),
            DenyLevel::Notes if w > 0 && n > 0 => format!("{w} linter warning(s) and {n} note(s)"),
            DenyLevel::Notes if w > 0 => format!("{w} linter warning(s)"),
            DenyLevel::Notes if n > 0 => format!("{n} linter note(s)"),
            _ => return Ok(()),
        };
        Err(DeniedLintDiagnostics(format!(
            "aborting due to {denied}
"
        ))
        .into())
    }
}

fn parse_inline_config<'ast>(
    sess: &Session,
    comments: &Comments,
    ast: &'ast ast::SourceUnit<'ast>,
) -> InlineConfig<Vec<String>> {
    let items = comments.iter().filter_map(|comment| {
        let mut item = comment.lines.first()?.as_str();
        if let Some(prefix) = comment.prefix() {
            item = item.strip_prefix(prefix).unwrap_or(item);
        }
        if let Some(suffix) = comment.suffix() {
            item = item.strip_suffix(suffix).unwrap_or(item);
        }
        let item = item.trim_start().strip_prefix("forge-lint:")?.trim();
        let span = comment.span;
        match InlineConfigItem::parse(item, &ALL_REGISTERED_LINTS) {
            Ok(item) => Some((span, item)),
            Err(e) => {
                sess.dcx.warn(e.to_string()).span(span).emit();
                None
            }
        }
    });

    InlineConfig::from_ast(items, ast, sess.source_map())
}

#[derive(Error, Debug)]
pub enum SolLintError {
    #[error("Unknown lint ID: {0}")]
    InvalidId(String),
}

#[derive(Error, Debug)]
#[error("{0}")]
pub struct DeniedLintDiagnostics(String);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct SolLint {
    id: &'static str,
    description: &'static str,
    help: &'static str,
    severity: Severity,
}

impl SolLint {
    pub const fn severity(self) -> Severity {
        self.severity
    }
}

impl Lint for SolLint {
    fn id(&self) -> &'static str {
        self.id
    }
    fn level(&self) -> Level {
        self.severity.into()
    }
    fn description(&self) -> &'static str {
        self.description
    }
    fn help(&self) -> &'static str {
        self.help
    }
}

impl FromStr for SolLint {
    type Err = SolLintError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        all_lints()
            .find(|lint| lint.id == value)
            .copied()
            .ok_or_else(|| SolLintError::InvalidId(value.to_string()))
    }
}

include!("mod_parts/part1.rs");

// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tool specs the model sees.

use isonomic_audit_model::protocol::ToolSpec;
use serde_json::{Value, json};

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> ToolSpec {
    ToolSpec {
        name: name.to_owned(),
        description: Some(description.to_owned()),
        input_schema: json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        }),
        strict: None,
    }
}

fn path(what: &str) -> Value {
    json!({"type": "string", "description": format!("{what}, relative to the project root")})
}

fn line(what: &str) -> Value {
    json!({"type": "integer", "minimum": 1, "description": what})
}

pub(super) fn specs() -> Vec<ToolSpec> {
    vec![
        tool(
            "read_file",
            "Read a file in the project, with line numbers. Without a range it returns the \
             first lines; pass start and end (1-based, inclusive) for more.",
            json!({"path": path("File path"), "start": line("First line"), "end": line("Last line")}),
            &["path"],
        ),
        tool(
            "search",
            "Search project files for a regular expression (Rust regex syntax). Returns \
             path:line: text for each match. glob limits the files searched.",
            json!({
                "pattern": {"type": "string", "description": "Regular expression"},
                "glob": {"type": "string", "description": "File glob such as src/**/*.ts"},
            }),
            &["pattern"],
        ),
        tool(
            "find_files",
            "List project files whose path matches a glob, such as **/*.rs.",
            json!({"glob": {"type": "string", "description": "File glob"}}),
            &["glob"],
        ),
        tool(
            "list_dir",
            "List one directory. Directories end in /, symbolic links in @.",
            json!({"path": path("Directory path; empty for the root")}),
            &[],
        ),
        tool(
            "git_log",
            "Recent commits that touched a path: hash, date, author, subject.",
            json!({"path": path("File or directory path")}),
            &["path"],
        ),
        tool(
            "git_show",
            "A file as it was at a revision (a commit hash, a branch, HEAD~1).",
            json!({"rev": {"type": "string", "description": "Revision"}, "path": path("File path")}),
            &["rev", "path"],
        ),
        tool(
            "git_blame",
            "Who last changed each line in a range of a file.",
            json!({"path": path("File path"), "start": line("First line"), "end": line("Last line")}),
            &["path", "start", "end"],
        ),
        tool(
            "sol_entry_points",
            "List the Solidity entry points under a path: every non-view, non-pure external \
             or public function with a body, plus receive and fallback, with its modifiers, \
             as path:line: Contract.header. [abstract] marks functions of abstract contracts \
             (entry points of every contract that inherits them unless overridden), [library] \
             library functions. Paths containing /interfaces/ or /mock/ are skipped.",
            json!({"path": path("A .sol file or a directory; empty for the root")}),
            &[],
        ),
    ]
}

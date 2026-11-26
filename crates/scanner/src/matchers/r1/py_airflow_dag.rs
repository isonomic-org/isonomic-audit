// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-airflow-dag.ts`.
// generated

use crate::prelude::*;

pub struct PyAirflowDag;

impl Matcher for PyAirflowDag {
    fn slug(&self) -> &str {
        "py-airflow-dag"
    }

    fn description(&self) -> &str {
        "Airflow DAGs and operators — sensitive prod surface (gated on Airflow)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/dags/**/*.py", "**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["airflow"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "dag = DAG(\"my_dag_id\", default_args=default_args, schedule=\"@daily\")",
            "with DAG('etl_pipeline', start_date=datetime(2024, 1, 1)) as dag:",
            "bash_command = \"echo {{ params.x }}\",",
            "task = BashOperator(task_id=\"echo\", bash_command=\"echo hi\")",
            "op = PythonOperator(task_id=\"run\", python_callable=run)",
            "op = DockerOperator(task_id=\"d\", image=\"python:3.11\")",
            "op = PostgresOperator(task_id=\"q\", sql=\"SELECT 1\")",
            "op = S3Operator(task_id=\"upload\")",
            "op = HTTPOperator(task_id=\"call\")",
            "query = \"SELECT * FROM t WHERE d='{{ ds }}'\"",
            "bash_command = f\"echo {payload}\"",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-airflow-dag",
            &[
                (jre!(r#"\bDAG\s*\(\s*['"]"#), "DAG('id', ...) declaration"),
                (jre!(r"\b@dag\b\s*\("), "@dag decorator (TaskFlow API)"),
                (
                    jre!(r"\b(?:Bash|Python|Docker|Postgres|S3|HTTP)Operator\s*\("),
                    "Operator instantiation (review templated args)",
                ),
                (jre!(r"\{\{\s*[^}]+\s*\}\}"), "Jinja template — review for injection"),
                (jre!(r#"\bbash_command\s*=\s*f?['"][^'"]*\{"#), "bash_command with templating"),
            ],
            content,
        )
    }
}

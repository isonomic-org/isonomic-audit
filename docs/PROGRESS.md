# Progress

| Milestone | State |
|---|---|
| M0 Repo, workspace, core | Built. Gate met: an R1 data directory is read and rewritten unchanged; property tests green. |
| M1 Scanner, matchers, scan | Built. Gate met: every example fires; glob, matcher and whole-scan parity vectors green; 2,000 files in about 1 s. |
| M2 Model, agent, process | Built. Gate met: all 11 prompt samples reproduced; the full loop green against the fake server, through the CLI; hostile table and canary green. Not yet run against a local model (none in the build container). |
| M3 Revalidate to SARIF | Built. Gate met: self-run on this repo through every command; direct mode exit codes, PR comment and public mode as specified; report output matches R1. |
| M4 Release, action, rollout | In progress. Release workflow, action and reusable workflow written; the reusable workflow takes its config from the base branch and the key goes only to the default host or a named trusted one; no release cut and no consumer rollout yet. |
| B1 Solidity analysis | Built. Gate met: C2's 115 test contracts reproduce its expected output; the three launch repositories scanned and the results read. |
| B2 C3 gap detectors | Built. Gap list committed (`docs/sol-c3-gap.md`): 42 detectors to port in five PRs; all 42 ported, each matching C3 on its test contracts. costly-loop and empty-block go by new IDs (`loop-reaches-storage-write`, `empty-block-in-function`), since C3's clash with C2's. |
| B parity run | Corpus, `xtask parity-sol` and its test built. C2 run at its pin and matched; C3 not yet run; C4 after B3. |
| B4 Rust chain analysis | Built. Gate met: C8's ten detectors with a vulnerable and a remediated case each; the two Rust repositories scanned and the results read. Supply-chain analyzer (issue #45): first slice built, offline; shipped advisory data still empty (`docs/supply-chain.md`). |
| B5 Lenses and passes | In progress. Lens mechanism built (#37). Solidity lens set, four-gate revalidation, `sol_entry_points` and C5's threat profiles with `[sol] profiles` and detection built (#38). Rust lens set, C6 judges, key-material and token-integration lenses built (#39). C7 slug catalogue with SC labels built (#40). Context pass with per-file cache, units-and-decimals, specification-compliance and differential-review lenses and `specDocs` built (#42). Variant-analysis follow-up pass after revalidation built (#43). Code-maturity readiness report (`report --maturity`) built (#46). L2 highlights from C9 with `[sol] chains` and `foundry.toml` detection built (#44). |
| M5 Isonomic AI API | Blocked on the hosted service's decision record. |
| M6 Guided setup, fan-out | Needs its own spec. |
| Architecture review | Written, kept outside this repository (issue #80): structure, invariants, QA plan, issues and an optimization plan of eight small pull requests plus larger design work. No code change; none started. |
| Security landscape | Written, kept outside this repository (issue #80): scan levels, needs by kind of project, licence rule, feature matrix. Fifteen planned features listed, issues not yet filed. |
| Live-chain auditing | Planned: milestones LC0 to LC6, issues #81 to #87 (deployed-state checks, storage layout drift, CI job, watcher and alert routing). No code change; none started. |
| Dependency alerts | Cleared by the change of 2026-12-08: the scan fixture manifest names a patched `next` (15.5.29). No dismissals. |
| Budget guard and budget file | Built. One guard owns the limits and the cancel for `process`, `revalidate`, variant passes and the maturity pass, with one stop reason; `--budget-file` shares one budget across commands; direct mode fails closed when a token limit cannot be enforced; every run's spend reaches the file however it ends, and a killed command leaves no lock that blocks. Gate met: the conformance table is green for every user of the guard. Next: the first release and the pull request jobs of the reusable workflow (#25, #54 item 3), which pass the budget file. |
| Language coverage | Checked against the organization's code. Gaps filed: Rust that is not chain-facing (#92), workflows and composite actions (#93), shell (#94), SQL (#95), packaging and template files (#96); counts in #97. |

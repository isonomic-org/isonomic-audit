// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Driver for `cargo xtask r1-data`: loads every file record of one project
// with R1's own core at the pin and writes each back, from the current
// directory's `data/`. Arguments: <path to R1 core index.ts> <project id>.
const [corePath, projectId] = process.argv.slice(2);
const core = await import(corePath);
const records = core.loadAllFileRecords(projectId);
for (const record of records) core.writeFileRecord(record);
console.log(`rewrote ${records.length}`);

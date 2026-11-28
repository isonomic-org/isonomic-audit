// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Looks an outside project's package name up by its ID, so that the
// notices file stays the only place that names it.
import fs from "node:fs";

const notices = fs.readFileSync(new URL("../../THIRD_PARTY_NOTICES.md", import.meta.url), "utf8");

export function projectName(id: string): string {
  const m = new RegExp(`^## ${id}\\n\\n- Project: ([^,\\s]+),`, "m").exec(notices);
  if (!m) throw new Error(`THIRD_PARTY_NOTICES.md has no project for ${id}`);
  return m[1];
}

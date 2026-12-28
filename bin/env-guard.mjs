#!/usr/bin/env node
import path from "node:path";
import { scanDirectory } from "../src/scanner.mjs";

const args = process.argv.slice(2);
const jsonMode = args.includes("--json");
const targetArg = args.find((a) => !a.startsWith("-")) ?? ".";
const targetDir = path.resolve(process.cwd(), targetArg);

const result = scanDirectory(targetDir);

if (jsonMode) {
  console.log(JSON.stringify(result, null, 2));
} else if (result.findings.length === 0) {
  console.log(`env-guard: Clean (${result.filesScanned} files scanned, 0 secrets detected).`);
} else {
  console.error(
    `env-guard: Found ${result.findings.length} potential secret(s) across ${result.filesScanned} files:\n`,
  );
  for (const f of result.findings) {
    console.error(`  [${f.ruleId}] ${f.file}:${f.line} — ${f.description} (${f.preview})`);
  }
}

process.exit(result.findings.length > 0 ? 1 : 0);

import fs from "node:fs";
import path from "node:path";

export const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  "out",
  "coverage",
  "vendor",
]);

export const SECRET_RULES = [
  {
    id: "aws-access-key",
    description: "AWS Access Key ID",
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "github-pat",
    description: "GitHub Personal Access Token",
    regex: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: "stripe-secret-key",
    description: "Stripe Secret Key",
    regex: /\b(sk_live|sk_test|rk_live)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    id: "ai-provider-key",
    description: "AI Provider API Key",
    regex: /\b(sk-proj-|sk-ant-)[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: "google-api-key",
    description: "Google API Key",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "private-key-block",
    description: "Private Key PEM Header",
    regex: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    id: "db-url-password",
    description: "Database URL with Embedded Credentials",
    regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis):\/\/[^:\s]+:[^@\s]{6,}@[^\s"']+/gi,
  },
];

export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function redactSecret(value) {
  if (value.length <= 8) return "***";
  return `${value.slice(0, 4)}...${value.slice(-3)}`;
}

export function scanContent(content, filePath = "<memory>") {
  const findings = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((line, idx) => {
    const lineNumber = idx + 1;
    if (line.includes("env-guard:ignore")) return;

    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        findings.push({
          file: filePath,
          line: lineNumber,
          ruleId: rule.id,
          description: rule.description,
          preview: redactSecret(match[0]),
        });
      }
    }

    const assignMatch = line.match(
      /\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*)\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{24,})["']?/,
    );
    if (assignMatch) {
      const value = assignMatch[2];
      const alreadyMatched = findings.some(
        (f) => f.file === filePath && f.line === lineNumber,
      );
      if (!alreadyMatched && shannonEntropy(value) >= 3.8) {
        findings.push({
          file: filePath,
          line: lineNumber,
          ruleId: "high-entropy-secret",
          description: `High-entropy value assigned to ${assignMatch[1]}`,
          preview: redactSecret(value),
        });
      }
    }
  });

  return findings;
}

export function scanDirectory(rootDir) {
  const findings = [];
  let filesScanned = 0;

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (DEFAULT_IGNORE_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const stat = fs.statSync(fullPath);
        if (stat.size > 1024 * 1024) continue; // skip files > 1MB
        const buf = fs.readFileSync(fullPath);
        if (buf.includes(0)) continue; // skip binary files
        filesScanned += 1;
        const rel = path.relative(rootDir, fullPath);
        findings.push(...scanContent(buf.toString("utf8"), rel));
      }
    }
  }

  walk(rootDir);
  return { filesScanned, findings };
}

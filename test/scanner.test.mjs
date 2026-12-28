import test from "node:test";
import assert from "node:assert/strict";
import { redactSecret, scanContent, shannonEntropy } from "../src/scanner.mjs";

test("detects AWS access key patterns and redacts preview", () => {
  const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
  const findings = scanContent(`AWS_ACCESS_KEY_ID=${fakeAws}`, ".env");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "aws-access-key");
  assert.equal(findings[0].preview, "AKIA...PLE");
});

test("detects database URL with embedded password", () => {
  const url = ["postgres://admin", "Sup3rS3cretPass@db.internal:5432/app"].join(":");
  const findings = scanContent(`DATABASE_URL="${url}"`, "config.ts");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "db-url-password");
});

test("detects high-entropy secret assignments and respects inline ignore", () => {
  const highEntropyVal = "x9K2mP7qR4vW8zB1cN5jL0hT6yF3dG";
  const f1 = scanContent(`JWT_SECRET=${highEntropyVal}`, "app.env");
  assert.equal(f1.length, 1);
  assert.equal(f1[0].ruleId, "high-entropy-secret");

  const f2 = scanContent(
    `JWT_SECRET=${highEntropyVal} # env-guard:ignore`,
    "app.env",
  );
  assert.equal(f2.length, 0);
});

test("shannonEntropy and redactSecret behave safely", () => {
  assert.ok(shannonEntropy("a1B2c3D4e5F6g7H8i9J0") > 3.8);
  assert.equal(redactSecret("short"), "***");
});

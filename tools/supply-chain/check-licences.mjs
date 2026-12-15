// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checks every direct and transitive dependency recorded in package-lock.json
 * against tools/supply-chain/licence-policy.mjs.
 *
 * Usage: node tools/supply-chain/check-licences.mjs [--json <report-file>]
 * Exit code: 0 when nothing is blocking, 1 when a blocking finding exists,
 * 2 on internal error (including malformed licence exceptions). All entries in
 * the lockfile are checked, including optional platform-specific packages that
 * are not installed on this machine.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import {
  APPROVED_LICENCE_EXCEPTIONS,
  classify,
  DEV_ONLY_ALLOWED,
  lockEntries,
  RUNTIME_ALLOWED,
  transitiveOnlyProblems,
  validateExceptions,
} from './licence-policy.mjs';

function main() {
  const problems = validateExceptions(APPROVED_LICENCE_EXCEPTIONS);
  if (problems.length > 0) {
    throw new Error(`invalid licence exceptions: ${problems.join('; ')}`);
  }
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const lock = /** @type {unknown} */ (JSON.parse(readFileSync(path.join(root, 'package-lock.json'), 'utf8')));
  const findings = lockEntries(lock).map((entry) => classify(entry));
  const transitiveProblems = transitiveOnlyProblems(lock);
  /** @type {Record<string, number>} */
  const byLicence = {};
  for (const f of findings) {
    const key = f.entry.license ?? '(none)';
    byLicence[key] = (byLicence[key] ?? 0) + 1;
  }
  const blocking = findings.filter((f) => f.verdict === 'blocking');
  const devOnly = findings.filter((f) => f.verdict === 'allowed-dev-only');
  const byException = findings.filter((f) => f.verdict === 'allowed-by-exception');
  const summary = {
    schema: 'stratovigil.licence-report/v0.2',
    policy: {
      runtimeAllowed: RUNTIME_ALLOWED,
      devOnlyAllowed: DEV_ONLY_ALLOWED,
      approvedExceptions: APPROVED_LICENCE_EXCEPTIONS.map((e) => ({
        package: e.package,
        licence: e.licence,
        scope: e.scope,
        decision: e.decision,
        modules: e.modules,
        transitiveOf: e.transitiveOf ?? null,
        usedInLockfile: findings.some((f) => f.entry.name === e.package),
      })),
    },
    totals: {
      packages: findings.length,
      runtime: findings.filter((f) => !f.entry.dev).length,
      development: findings.filter((f) => f.entry.dev).length,
      allowed: findings.filter((f) => f.verdict === 'allowed').length,
      allowedDevOnly: devOnly.length,
      allowedByException: byException.length,
      blocking: blocking.length,
      transitiveOnlyProblems: transitiveProblems.length,
    },
    transitiveOnlyProblems: transitiveProblems,
    byLicence: Object.fromEntries(Object.entries(byLicence).sort(([a], [b]) => (a < b ? -1 : 1))),
    packages: findings.map((f) => ({
      name: f.entry.name,
      version: f.entry.version,
      license: f.entry.license,
      dev: f.entry.dev,
      optional: f.entry.optional,
      verdict: f.verdict,
    })),
  };
  const jsonIndex = process.argv.indexOf('--json');
  const reportPath = jsonIndex >= 0 ? process.argv[jsonIndex + 1] : undefined;
  if (jsonIndex >= 0 && reportPath === undefined) throw new Error('--json requires a file path');
  if (reportPath !== undefined) {
    writeFileSync(reportPath, `${JSON.stringify(summary, null, 2)}\n`);
  }
  for (const f of devOnly) {
    process.stdout.write(`dev-only licence: ${f.entry.name}@${f.entry.version} ${String(f.entry.license)}\n`);
  }
  for (const f of byException) {
    process.stdout.write(`licence exception: ${f.entry.name}@${f.entry.version} ${String(f.entry.license)} (${f.reason})\n`);
  }
  for (const f of blocking) {
    process.stderr.write(`BLOCKING licence: ${f.entry.name}@${f.entry.version}: ${f.reason}\n`);
  }
  process.stdout.write(
    `licence check: ${String(summary.totals.packages)} packages ` +
      `(${String(summary.totals.runtime)} runtime, ${String(summary.totals.development)} development); ` +
      `${String(devOnly.length)} dev-only, ${String(byException.length)} by approved exception, ` +
      `${String(blocking.length)} blocking, ${String(transitiveProblems.length)} transitive-only problem(s); ` +
      `${String(APPROVED_LICENCE_EXCEPTIONS.length)} approved exception(s) declared\n`,
  );
  process.exitCode = blocking.length === 0 && transitiveProblems.length === 0 ? 0 : 1;
}

try {
  main();
} catch (error) {
  process.stderr.write(`licence check failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 2;
}

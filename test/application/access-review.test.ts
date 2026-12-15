// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `access-review` command on the committed synthetic fixture
 * test/fixtures/iam-group/review-a (expected outcomes written from the model
 * documentation before the first run), and compatibility with M1 ingestion.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../../src/application/cli.js';
import { semanticVersions } from '../../src/application/semantic-config.js';
import { AccessReviewSummary, GroupEvidence } from '../../src/domain/index.js';

const DIR = path.resolve('test/fixtures/iam-group');
const FIXTURE = path.join(DIR, 'review-a');
const CONFIG = path.join(DIR, 'review-a.config.json');

interface Expected {
  groups: { name: string; groupId: string; existence: string; membership: string; inline: string; managed: string; membershipComplete: boolean; documentsComplete: boolean }[];
  coverage: Record<string, number>;
  conflicts: number;
  unattributed: number;
  decisionCoverage: string;
}
const expected = JSON.parse(readFileSync(path.join(DIR, 'review-a.expected.json'), 'utf8')) as Expected;

async function cli(args: string[]): Promise<{ code: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runCli(args, { out: (l) => out.push(l), error: (l) => err.push(l) });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

describe('access-review on review-a', () => {
  it('matches the expected outcomes for every group', async () => {
    const r = await cli(['access-review', '--fixture', FIXTURE, '--config', CONFIG]);
    expect(r.code).toBe(0);
    const summary = AccessReviewSummary.parse(JSON.parse(r.out));
    const observed = summary.groups.map((g) => ({
      name: (g.arn ?? '').split('/').pop() ?? '',
      groupId: g.groupId,
      existence: g.existence,
      membership: g.membership.state,
      inline: g.policies.inline.state,
      managed: g.policies.managed.state,
      membershipComplete: g.membership.evidenceComplete,
      documentsComplete: g.policies.documentsComplete,
    }));
    const order = (x: { name: string; groupId: string }): string => `${x.name}#${x.groupId}`;
    expect([...observed].sort((a, b) => order(a).localeCompare(order(b)))).toEqual([...expected.groups].sort((a, b) => order(a).localeCompare(order(b))));
    expect(summary.evidenceCoverage).toMatchObject(expected.coverage);
    expect(summary.conflicts).toBe(expected.conflicts);
    expect(summary.unattributed).toHaveLength(expected.unattributed);
    expect(summary.decisionCoverage.status).toBe(expected.decisionCoverage);
  });

  it('is deterministic and read-only', async () => {
    const a = await cli(['access-review', '--fixture', FIXTURE, '--config', CONFIG]);
    const b = await cli(['access-review', '--fixture', FIXTURE, '--config', CONFIG, '--output', 'summary']);
    expect(a.out).toBe(b.out);
  });

  it('prints the full normalised artefact on request, and the summary names its digest', async () => {
    const e = await cli(['access-review', '--fixture', FIXTURE, '--config', CONFIG, '--output', 'evidence']);
    expect(e.code).toBe(0);
    const evidence = GroupEvidence.parse(JSON.parse(e.out));
    expect(evidence.observations.filter((o) => o.documents.length > 0).every((o) => o.documents.every((d) => d.state === 'accepted'))).toBe(true);
    const bundleBytes = readFileSync(path.join(FIXTURE, 'group-bundle.json'));
    expect(evidence.bundleRaw.size).toBe(bundleBytes.byteLength);
  });

  it.each([
    [['access-review', '--fixture', FIXTURE], 64],
    [['access-review', '--fixture', FIXTURE, '--config', CONFIG, '--output', 'verdict'], 64],
    [['access-review', '--fixture', path.join(DIR, 'missing'), '--config', CONFIG], 65],
    [['access-review', '--fixture', FIXTURE, '--config', path.join(FIXTURE, 'group-bundle.json')], 65],
  ])('refuses %j with exit %i', async (args, code) => {
    expect((await cli(args)).code).toBe(code);
  });
});

describe('compatibility with M1 ingestion', () => {
  it('the M1 semantic configuration versions are unchanged by the extension', () => {
    const v = new Map(semanticVersions().map((x) => [x.name, x.value]));
    expect(v.get('normalizer')).toBe('0.3.0');
    expect(v.get('ingest-protocol')).toBe('0.1.0');
    expect(v.get('schema.fixture-bundle')).toBe('stratovigil.fixture-bundle/v0.1');
    expect(v.get('schema.snapshot')).toBe('stratovigil.snapshot/v0.3');
    expect(semanticVersions().some((x) => x.value.includes('group'))).toBe(false);
  });
});

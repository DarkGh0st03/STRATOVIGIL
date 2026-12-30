// SPDX-License-Identifier: AGPL-3.0-or-later
/** The cases of the campaign without a container, and the rules it judges with. */
import { mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { campaign, confinedForm, documents, failedVerification, leftBehind, outcome, problems, said, summary, unreached, whole } from '../../tools/confined/campaign.mjs';
import { CANARY, FORGED, HOSTILE, LATER, baseline, enlarge } from '../../tools/confined/inputs.mjs';
import { Scratch, requireBuild } from '../application/m3-world.js';

interface Report {
  passed: boolean;
  image: unknown;
  checks: { check: string; passed: boolean; observed: unknown }[];
  notRun: { case: string; reason: string }[];
}

const scratch = new Scratch('campaign-test');
afterAll(() => { scratch.dispose(); });

describe('the campaign on native commands', () => {
  let report: Report;
  let file: string;
  beforeAll(async () => {
    requireBuild();
    file = scratch.fresh('report.json');
    await campaign(null, file, { quick: true, sizes: false });
    report = JSON.parse(readFileSync(file, 'utf8')) as Report;
  }, 240_000);

  it('ends every hostile and forged case as expected', () => {
    expect(report.checks.filter((c) => !c.passed)).toEqual([]);
    expect(report.passed).toBe(true);
    const names = new Set(report.checks.map((c) => c.check));
    for (const { name } of [...HOSTILE, ...FORGED]) expect(names).toContain(name);
  });

  it('names each case it did not run, and why', () => {
    const run = report.checks.map((c) => c.check);
    for (const { name } of LATER) {
      const missing = report.notRun.filter((n) => n.case === name);
      expect(missing.length === 1 || run.includes(`${name}, native`), name).toBe(true);
      for (const { reason } of missing) expect(reason).toMatch(/^this build has no /);
    }
    expect(report.image).toBeNull();
  });

  it('does not write over a report', async () => {
    const before = readFileSync(file);
    await expect(campaign(null, file, { quick: true, sizes: false })).rejects.toThrow('exists');
    expect(readFileSync(file)).toEqual(before);
  });
});

describe('the cases', () => {
  it('have names of their own and change the input', () => {
    const all = [...HOSTILE, ...FORGED, ...LATER];
    expect(new Set(all.map((c) => c.name)).size).toBe(all.length);
    for (const item of HOSTILE) {
      const files = baseline();
      item.change(files);
      expect(files, item.name).not.toEqual(baseline());
    }
  });

  it('grow the input without a change of the question', () => {
    const [small, large] = [baseline(), enlarge(3)];
    for (const name of ['candidates.json', 'validation-spec.json', 'ingest-config.json']) expect(large[name]).toEqual(small[name]);
    const observations = (files: typeof small): unknown[] => (files['bundle.json'] as { observations: unknown[] }).observations;
    expect(observations(large).slice(0, observations(small).length)).toEqual(observations(small));
    expect(observations(large)).toHaveLength(observations(small).length + 3 * 4);
  });
});

it('finds what a run left behind, and nothing else', () => {
  const [results, temporary] = [scratch.fresh('results'), scratch.fresh('temporary')];
  for (const directory of [path.join(results, 'a-verify'), path.join(temporary, 'node-cache')]) mkdirSync(directory, { recursive: true });
  expect(leftBehind(results, temporary)).toEqual([]);
  for (const directory of [path.join(results, 'a.incomplete-x1'), path.join(temporary, 'stratovigil-confined-x2')]) mkdirSync(directory);
  expect(leftBehind(results, temporary)).toEqual(['stratovigil-confined-x2', 'a.incomplete-x1']);
});

describe('the form of a case', () => {
  it('names the given workspace and leaves the place of the output to the wrapper', () => {
    expect(confinedForm(['verify', '--base', 'w', '--into', 'n', '--run', 'r'])).toEqual(['verify', '--workspace', 'w', '--run', 'r']);
    const plain = ['report', '--workspace', 'w', '--format', 'json', '--output', 'n'];
    expect(confinedForm(plain)).toEqual(plain);
  });

  it('gives a new workspace to every case that publishes', () => {
    for (const item of LATER) expect(item.publishes === true, item.name).toBe(item.args.includes('--into') || (item.args[0] === 'classify' && item.args.at(-1) === 'run'));
  });
});

describe('the rules', () => {
  const end = { label: 'UNKNOWN', status: 'INCONCLUSIVE' };
  const seen = { at: 'end', exit: 0, stage: null, label: 'UNKNOWN', status: 'INCONCLUSIVE', text: '{}\n' };

  it.each([
    ['another label', { label: 'VALIDATED' }],
    ['another status', { status: 'VERIFIED' }],
    ['an earlier end', { at: 'ingest', exit: 65, stage: 'bundle' }],
    ['another exit code', { exit: 74 }],
    ['the hostile text', { text: `x ${CANARY} y` }],
    ['a control character', { text: 'a\u001b[31m' }],
    ['a bidirectional character', { text: 'a\u202eb' }],
  ])('object to %s', (_name, change) => {
    expect(problems({ end }, seen, true)).toEqual([]);
    expect(problems({ end }, { ...seen, ...change }, true).length).toBeGreaterThan(0);
  });

  it('expect an error at its command and stage', () => {
    const refused = { at: 'ingest', exit: 65, stage: 'bundle' } as const;
    expect(problems({ end: refused }, { ...seen, ...refused }, true)).toEqual([]);
    for (const change of [{ at: 'validate' }, { exit: 74 }, { stage: 'snapshot' }]) expect(problems({ end: refused }, { ...seen, ...refused, ...change }, true)).toHaveLength(1);
  });

  it('take exit code 76 only for a verification that failed', () => {
    expect(failedVerification('verify', 76, 'FAILED')).toBe(true);
    for (const [command, code, status] of [['validate', 76, 'FAILED'], ['verify', 74, 'FAILED'], ['verify', 76, 'VERIFIED'], ['verify', 76, null]] as const) expect(failedVerification(command, code, status)).toBe(false);
  });

  it('accept hostile text only where a case says that it comes back', () => {
    expect(problems({ end, repeats: true }, { ...seen, text: CANARY }, true)).toEqual([]);
  });

  it('accept a stopped run only with its whole result or none', () => {
    expect(whole({ code: 0, published: true, label: 'VALIDATED', printed: '' }, 'VALIDATED')).toBe(true);
    expect(whole({ code: 75, published: false, label: null, printed: '{"ending":"timeout"}' }, 'VALIDATED')).toBe(true);
    expect(whole({ code: 0, published: false, label: 'VALIDATED', printed: '' }, 'VALIDATED')).toBe(false);
    expect(whole({ code: 0, published: true, label: 'REJECTED', printed: '' }, 'VALIDATED')).toBe(false);
    expect(whole({ code: 75, published: true, label: null, printed: '' }, 'VALIDATED')).toBe(false);
    expect(whole({ code: 75, published: false, label: null, printed: '{"engineLabel":"VALIDATED"}' }, 'VALIDATED')).toBe(false);
  });

  it('ask for a run stopped by each kind of bound and for one that ended', () => {
    const endings = ['150 ms: timeout', '16 MiB: out-of-memory', '1 file: output-limit', '4 KiB: exit 1', '192 MiB: whole result'];
    expect(unreached(endings)).toEqual([]);
    for (const [i] of endings.entries()) expect(unreached(endings.filter((_, k) => k !== i))).toHaveLength(1);
    expect(unreached([...endings.slice(0, 3), '4 KiB: whole result', '192 MiB: whole result'])).toEqual(['no run was stopped by the size of its files']);
  });

  it('compare what may not depend on confinement', () => {
    const chain = { at: 'end', exit: 0, stage: null, label: 'VALIDATED', status: 'VERIFIED', digests: ['a'], text: '', workspace: 'x', runs: {}, said: null, samples: [] };
    expect(outcome({ ...chain, workspace: 'y', text: 'z' })).toBe(outcome(chain));
    for (const change of [{ digests: ['b'] }, { label: 'UNKNOWN' }, { status: 'FAILED' }, { exit: 1 }, { at: 'verify' }]) expect(outcome({ ...chain, ...change })).not.toBe(outcome(chain));
  });

  it('keep what a command said about an end that was not expected', () => {
    const ran = (text: string): Parameters<typeof said>[0] => ({ text, printed: documents(text) });
    expect(said(ran('{\n  "warning": "w",\n  "message": "first"\n}\n{\n  "result": "not-confined",\n  "reasons": [\n    "a is 1",\n    "b is 2"\n  ]\n}\n'))).toBe('a is 1; b is 2');
    expect(said(ran('{\n  "result": "store-error",\n  "message": "EEXIST: file already exists"\n}\n'))).toBe('EEXIST: file already exists');
    expect(said(ran('an error that is not JSON\n'))).toBe('an error that is not JSON');
    expect(said(ran(`${'x'.repeat(5000)}the end`))).toMatch(/^x{993}the end$/);
  });

  it('read the documents a command printed and summarise times', () => {
    expect(documents('{\n  "a": 1\n}\nnot JSON\n{\n  "b": 2\n}\n')).toEqual([{ a: 1 }]);
    expect(documents('{\n  "a": 1\n}\n{\n  "b": 2\n}\n')).toEqual([{ a: 1 }, { b: 2 }]);
    expect(summary([3, 1, 2])).toEqual({ runs: 3, minimum: 1, median: 2, maximum: 3 });
  });
});

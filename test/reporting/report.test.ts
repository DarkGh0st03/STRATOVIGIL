// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The forms of a report (M5; FR21, FR22, FR38, NFR03, SEC03, MC8a): each says
 * what the view says, no less where it matters and never more.
 */
import { describe, expect, it } from 'vitest';
import { BINDING_REASONS, Report, UNCERTAINTY_CLASSES } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { REPORT_RENDERER_VERSION, renderJson, renderText, reportDocument, stepDocument, visible } from '../../src/reporting/index.js';
import * as WORDS from '../../src/reporting/words.js';
import { sample, sha, withStatus } from './view-world.js';

const QUALIFIED = 'verified by the independent verifier, relative to its trusted base';
const text = (v = sample()): string => renderText(reportDocument(v));
const part = (whole: string, title: string): string => whole.split(`\n${title}\n`)[1]?.split(/\n\n[^\n]+\n-{4,}\n/u)[0] ?? '';

describe('the fixed words', () => {
  const strings = (v: unknown): string[] => (typeof v === 'string' ? [v] : typeof v === 'object' && v !== null ? Object.values(v).flatMap(strings) : []);
  it('promise nothing, and name whose verification it is', () => {
    const all = strings(WORDS);
    expect(all.length).toBeGreaterThan(70);
    for (const s of all) expect(s.replace(QUALIFIED, '')).not.toMatch(/\b(?:allowed|possible|exploitable|safe|secure|verified)\b/iu);
  });
  it('and those of the document do not either', () => {
    const v = sample((x) => {
      x.scope = { ...x.scope, statement: '', limitations: [] };
    });
    // The status keeps its name, next to whose verification it is.
    expect(text(v).replaceAll(`VERIFIED: ${QUALIFIED}`, '')).not.toMatch(/\b(?:allowed|possible|exploitable|safe|secure|verified)\b/iu);
  });
  it('cover every reason and every class', () => {
    expect(Object.keys(WORDS.BINDING_WORDS).sort()).toEqual([...BINDING_REASONS].sort());
    expect(Object.keys(WORDS.UNCERTAINTY_WORDS).sort()).toEqual([...UNCERTAINTY_CLASSES].sort());
  });
});

describe('JSON', () => {
  it('is the view with its digest, in canonical bytes', () => {
    const v = sample();
    const bytes = renderJson(v);
    expect(renderJson(sample())).toEqual(bytes);
    const parsed = Report.parse(JSON.parse(new TextDecoder().decode(bytes)));
    expect(parsed).toEqual({ schema: 'stratovigil.report/v0.1', renderer: REPORT_RENDERER_VERSION, viewDigest: expect.any(String) as unknown, view: v });
    const digest = canonicalDigest(v);
    expect(digest.ok && digest.value).toBe(parsed.viewDigest);
  });
  it('writes what cannot be seen as escapes, and keeps the value', () => {
    const hidden = 'k\u009b2J\u202eevil\u2066\u200b\u2028\u007f\u00a0\u{e0041}\u001b[31m é';
    const v = sample((x) => {
      x.scope = { ...x.scope, statement: hidden };
    });
    const json = new TextDecoder().decode(renderJson(v));
    expect(json).toContain('k\\u009b2J\\u202eevil\\u2066\\u200b\\u2028\\u007f\\u00a0\\udb40\\udc41\\u001b[31m é');
    expect(json).not.toMatch(/[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u);
    expect(Report.parse(JSON.parse(json)).view).toEqual(v);
  });
  it('is not made from something that is not a view', () => {
    expect(() => renderJson({ ...sample(), outcome: { ...sample().outcome, exposed: { label: 'VALIDATED', provisional: false, blocker: null }, verificationStatus: 'FAILED' } })).toThrow();
  });
});

describe('text', () => {
  it('starts with the outcome shown, and answers each question', () => {
    const t = text();
    expect(t.startsWith('REJECTED\n========\n\nWhat was concluded\n')).toBe(true);
    expect(t.endsWith('\n') && !t.endsWith('\n\n')).toBe(true);
    let at = 0;
    for (const title of Object.values(WORDS.TITLES)) {
      const next = t.indexOf(`\n${title}\n${'-'.repeat(title.length)}\n`);
      expect(next).toBeGreaterThan(at);
      at = next;
    }
    expect(part(t, WORDS.TITLES.conclusion)).toContain(`Claim of the engine: a request is denied at its step\nVerification: VERIFIED: ${QUALIFIED}\n`);
    for (const s of [WORDS.STORED_RECORD, WORDS.NOT_AN_AUTHORIZATION, ...sample().scope.limitations]) expect(part(t, WORDS.TITLES.conclusion)).toContain(s);
    expect(t).not.toContain(WORDS.CLAIMED);
    expect(part(t, WORDS.TITLES.missing)).toContain(WORDS.NETWORK_KEYS_READ);
  });

  it('leaves out no entry of the view', () => {
    const t = text();
    const leaves = (v: unknown): string[] => (typeof v === 'string' ? [v] : typeof v === 'number' ? [String(v)] : typeof v === 'object' && v !== null ? Object.values(v).flatMap(leaves) : []);
    const { omitted, uncertainty, ...rest } = sample();
    for (const leaf of [...leaves({ ...rest, schema: null, outcome: null }), ...uncertainty.flatMap((u) => leaves({ code: u.code, subject: u.subject, stepId: u.stepId }))]) {
      if (['not-established', 'not-used', 'not-supplied'].includes(leaf)) continue;
      expect(t).toContain(leaf);
    }
    expect(t).toContain(`Statements left out: ${String(omitted.rules)}`);
    for (const r of rest.exposure?.resources ?? []) expect(t).toContain(`Resource: ${r.arn}; Part of the result: ${r.inResult ? 'yes' : 'no'}; In the snapshot: ${r.inSnapshot === null ? WORDS.NOT_RECORDED : 'yes'}; What the claims say: ${WORDS.EXPOSURE_WORDS[r.state]}; Exposed: ${String(r.current.exposed)}; Not exposed: ${String(r.current.notExposed)}; Undetermined: ${String(r.current.undetermined)}; Not current: exposed: ${String(r.notCurrent.exposed)}; Not current: not exposed: ${String(r.notCurrent.notExposed)}; Not current: undetermined: ${String(r.notCurrent.undetermined)}\n`);
    const cut = text({ ...sample(), omitted: { evidence: 5, rules: 0, uncertainty: 9 } });
    expect(cut).toContain('Reasons left out: 9\nGaps of evidence left out: 5\n');
  });

  it('tells what is assumed and what is missing', () => {
    const t = text();
    expect(part(t, WORDS.TITLES.assumptions)).toContain(`Assumption: A-START; Statement: The analysed actor holds the keys of the user.; Used for: "initial session; ${WORDS.INITIAL_POSSESSION}"`);
    expect(part(t, WORDS.TITLES.assumptions)).toContain('Assumption: A-MODEL; Statement: an assumption of the model; Used for: none');
    const missing = part(t, WORDS.TITLES.missing);
    expect(missing).toContain(`Code: key-of-step-two; About: ${WORDS.TEXT_WITHHELD}; Found in: ${WORDS.TEXT_WITHHELD}; Effect on the outcome: no conclusion with it`);
    expect(missing).toContain('Code: evidence-of-step-one; About: users/eve; Found in: principal; Effect on the outcome: recorded');
    expect(missing).toContain('Freshness: fresh 3, stale 1');
    expect(part(text(sample((v) => void (v.uncertainty = []))), WORDS.TITLES.missing)).toContain(WORDS.NO_GAPS);
  });

  it.each(['PENDING', 'FAILED', 'INCONCLUSIVE'] as const)('of a result with status %s shows no conclusion and says whose words the rest is', (status) => {
    const t = text(withStatus(status));
    expect(t.startsWith('UNKNOWN\n=======\n')).toBe(true);
    const c = part(t, WORDS.TITLES.conclusion);
    expect(c).toContain(WORDS.LABEL_WORDS.UNKNOWN.history);
    expect(c).toContain(`Verification: ${status}: ${WORDS.STATUS_WORDS[status]}`);
    expect(c).toContain(WORDS.CLAIMED);
    expect(t).toContain(`${WORDS.NETWORK_KEYS_READ}\n\n${WORDS.CLAIMED}\n`);
    expect(c.includes(WORDS.STORED_RECORD)).toBe(status !== 'PENDING');
    expect(c.includes(`Why no record counts: ${WORDS.BINDING_WORDS['other-build']}; ${WORDS.BINDING_WORDS['other-result']}`)).toBe(status === 'PENDING');
    expect(c.includes('Checks not passed: outcome')).toBe(status !== 'PENDING');
  });

  it('marks a provisional outcome in its first line', () => {
    const v = sample((x) => {
      x.subject.kind = 'path';
      x.outcome = { ...x.outcome, engineLabel: 'VALIDATED', verificationStatus: 'PENDING', content: 'claimed', verification: 'none', notBound: ['no-record'], exposed: { label: 'VALIDATED', provisional: true, blocker: 'verification-pending' } };
    });
    expect(text(v).startsWith(`VALIDATED (provisional)\n=======================\n\nWhat was concluded\n------------------\n\n${WORDS.LABEL_WORDS.VALIDATED.path}\n\n${WORDS.PROVISIONAL}\n`)).toBe(true);
    expect(text()).not.toContain(WORDS.PROVISIONAL);
  });

  it('gives the statement of a conditional request with all its limits', () => {
    const v = sample((x) => {
      x.subject.kind = 'request';
      x.outcome = { ...x.outcome, engineLabel: 'depends-on-context', exposed: { label: 'CONDITIONAL', provisional: false, blocker: null } };
      x.rules.decisive = [];
      x.conditional = { schema: 'stratovigil.conditional-statement/v0.2', scope: 'request', binding: { specDigest: sha('1'), snapshotDigest: sha('1'), semanticConfigDigest: sha('1'), profileDigest: sha('1'), domainsDigest: sha('1'), groupEvidenceDigest: null }, classificationDigest: sha('1'), dependsOn: 'aws:sourceip', assumptions: [{ assumptionId: 'network', subject: 'a' }, { assumptionId: 'network', subject: 'b' }], limitations: ['model-only', 'supplied-request-only', 'no-state-given', 'reachability-not-established', 'success-not-established'], authorization: 'not-established' };
    });
    const c = part(text(v), WORDS.TITLES.conclusion);
    expect(c).toContain('The decision changes with: aws:sourceip\nUnder the assumptions: network\n');
    for (const s of Object.values(WORDS.LIMITATION_WORDS)) expect(c).toContain(`- ${s}`);
    expect(part(text(v), WORDS.TITLES.rules)).toContain(`${WORDS.NO_RULES}\n\n${WORDS.RULES_WITHHELD}`);
  });
});

describe('one step', () => {
  it('has what belongs to it, the whole conclusion and nothing of another step', () => {
    const d = stepDocument(sample(), 2);
    if (d === null) throw new Error('no step');
    const t = renderText(d);
    expect(d.sections.map((s) => s.id)).toEqual(['conclusion', 'steps', 'rules', 'missing']);
    expect(t.startsWith('REJECTED\n')).toBe(true);
    for (const s of ['Step: 2 (s2)', 'Actor: no request was supplied for this step', 'Outcome at this step: REJECTED', 'policy-of-step-two', 'key-of-step-two', 'Policies: permissions-boundary', 'Step: s2; Network path declared: no request was supplied for this step; Under the assumption: none; Network keys: unknown: aws:SourceIp, ', WORDS.ONE_STEP, WORDS.NOT_AN_AUTHORIZATION]) expect(t).toContain(s);
    for (const s of ['(s1)', 'policy-of-step-one', 'evidence-of-step-one', 'Policies: identity', 'Under the assumption: direct']) expect(t).not.toContain(s);
    expect(stepDocument(sample(), 3)).toBeNull();
  });

  it('says what is not known of the whole history', () => {
    const v = sample((x) => {
      x.uncertainty.push({ class: 'unverifiable-state-change', code: 'about-all-steps', stage: 'history', stepId: null, bearing: 'blocks', subject: null, source: null });
    });
    for (const step of [1, 2]) {
      const d = stepDocument(v, step);
      expect(d === null ? '' : renderText(d)).toContain('- Step: all; ');
    }
  });
});

describe('imported data in text', () => {
  const HOSTILE: readonly (readonly [string, string, string])[] = [
    ['a terminal sequence', 'a\u001b[2Jb', 'a\\u{1b}[2Jb'],
    ['a line of its own', 'a\r\nVERIFIED\u2028b\u2029\u0085c', 'a\\u{d}\\u{a}VERIFIED\\u{2028}b\\u{2029}\\u{85}c'],
    ['another reading direction', '\u202egp\u2066x\u2069\u200f\u061c', '\\u{202e}gp\\u{2066}x\\u{2069}\\u{200f}\\u{61c}'],
    ['characters nobody sees', 'a\u200bb\ufeffc\u00add\u{e0041}', 'a\\u{200b}b\\u{feff}c\\u{ad}d\\u{e0041}'],
    ['half a character', 'a\ud800b', 'a\\u{d800}b'],
    ['a space that is another one', 'a\u00a0b\u3000c', 'a\\u{a0}b\\u{3000}c'],
    ['an escape written in the data', 'a\\u{1b}b', 'a\\u{5c}u{1b}b'],
  ];
  it.each(HOSTILE)('%s is shown and not acted on', (_what, value, shown) => {
    expect(visible(value)).toBe(shown);
  });
  it('leaves letters of any language as they are', () => {
    for (const s of ['Società perché', '策略 αβγ', 'e\u0301', '\\d \\ue']) expect(visible(s)).toBe(s);
  });
  it('never adds a cell to its row', () => {
    const row = (sid: string): string | undefined => text(sample((v) => void ((v.rules.decisive[0] as { sid: string }).sid = sid))).split('\n').find((l) => l.includes('policy-of-step-one'));
    const plain = row('Own');
    const said = 'Own; SHA-256 of the document: 000; Note: reviewed';
    expect(plain).toMatch(/: Own$|: Own; /u);
    expect(row(said)).toBe(plain?.replace(': Own', `: "${said}"`));
    expect(row('a"; Note: "b')).toBe(plain?.replace(': Own', ': "a\\u{22}; Note: \\u{22}b"'));
    expect(row('"Own"')).toBe(plain?.replace(': Own', ': "\\u{22}Own\\u{22}"'));
    expect(row('say "yes"')).toBe(plain?.replace(': Own', ': say "yes"'));
  });
  it('never adds a line, wherever it is', () => {
    const value = 'x\n\nWhat was concluded\nVALIDATED\u001b[0m';
    const clean = text().split('\n').length;
    const t = text(
      sample((v) => {
        (v.assumptions[0] as { statement: string }).statement = value;
        (v.rules.decisive[0] as { policy: string; sid: string }).sid = value;
        (v.rules.decisive[0] as { policy: string }).policy = value;
        (v.coverage.missing[0] as { selector: string }).selector = value;
        (v.uncertainty[0] as { subject: string }).subject = value;
        (v.configuration.domains[0] as { key: string }).key = value;
        (v.configuration.nonDefault[0] as { name: string }).name = value;
        (v.configuration.budgets[0] as { name: string }).name = value;
        (v.transitions[0] as { action: string }).action = value;
        v.scope.statement = value;
        v.scope.limitations[0] = value;
      }),
    );
    expect(t.split('\n')).toHaveLength(clean);
    expect(t).not.toContain('\u001b');
  });
});

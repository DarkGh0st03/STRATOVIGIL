// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Operation claims: every entry of the operation catalog against its
 * documented effect, written out independently in the world; identity
 * binding; effects that are not the documented one; unknown and unsupported
 * outcomes; parameters, versions, bounds and support. Synthetic claims only;
 * nothing is executed.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { OPERATION_CLAIM_LIMITS, type M1OverlayAdapterOutput, type SlotRef } from '../../src/domain/index.js';
import { listSlots, viewSlot, viewSlotClass } from '../../src/evidence/index.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { OPERATION_CATALOG, OPERATION_CATALOG_VERSION, OPERATION_SOURCES, UNSUPPORTED_OPERATIONS, inParameterDomain } from '../../src/transitions/index.js';
import { checkOperationClaim, readOperationClaim, type OperationResult } from '../../src/validation/index.js';
import { assess } from '../evidence/freshness-world.js';
import { ANON, APP, BOB, BOUNDARY_ARN, DOC, ENV, F, GHOST, M1, OLD, POLICY_ARN, SPECS, W, claimDoc, documented, removeOf, setOf, slotOf, transitionDoc, varOf, type Spec } from './operation-world.js';

const ctx = { environment: ENV, support: W.support, m1: M1 };
const check = (c: unknown, context = ctx): OperationResult => checkOperationClaim(c, context);
function outcome(r: OperationResult) {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues)}`);
  return r.value;
}
function codes(r: OperationResult): string[] {
  if (r.ok) throw new Error(`expected a refusal, got ${r.value.outcome}`);
  return [...new Set(r.issues.map((i) => i.code))].sort();
}
const bytes = (v: unknown): Uint8Array => {
  const b = canonicalBytes(v);
  if (!b.ok) throw new Error(b.error);
  return b.value;
};
const view = (o: Parameters<typeof viewSlot>[0], s: SlotRef) => {
  const r = viewSlot(o, M1.state, s);
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};
const spec = (op: string): Spec => {
  const s = SPECS.find((x) => x.operation === op);
  if (s === undefined) throw new Error(op);
  return s;
};
const with_ = (c: Record<string, unknown>, change: Record<string, unknown>): Record<string, unknown> => ({ ...c, ...change });

describe('the catalog', () => {
  it('has the twelve documented operations, each written out in the world, and cites read pages', () => {
    expect(OPERATION_CATALOG.map((e) => e.operation).sort()).toEqual(SPECS.map((s) => s.operation).sort());
    for (const e of OPERATION_CATALOG) {
      expect(e.sources.length).toBeGreaterThan(0);
      for (const s of e.sources) expect(OPERATION_SOURCES[s]).toMatch(/^https:\/\/docs\.aws\.amazon\.com\//);
    }
    expect(Object.isFrozen(OPERATION_CATALOG)).toBe(true);
    expect(OPERATION_CATALOG_VERSION).toBe('0.1.0');
  });
});

describe('a documented claim', () => {
  it.each(SPECS.map((s) => [s.operation, s] as const))('%s gives the documented change, hypothetical, with its preconditions undischarged', (_, s) => {
    const r = outcome(check(documented(s)));
    if (r.outcome !== 'modelled') throw new Error(JSON.stringify(r));
    const owner = s.target === 'role' ? APP : BOB;
    const target = s.slot(owner, s.parameters);
    const v = view(r.post, target);
    expect(v.resolved).toMatchObject(s.kind === 'set' ? { status: 'present', value: s.value?.written, origin: 'modelled' } : { status: 'known-absent', origin: 'modelled' });
    expect(v.modelled?.authority).toBe('hypothetical');
    // The observed content is kept apart from the modelled one.
    expect(v.observed).toEqual(view(M1.overlay, target).observed);
    expect(r).toMatchObject({ authority: 'hypothetical', writes: 1, catalogVersion: '0.1.0', family: s.operation.includes('DeleteRole') || s.operation.includes('DeleteUser') ? (s.operation.endsWith('Boundary') ? 'boundary-removal' : 'iam-policy-modification') : 'iam-policy-modification' });
    expect(r.undischarged).toEqual(expect.arrayContaining(['authorization', 'call-succeeds', 'visibility']));
    expect(r.post.parent).toBe(M1.overlay.overlayDigest);
    expect(Object.isFrozen(r)).toBe(true);
    // Serialized and read back: the same outcome.
    expect(outcome(readOperationClaim(bytes(documented(s)), ctx))).toEqual(r);
  });

  it('leaves every other slot and the listings as they were, and closes the singleton class it removes', () => {
    const r = outcome(check(documented(spec('iam:DeleteRolePermissionsBoundary'))));
    if (r.outcome !== 'modelled') throw new Error(r.outcome);
    const keep = slotOf(APP, 'identity-inline', { by: 'name', name: 'keep' });
    expect(view(r.post, keep)).toEqual(view(M1.overlay, keep));
    const cls = viewSlotClass(r.post, M1.state, { owner: { subjectKind: keep.subjectKind, subject: keep.subject }, slotClass: 'permissions-boundary' });
    expect(cls.ok && cls.value.knowledge).toBe('closed');
    const detach = outcome(check(documented(spec('iam:DetachRolePolicy'))));
    if (detach.outcome !== 'modelled') throw new Error(detach.outcome);
    const listing = (o: Parameters<typeof listSlots>[0]) => listSlots(o, M1.state, { owner: { subjectKind: keep.subjectKind, subject: keep.subject }, slotClass: 'identity-managed-attachment', after: null, limit: 10 });
    const before = listing(M1.overlay);
    const after = listing(detach.post);
    expect(before.ok && after.ok && [before.value.completeness, after.value.completeness]).toEqual(['incomplete', 'incomplete']);
  });

  it('lists the prior state as undocumented only where the pages are silent', () => {
    const undocumented = (op: string, owner?: string) => {
      const r = outcome(check(documented(spec(op), ENV, owner)));
      if (r.outcome !== 'modelled') throw new Error(r.outcome);
      return [r.prior, r.undischarged.includes('prior-state-undocumented')];
    };
    // Put of an inline policy and of a boundary: "adds or updates", any prior content.
    expect(undocumented('iam:PutRolePolicy')).toEqual(['present', false]);
    expect(undocumented('iam:PutUserPolicy')).toEqual(['known-absent', false]);
    expect(undocumented('iam:PutRolePermissionsBoundary')).toEqual(['present', false]);
    // Delete of a present inline policy: documented; of an absent one: not.
    expect(undocumented('iam:DeleteRolePolicy')).toEqual(['present', false]);
    expect(undocumented('iam:DeleteUserPolicy')).toEqual(['known-absent', true]);
    const gone = outcome(check(documented({ ...spec('iam:DeleteRolePolicy'), parameters: { PolicyName: 'gone' } })));
    expect(gone.outcome === 'modelled' && [gone.prior, gone.undischarged.includes('prior-state-undocumented')]).toEqual(['known-absent', true]);
    // Attach and detach under an incomplete listing: the attachment is observed present.
    expect(undocumented('iam:AttachRolePolicy')).toEqual(['present', true]);
    expect(undocumented('iam:DetachRolePolicy')).toEqual(['present', false]);
    // Evidence that expired says nothing of the slot now, and evidence nobody assessed says as little.
    for (const assessment of [assess(M1.state, { defaultMaxAgeSeconds: 1 }), null]) {
      const r = checkOperationClaim(documented(spec('iam:DetachRolePolicy')), { ...ctx, support: { ...W.support, assessment } });
      expect(r.ok && r.value.outcome === 'modelled' && [r.value.prior, r.value.undischarged.includes('prior-state-undocumented')]).toEqual(['unknown', true]);
    }
    // A user without any listing of attachments: unknown prior.
    expect(undocumented('iam:AttachUserPolicy')).toEqual(['unknown', true]);
    expect(undocumented('iam:DetachUserPolicy')).toEqual(['unknown', true]);
    expect(undocumented('iam:DeleteUserPermissionsBoundary')).toEqual(['unknown', true]);
  });

  it('is deterministic and changes neither the claim nor the support', () => {
    const c = documented(spec('iam:AttachRolePolicy'));
    const before = JSON.stringify(c);
    const overlays = JSON.stringify(W.support.overlays);
    expect(check(c)).toEqual(check(c));
    expect(JSON.stringify(c)).toBe(before);
    expect(JSON.stringify(W.support.overlays)).toBe(overlays);
  });
});

describe('operations without a supported effect', () => {
  it.each(Object.keys(UNSUPPORTED_OPERATIONS).map((op) => [op]))('%s is unsupported with its reason', (op) => {
    const r = outcome(check(claimDoc(op, APP, {}, {}, null)));
    expect(r).toMatchObject({ outcome: 'unsupported', reason: UNSUPPORTED_OPERATIONS[op] });
  });

  it('any other name is unsupported, and nothing else of the claim is read', () => {
    expect(outcome(check(claimDoc('iam:UpdateAssumeRolePolicy', APP, {}, {}, 'not a transition')))).toMatchObject({ outcome: 'unsupported', reason: 'not in the operation catalog' });
    expect(outcome(check(claimDoc('iam:putrolepolicy', APP, { PolicyName: 'keep' }, {}, null))).outcome).toBe('unsupported');
  });
});

describe('the target', () => {
  const put = spec('iam:PutRolePolicy');
  it('must be a subject of the adapter output, of the type the operation acts on', () => {
    expect(codes(check(documented(put, ENV, 'aws:aws:111111111111:-:role:arn:aws:iam::111111111111:role/nobody#AROANOBODYNOBODY0001')))).toEqual(['identity-unbound']);
    expect(codes(check(documented(put, ENV, BOB)))).toEqual(['identity-type-mismatch']);
    expect(codes(check(documented(spec('iam:PutUserPolicy'), ENV, APP)))).toEqual(['identity-type-mismatch']);
  });

  it('that is not current, has no unique id or is not resolved gives unknown, never a modelled change', () => {
    for (const [owner, reason] of [
      [OLD, 'identity-not-current'],
      [ANON, 'identity-without-unique-id'],
      [GHOST, 'identity-unresolved'],
    ] as const) {
      const r = outcome(check(documented(put, ENV, owner)));
      expect(r).toMatchObject({ outcome: 'unknown', reasons: [reason] });
      expect(r).not.toHaveProperty('post');
    }
  });
});

describe('effects that are not the documented one', () => {
  const s = spec('iam:AttachRolePolicy');
  const target = s.slot(APP, s.parameters);
  const arn = varOf(F.arn);
  const claim = (effects: unknown[], writes: unknown[] | null) => claimDoc(s.operation, APP, s.parameters, { PolicyArn: arn }, transitionDoc(ENV, effects, writes));
  const other = slotOf(APP, 'identity-managed-attachment', { by: 'policy-arn', policyArn: 'arn:aws:iam::111111111111:policy/Other' });

  it('another kind, slot, owner or variable is a mismatch', () => {
    expect(codes(check(claim([removeOf('e-1', target)], [{ op: 'remove', slot: target }])))).toEqual(['effect-mismatch']);
    expect(codes(check(claim([setOf('e-1', other, arn)], [{ op: 'put', slot: other, value: POLICY_ARN }])))).toEqual(['effect-mismatch']);
    const bobs = slotOf(BOB, 'identity-managed-attachment', { by: 'policy-arn', policyArn: POLICY_ARN });
    expect(codes(check(claim([setOf('e-1', bobs, arn)], [{ op: 'put', slot: bobs, value: POLICY_ARN }])))).toEqual(['effect-mismatch']);
    expect(codes(check(claim([setOf('e-1', target, varOf(F.other))], [{ op: 'put', slot: target, value: 'arn:aws:iam::111111111111:policy/Other' }])))).toEqual(['effect-mismatch']);
  });

  it('an extra or a missing effect is a mismatch, also when an unidentified effect stands in its place', () => {
    const keep = slotOf(APP, 'identity-inline', { by: 'name', name: 'keep' });
    expect(codes(check(claim([setOf('e-1', target, arn), removeOf('e-2', keep)], [{ op: 'put', slot: target, value: POLICY_ARN }, { op: 'remove', slot: keep }])))).toEqual(['effect-mismatch']);
    expect(codes(check(claim([{ effectId: 'e-1', kind: 'unidentified', target, reason: 'the attachment' }], null)))).toEqual(['effect-mismatch']);
    expect(codes(check(claim([setOf('e-1', target, arn), { effectId: 'e-2', kind: 'rotate', target: keep }], null)))).toEqual(['effect-mismatch']);
  });

  it('an unidentified effect next to the documented one gives unknown, with no post-state', () => {
    const r = outcome(check(claim([setOf('e-1', target, arn), { effectId: 'e-2', kind: 'unidentified', target: null, reason: 'something else may change' }], null)));
    expect(r).toMatchObject({ outcome: 'unknown', reasons: ['unknown-effect'], unidentified: ['e-2'] });
    expect(r).not.toHaveProperty('post');
  });
});

describe('values', () => {
  it('without a value at the request give unknown', () => {
    const s = spec('iam:PutRolePolicy');
    const target = s.slot(APP, s.parameters);
    const u = varOf(F.unknown);
    const r = outcome(check(claimDoc(s.operation, APP, s.parameters, { PolicyDocument: u }, transitionDoc(ENV, [setOf('e-1', target, u)], null))));
    expect(r).toMatchObject({ outcome: 'unknown', reasons: ['value-undetermined'], undetermined: ['e-1'] });
  });

  it('must equal the identifying parameter, and a put never writes an absence', () => {
    const s = spec('iam:PutRolePermissionsBoundary');
    const target = s.slot(APP, s.parameters);
    const other = varOf(F.other);
    expect(codes(check(claimDoc(s.operation, APP, s.parameters, { PermissionsBoundary: other }, transitionDoc(ENV, [setOf('e-1', target, other)], [{ op: 'put', slot: target, value: 'arn:aws:iam::111111111111:policy/Other' }]))))).toEqual(['value-mismatch']);
    const p = spec('iam:PutRolePolicy');
    const inline = p.slot(APP, p.parameters);
    const absent = varOf(F.absent);
    expect(codes(check(claimDoc(p.operation, APP, p.parameters, { PolicyDocument: absent }, transitionDoc(ENV, [setOf('e-1', inline, absent)], [{ op: 'remove', slot: inline }]))))).toEqual(['value-mismatch']);
  });
});

describe('parameters', () => {
  const s = spec('iam:PutRolePolicy');
  const c = documented(s);
  it('are exactly the documented ones, within their documented domains', () => {
    expect(codes(check(with_(c, { parameters: {} })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(c, { parameters: { PolicyName: 'keep', RoleName: 'app' } })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(c, { parameters: { PolicyName: 'has space' } })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(c, { parameters: { PolicyName: 'x'.repeat(129) } })))).toEqual(['parameter-invalid']);
    expect(outcome(check(documented({ ...s, parameters: { PolicyName: 'x'.repeat(128) } }))).outcome).toBe('modelled');
    expect(codes(check(with_(c, { values: {} })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(c, { values: { PolicyDocument: varOf(F.doc), Other: varOf(F.doc) } })))).toEqual(['parameter-invalid']);
    const a = documented(spec('iam:AttachRolePolicy'));
    expect(codes(check(with_(a, { parameters: { PolicyArn: 'arn:aws:iam::1:p' } })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(a, { parameters: { PolicyArn: 'urn:aws:iam::111111111111:policy/Reader' } })))).toEqual(['parameter-invalid']);
    // An ARN is 20 to 2048 characters: 19 is outside; 20 and 2048 are inside (the value then differs from the variable).
    expect(codes(check(with_(a, { parameters: { PolicyArn: `arn:${'p'.repeat(15)}` } })))).toEqual(['parameter-invalid']);
    // Beyond 2048 characters a parameter is outside the claim contract itself.
    expect(codes(check(with_(a, { parameters: { PolicyArn: `arn:${'p'.repeat(2045)}` } })))).toEqual(['malformed']);
    expect(codes(check(with_(a, { parameters: { PolicyArn: `arn:${'p'.repeat(16)}` } })))).toEqual(['effect-mismatch']);
    expect(codes(check(with_(a, { parameters: { PolicyArn: `arn:${'p'.repeat(2044)}` } })))).toEqual(['effect-mismatch']);
    const b = documented(spec('iam:PutRolePermissionsBoundary'));
    expect(codes(check(with_(b, { parameters: { PermissionsBoundary: 'Boundary' } })))).toEqual(['parameter-invalid']);
    expect(codes(check(with_(b, { parameters: {} })))).toEqual(['parameter-invalid']);
  });

  it('have domains with exact bounds', () => {
    expect([127, 128, 129].map((n) => inParameterDomain('iam-name', 'n'.repeat(n)))).toEqual([true, true, false]);
    expect(['', 'a b', 'a/b', 'a+=,.@-_'].map((v) => inParameterDomain('iam-name', v))).toEqual([false, false, false, true]);
    expect([15, 16, 2044, 2045].map((n) => inParameterDomain('policy-arn', `arn:${'p'.repeat(n)}`))).toEqual([false, true, true, false]);
    expect(inParameterDomain('policy-arn', `urn:${'p'.repeat(20)}`)).toBe(false);
  });

  it('beyond the bound are a bounds issue, and a parameter name must be a name', () => {
    const many = Object.fromEntries(Array.from({ length: OPERATION_CLAIM_LIMITS.maxParameters + 1 }, (_, i) => [`P${String(i)}`, 'x']));
    expect(codes(check(with_(c, { parameters: many })))).toEqual(['bounds']);
    expect(codes(check(with_(c, { values: many })))).toEqual(['bounds']);
    expect(codes(check(with_(c, { parameters: { 'Policy-Name': 'keep' } })))).toEqual(['malformed']);
  });
});

describe('form, versions and support', () => {
  const c = documented(spec('iam:DeleteRolePolicy'));
  it('refuses malformed claims and other versions with a controlled issue', () => {
    for (const bad of [null, 1, 'claim', [], {}]) expect(codes(check(bad))).toEqual(['malformed']);
    expect(codes(check(with_(c, { schema: 'stratovigil.operation-claim/v0.2' })))).toEqual(['unsupported-version']);
    expect(codes(check(with_(c, { contractVersion: '0.2.0' })))).toEqual(['unsupported-version']);
    expect(codes(check(with_(c, { catalogVersion: '0.2.0' })))).toEqual(['unsupported-version']);
    expect(codes(check(with_(c, { extra: true })))).toEqual(['malformed']);
    expect(codes(readOperationClaim(new TextEncoder().encode('{"schema":'), ctx))).toEqual(['decode']);
    expect(codes(readOperationClaim(new Uint8Array(OPERATION_CLAIM_LIMITS.maxSerializedBytes + 1).fill(32), ctx))).toEqual(['bounds']);
  });

  it('needs the validated adapter output of the base of the environment', () => {
    expect(codes(check(c, { ...ctx, m1: JSON.parse(JSON.stringify(M1)) as M1OverlayAdapterOutput }))).toEqual(['unvalidated-support']);
    const other = { ...ctx, support: { ...W.support, state: { ...W.support.state, stateDigest: '0'.repeat(64) } } };
    expect(codes(check(c, other))).toEqual(['unvalidated-support']);
  });

  it('keeps the issue code of the abstract checker for an invalid transition', () => {
    const t = c['transition'] as Record<string, unknown>;
    const r = check(with_(c, { transition: { ...t, pre: { ...(t['pre'] as object), environmentDigest: 'a'.repeat(64) } } }));
    expect(codes(r)).toEqual(['transition-invalid']);
    expect(!r.ok && r.issues[0]?.transitionCode).toBe('pre-mismatch');
    expect(codes(check(with_(c, { transition: 'not a transition' })))).toEqual(['transition-invalid']);
  });
});

/**
 * Generated claims against an oracle written from the documented effects:
 * a claim gives `modelled` only when its single identified effect is the
 * documented one and its target is a current identity with a unique id.
 */
describe('generated claims against the documented effects', () => {
  it('agree with the oracle', () => {
    const owners = [APP, BOB, OLD, ANON];
    fc.assert(
      fc.property(fc.constantFrom(...SPECS), fc.constantFrom(...owners), fc.constantFrom('documented', 'kind', 'variable', 'extra', 'unidentified'), (s, owner, change) => {
        const target = s.slot(owner, s.parameters);
        const v = s.value === null ? null : varOf(F[s.value.fact]);
        const documentedEffect = v === null ? removeOf('e-1', target) : setOf('e-1', target, v);
        const write = s.value === null ? { op: 'remove', slot: target } : { op: 'put', slot: target, value: s.value.written };
        let effects: unknown[] = [documentedEffect];
        let writes: unknown[] | null = [write];
        if (change === 'kind') {
          effects = [v === null ? setOf('e-1', target, varOf(F.doc)) : removeOf('e-1', target)];
          writes = [v === null ? { op: 'put', slot: target, value: DOC } : { op: 'remove', slot: target }];
        } else if (change === 'variable' && v !== null) {
          // Another variable than the documented one.
          const alt = s.value?.fact === 'bnd' ? F.other : F.bnd;
          effects = [setOf('e-1', target, varOf(alt))];
          writes = [{ op: 'put', slot: target, value: alt === F.bnd ? BOUNDARY_ARN : 'arn:aws:iam::111111111111:policy/Other' }];
        } else if (change === 'extra') {
          const keep = slotOf(owner, 'identity-inline', { by: 'name', name: 'extra' });
          effects = [documentedEffect, removeOf('e-2', keep)];
          writes = [write, { op: 'remove', slot: keep }];
        } else if (change === 'unidentified') {
          effects = [documentedEffect, { effectId: 'e-2', kind: 'unidentified', target: null, reason: 'r' }];
          writes = null;
        }
        const values = s.value === null ? {} : { [s.value.parameter]: v ?? '' };
        const r = check(claimDoc(s.operation, owner, s.parameters, values, transitionDoc(ENV, effects, writes)));
        const typeOk = owner.includes(`:${s.target}:`);
        const established = owner === APP || owner === BOB;
        const mismatch = change === 'kind' || change === 'extra' || (change === 'variable' && v !== null);
        if (!typeOk) return !r.ok && r.issues[0]?.code === 'identity-type-mismatch';
        if (mismatch) return !r.ok && r.issues.every((i) => i.code === 'effect-mismatch');
        if (!r.ok) return false;
        if (change === 'unidentified') return r.value.outcome === 'unknown' && r.value.reasons.includes('unknown-effect');
        return established ? r.value.outcome === 'modelled' : r.value.outcome === 'unknown';
      }),
      { numRuns: 200 },
    );
  });
});

it('the world declares what it relies on', () => {
  expect(DOC.startsWith('document-accepted:')).toBe(true);
  expect(POLICY_ARN).not.toBe(BOUNDARY_ARN);
});

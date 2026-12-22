// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A synthetic M1 world for operation claims (M4a): one current role with a
 * unique id (`app`), one current user (`bob`), a role whose existence is not
 * current (`old`), a role without a unique id (`anon`) and an owner M1 could
 * not resolve (`ghost`), and a role recreated under the same name (`twin`): an
 * earlier incarnation, deletion evidence, then the current incarnation, so
 * the earlier one is `superseded`. `app` has an inline policy `keep` under a complete
 * listing, a managed attachment of POLICY_ARN under an incomplete listing and
 * a boundary. An environment over the seed overlay declares the values the
 * claims write. Synthetic evidence only; nothing is executed.
 */
import {
  ABSTRACT_TRANSITION_CONTRACT_VERSION,
  ABSTRACT_TRANSITION_SCHEMA,
  M1_ADAPTER_WRITER,
  M1_SUBJECT_KIND,
  OPERATION_CLAIM_CONTRACT_VERSION,
  OPERATION_CLAIM_SCHEMA,
  type M1OverlayAdapterOutput,
  type SlotKey,
  type SlotRef,
  type StateOverlay,
  type VariableEnvironment,
} from '../../src/domain/index.js';
import { semanticConfigDigest } from '../../src/application/semantic-config.js';
import { applyWriteSet, encodeM1SlotKey, encodeM1Subject } from '../../src/evidence/index.js';
import { OPERATION_CATALOG_VERSION } from '../../src/transitions/index.js';
import { A1, SOURCES, T0, config, obs, roleOwner, roleSubject } from '../evidence/helpers.js';
import { D, U, created, after, fact, idOf, opening, point, req, val, type EnvWorld } from '../evidence/environment-world.js';
import { assess } from '../evidence/freshness-world.js';
import { POLICY, adapted, docSlot, inlineListing, listingContent, roleObs, world } from '../evidence/m1-adapter-world.js';
import { writeSetDoc } from '../evidence/overlay-world.js';

export const POLICY_ARN = 'arn:aws:iam::111111111111:policy/Reader';
export const BOUNDARY_ARN = 'arn:aws:iam::111111111111:policy/Boundary';
export const DOC = 'document-accepted:sha256:' + 'd'.repeat(64);

/** Deletion evidence for a role name: a read of the role that found nothing. */
const roleAbsent = (name: string, at: string): Record<string, unknown> => obs({ subject: roleSubject(name), outcome: 'not-found', code: 'NoSuchEntity', at });
const user = (name: string, uniqueId = 'unknown') => ({ kind: 'principal', principalType: 'user', arn: `arn:aws:iam::${A1}:user/${name}`, uniqueId });
const emptyListing = (owner: Record<string, unknown>) => obs({ subject: inlineListing(owner), content: listingContent([]) });
const attachmentListing = obs({ subject: { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'identity-managed-attachment' }, content: { pagination: { pagesFetched: 1, truncated: 'unknown' }, filters: [], partialResults: false, items: [{ by: 'policy-arn', policyArn: POLICY_ARN }] } });
const boundaryListing = obs({ subject: { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'permissions-boundary' }, content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: [{ by: 'singleton' }] } });
const boundarySlot = obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'permissions-boundary', slotKey: { by: 'singleton' } }, content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: BOUNDARY_ARN } } });

/** The synthetic evidence below: bundle bytes, documents and the M1 snapshot of them. */
export const M1_EVIDENCE = world(
  [
    roleObs(),
    obs({ subject: { kind: 'principal', principalType: 'user', arn: `arn:aws:iam::${A1}:user/bob` }, content: { uniqueId: 'AIDAEXAMPLEEXAMPLE01', name: 'bob', path: '/' } }),
    roleObs('old', 'AROAOLDOLDOLDOLDOLD1', '2020-01-01T00:00:00Z'),
    obs({ subject: { kind: 'principal', principalType: 'role', arn: `arn:aws:iam::${A1}:role/anon` }, content: { uniqueId: 'unknown', name: 'anon', path: '/' } }),
    obs({ subject: inlineListing(), content: listingContent(['keep']) }),
    docSlot('d1', 'keep', 'keep.json'),
    attachmentListing,
    boundaryListing,
    boundarySlot,
    emptyListing(user('bob')),
    emptyListing(roleOwner('old')),
    emptyListing(roleOwner('anon')),
    emptyListing(roleOwner('ghost')),
    roleObs('twin', 'AROATWINFIRSTTWIN001', '2026-11-20T00:00:00Z'),
    roleAbsent('twin', '2026-11-25T00:00:00Z'),
    roleObs('twin', 'AROATWINSECONDTWIN02', T0),
    emptyListing(roleOwner('twin', A1, 'AROATWINFIRSTTWIN001')),
    emptyListing(roleOwner('twin', A1, 'AROATWINSECONDTWIN02')),
  ],
  { 'keep.json': POLICY },
  config(),
  SOURCES,
  // The digest `ingest` records, so that a stored run gives this very snapshot.
  semanticConfigDigest(config()),
);

export const M1: M1OverlayAdapterOutput = adapted(M1_EVIDENCE);
export const ownerOf = (needle: string): string => {
  const s = M1.subjects.find((x) => x.owner.includes(needle));
  if (s === undefined) throw new Error(`no subject ${needle}`);
  return s.owner;
};
export const APP = ownerOf('role/app#');
export const BOB = ownerOf('user/bob#');
export const OLD = ownerOf('role/old#');
export const ANON = ownerOf('role/anon#');
export const GHOST = ownerOf('role/ghost');
/** The superseded and the current incarnation of the recreated role. */
export const TWIN_OLD = ownerOf('role/twin#AROATWINFIRSTTWIN001');
export const TWIN = ownerOf('role/twin#AROATWINSECONDTWIN02');

/**
 * A validated M1 output of another evidence state: the same `bob` and `app`,
 * nothing else. Its identities match the environment's, its state does not.
 */
export const M1_OTHER_STATE: M1OverlayAdapterOutput = adapted(
  world(
    [
      roleObs(),
      obs({ subject: { kind: 'principal', principalType: 'user', arn: `arn:aws:iam::${A1}:user/bob` }, content: { uniqueId: 'AIDAEXAMPLEEXAMPLE01', name: 'bob', path: '/' } }),
      emptyListing(user('bob', 'AIDAEXAMPLEEXAMPLE01')),
      emptyListing(roleOwner('app')),
    ],
    {},
  ),
);

export const assessment = assess(M1.state, { defaultMaxAgeSeconds: 365 * 86_400 });
/** The environment world over the M1 seed overlay. */
export const W: EnvWorld = { state: M1.state, o0: M1.overlay, o1: M1.overlay, assessment, support: { state: M1.state, overlays: [M1.overlay], assessment } };

export const F = { doc: fact('policy-document'), arn: fact('policy-arn'), other: fact('other-arn'), bnd: fact('boundary-arn'), absent: fact('absent-value'), unknown: fact('unknown-value') };

/** One request over the seed overlay with the values the claims write. */
export function environment(): VariableEnvironment {
  return after(W, created(W), opening(M1.overlay, 'request', [D(F.doc, val(DOC)), D(F.arn, val(POLICY_ARN)), D(F.other, val('arn:aws:iam::111111111111:policy/Other')), D(F.bnd, val(BOUNDARY_ARN)), D(F.absent, { kind: 'absent' }), U(F.unknown)]));
}
export const ENV = environment();
export const varOf = (subject: (typeof F)[keyof typeof F], env = ENV): string => idOf(W, env, 1, subject);

export const slotOf = (identityId: string, slotClass: string, key: SlotKey): SlotRef => ({ subjectKind: M1_SUBJECT_KIND, subject: encodeM1Subject(identityId), slotClass, slotKey: encodeM1SlotKey(key) });
export const setOf = (effectId: string, target: SlotRef, variableId: string) => ({ effectId, kind: 'set', target, variableId });
export const removeOf = (effectId: string, target: SlotRef) => ({ effectId, kind: 'remove', target });

/** A transition document over `base`; the write set and post-state are those of `writes`. */
export function transitionDoc(env: VariableEnvironment, effects: readonly unknown[], writes: readonly unknown[] | null, base: StateOverlay = M1.overlay, ordinal = 1, transitionId = 't-1'): Record<string, unknown> {
  const ws = writes === null ? null : writeSetDoc(base.overlayDigest, `ws-${transitionId}`, [...writes], M1_ADAPTER_WRITER);
  let post: string | null = null;
  if (ws !== null) {
    const r = applyWriteSet(base, ws);
    post = r.ok ? r.value.overlayDigest : 'f'.repeat(64);
  }
  return {
    schema: ABSTRACT_TRANSITION_SCHEMA,
    contractVersion: ABSTRACT_TRANSITION_CONTRACT_VERSION,
    transitionId,
    pre: { environmentDigest: env.environmentDigest, request: req(env, ordinal), overlay: point(base) },
    effects: [...effects],
    writeSet: ws,
    post: post === null ? null : { overlayDigest: post },
  };
}

export function claimDoc(operation: string, identityId: string, parameters: Record<string, string>, values: Record<string, string>, transition: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { schema: OPERATION_CLAIM_SCHEMA, contractVersion: OPERATION_CLAIM_CONTRACT_VERSION, claimId: 'c-1', catalogVersion: OPERATION_CATALOG_VERSION, operation, target: { identityId }, parameters, values, transition, ...extra };
}

/**
 * The documented claim of an operation of the catalog, written out here
 * independently of the catalog: the slot, the effect, the value and the write.
 */
export interface Spec {
  readonly operation: string;
  readonly target: 'role' | 'user';
  readonly slot: (owner: string, p: Record<string, string>) => SlotRef;
  readonly parameters: Record<string, string>;
  readonly kind: 'set' | 'remove';
  readonly value: { readonly parameter: string; readonly fact: keyof typeof F; readonly written: string } | null;
}
const inline = (owner: string, p: Record<string, string>): SlotRef => slotOf(owner, 'identity-inline', { by: 'name', name: p['PolicyName'] ?? '' });
const attachment = (owner: string, p: Record<string, string>): SlotRef => slotOf(owner, 'identity-managed-attachment', { by: 'policy-arn', policyArn: p['PolicyArn'] ?? '' });
const boundary = (owner: string): SlotRef => slotOf(owner, 'permissions-boundary', { by: 'singleton' });

export const SPECS: readonly Spec[] = (['Role', 'User'] as const).flatMap((t) => {
  const target = t === 'Role' ? 'role' : 'user';
  return [
    { operation: `iam:Put${t}Policy`, target, slot: inline, parameters: { PolicyName: 'keep' }, kind: 'set', value: { parameter: 'PolicyDocument', fact: 'doc', written: DOC } },
    { operation: `iam:Delete${t}Policy`, target, slot: inline, parameters: { PolicyName: 'keep' }, kind: 'remove', value: null },
    { operation: `iam:Attach${t}Policy`, target, slot: attachment, parameters: { PolicyArn: POLICY_ARN }, kind: 'set', value: { parameter: 'PolicyArn', fact: 'arn', written: POLICY_ARN } },
    { operation: `iam:Detach${t}Policy`, target, slot: attachment, parameters: { PolicyArn: POLICY_ARN }, kind: 'remove', value: null },
    { operation: `iam:Put${t}PermissionsBoundary`, target, slot: boundary, parameters: { PermissionsBoundary: BOUNDARY_ARN }, kind: 'set', value: { parameter: 'PermissionsBoundary', fact: 'bnd', written: BOUNDARY_ARN } },
    { operation: `iam:Delete${t}PermissionsBoundary`, target, slot: boundary, parameters: {}, kind: 'remove', value: null },
  ] satisfies Spec[];
});

/** The documented claim of a spec, on the owner of its target type. */
export function documented(spec: Spec, env = ENV, owner = spec.target === 'role' ? APP : BOB): Record<string, unknown> {
  const target = spec.slot(owner, spec.parameters);
  const effect = spec.value === null ? removeOf('e-1', target) : setOf('e-1', target, varOf(F[spec.value.fact], env));
  const write = spec.value === null ? { op: 'remove', slot: target } : { op: 'put', slot: target, value: spec.value.written };
  return claimDoc(spec.operation, owner, spec.parameters, spec.value === null ? {} : { [spec.value.parameter]: varOf(F[spec.value.fact], env) }, transitionDoc(env, [effect], [write]));
}

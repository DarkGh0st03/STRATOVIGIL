// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A synthetic history with a request for each step: `bob` assumes `app`,
 * the session changes inline policies of `app`, and then assumes `target`.
 * Every step, request and document is written by the test; nothing builds or
 * searches a history. Synthetic evidence only.
 */
import { INITIAL_SESSION, LAUNCHED_SESSION_NAME, M1_ADAPTER_WRITER, REQUEST_SPEC_SCHEMA, STEP_PARTS, partId, type DeclaredKeyDomain, type InitialSession, type LaunchInstanceStep, type OverlayLayer, type PositionRequest, type ReadObjectStep, type RequestSpec, type StateOverlay, type StepPart, type WrittenDocument } from '../../src/domain/index.js';
import { applyWriteSet, m1ContentValue, type GroupEvidenceSupply } from '../../src/evidence/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { prepareGroupSources, recordTransitionHistory, type ClassifyHistoryInput } from '../../src/validation/index.js';
import { D, after, created, fact, idOf, opening, val, type EnvWorld } from '../evidence/environment-world.js';
import { assess } from '../evidence/freshness-world.js';
import { adapted, world, type World as M1World } from '../evidence/m1-adapter-world.js';
import { writeSetDoc } from '../evidence/overlay-world.js';
import { LONG_TERM, assumeStep, historyDoc, opStep, type Assume } from '../validation/history-world.js';
import { MemoryStore } from '../validation/memory-store.js';
import { claimDoc, removeOf, setOf, slotOf, transitionDoc } from '../validation/operation-world.js';
import { MEMBER, buildWorld, type ResourceSpec, type WorldSpec } from '../validation/world.js';
import { CALLER, TARGET, allow, doc, trusts } from './request-world.js';

export const BOB_ARN = `arn:aws:iam::${MEMBER}:user/bob`;
/** The session of `app` that the step `s1` opens. */
export const APP_SESSION = `arn:aws:sts::${MEMBER}:assumed-role/app/session-s1`;

/** What lets `app` change its own policies and boundary. */
export const CHANGES_ITSELF = { Effect: 'Allow', Action: 'iam:*', Resource: CALLER };

/** One change of `app` by its own session: an inline policy, a managed policy (`attach`, `detach`) or its boundary (`limit`, `unlimit`). */
export type Change =
  | { readonly op: 'attach' | 'detach' | 'limit'; readonly policyArn: string }
  | { readonly op: 'unlimit' }
  | { readonly op: 'put'; readonly name: string; readonly document: object; readonly supplied?: boolean } | { readonly op: 'delete'; readonly name: string };
export interface HistoryCase {
  readonly inline?: Readonly<Record<string, object>>;
  readonly trust?: object;
  /** The trust policy of `app`, in place of one that names the account. */
  readonly appTrust?: object;
  /** The condition under which `target` may assume `app` again. */
  readonly back?: object;
  readonly changes?: readonly Change[];
  /** `bob` makes the changes with the credentials of the user, before the first role assumption. */
  readonly byUser?: true;
  /** The session of `app` in which the history begins, in place of the assumption by `bob` (`s1`). */
  readonly begins?: InitialSession;
  /** What the two role assumptions pass. */
  readonly first?: Assume;
  /** null: the history ends with the changes. */
  readonly last?: Assume | null;
  /** `s2` launches an instance with the role `target`, in place of assuming it. */
  readonly launch?: Partial<Pick<LaunchInstanceStep, 'instanceProfile' | 'resources'>>;
  /** After that the session of `target`, or that of `app` when it assumed nothing, reads an object (`r1`). `own` is a policy of `target`, `bucket` that of the bucket and `key` that of the key, when the step has one: its request (`r1.decrypt`) is then there unless it is left out. */
  readonly reads?: { readonly own?: object; readonly bucket?: object; readonly key?: object; /** The network of the request. */ readonly from?: readonly ResourceSpec[]; readonly step?: Partial<Pick<ReadObjectStep, 'objectArn' | 'encryption'>> };
  /** After that the session of `target` assumes `app` again (`s3`). */
  readonly returns?: true;
  /** Changes of the requests, by step; null leaves the request out. That of a permission beside the step (`s2.tag-session`) is there only when it is named here. */
  readonly requests?: Readonly<Record<string, Partial<RequestSpec> | null>>;
  readonly domains?: Readonly<Record<string, readonly DeclaredKeyDomain[]>>;
  readonly world?: Partial<WorldSpec>;
  /** Evidence about the groups of `bob`: made for this M1 world, with the documents it names. */
  readonly groups?: (m1: M1World) => { readonly supply: GroupEvidenceSupply; readonly files: Readonly<Record<string, string>> };
}
/** The resources of a launch that names what AWS requires. */
export const LAUNCHED = ['instance/*', 'network-interface/*', 'volume/*', 'subnet/subnet-0a1b2c3d', 'security-group/sg-0a1b2c3d'].map((r) => `arn:aws:ec2:eu-west-1:${MEMBER}:${r}`).concat('arn:aws:ec2:eu-west-1::image/ami-0a1b2c3d');
export const PROFILE = { arn: `arn:aws:iam::${MEMBER}:instance-profile/target`, assumptionId: 'profile-holds-target' };
/** The object that a step reads, of the account of every role here. */
export const BUCKET = 'arn:aws:s3:::data-1';
export const OBJECT = `${BUCKET}/reports/a.txt`;
export const KEY = `arn:aws:kms:eu-west-1:${MEMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
export const ENCRYPTED = { state: 'kms', keyArn: KEY, assumptionId: 'encrypts-the-object' } as const;
export const PLAIN = { state: 'without-kms', assumptionId: 'no-kms-key' } as const;
export type HistoryInput = Omit<ClassifyHistoryInput, 'store'> & { readonly store: MemoryStore; readonly groupEvidence?: unknown };

const NO_ENDPOINT = { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' } as const;
const BY_S3 = { state: 'by-amazon-s3', assumptionId: 'read-from-s3' } as const;
const NO_SESSION_POLICY = { state: 'none', assumptionId: 'no-session-policy' } as const;

/** The documented call of a change, with the parameter whose value it writes. */
function callOf(change: Change): { readonly operation: string; readonly parameters: Record<string, string>; readonly written: string } {
  switch (change.op) {
    case 'put':
    case 'delete':
      return { operation: change.op === 'put' ? 'iam:PutRolePolicy' : 'iam:DeleteRolePolicy', parameters: { PolicyName: change.name }, written: 'PolicyDocument' };
    case 'attach':
    case 'detach':
      return { operation: change.op === 'attach' ? 'iam:AttachRolePolicy' : 'iam:DetachRolePolicy', parameters: { PolicyArn: change.policyArn }, written: 'PolicyArn' };
    case 'limit':
      return { operation: 'iam:PutRolePermissionsBoundary', parameters: { PermissionsBoundary: change.policyArn }, written: 'PermissionsBoundary' };
    case 'unlimit':
      return { operation: 'iam:DeleteRolePermissionsBoundary', parameters: {}, written: '' };
  }
}

export function historyCase(c: HistoryCase, evaluator: Evaluator): HistoryInput {
  const roleTrust = doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'sts:AssumeRole' });
  const built = buildWorld({
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [
      { arn: BOB_ARN, type: 'user', uniqueId: 'AIDAEXAMPLEEXAMPLE01', inline: { go: doc(allow(undefined, { Resource: CALLER })), ...(c.byUser === true ? { change: doc(CHANGES_ITSELF) } : {}) }, boundary: null },
      { arn: CALLER, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE01', trust: c.appTrust ?? roleTrust, inline: { ...(c.inline ?? { ask: doc(allow()) }), itself: doc(CHANGES_ITSELF) }, boundary: null },
      { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust: c.trust ?? doc(trusts()), inline: { back: doc(allow(c.back, { Resource: CALLER })), ...(c.reads?.own === undefined ? {} : { read: c.reads.own }) }, boundary: null },
    ],
    ...(c.reads === undefined ? {} : { resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: c.reads.from === undefined ? null : 'eu-west-1', policy: c.reads.bucket ?? null }, ...(c.reads.from ?? []), ...(c.reads.key === undefined ? [] : [{ arn: KEY, type: 'key', account: MEMBER, policy: c.reads.key }])] }),
    ...c.world,
  });
  const evidence = world(built.observations, built.files, built.config);
  const m1 = adapted(evidence);
  const groups = c.groups?.(evidence);
  const sources = groups === undefined ? undefined : prepareGroupSources(groups.supply, evidence.snapshot);
  if (sources?.ok === false) throw new Error(sources.issues.join('; '));
  const store = MemoryStore.of({ ...built.files, ...groups?.files });
  const idOfArn = (arn: string): string => evidence.snapshot.identities.find((i) => i.arn === arn)?.identityId ?? 'none';
  const [bob, app, target] = [idOfArn(BOB_ARN), idOfArn(CALLER), idOfArn(TARGET)];

  // The overlays after each change, and the documents the changes write.
  const documents: WrittenDocument[] = [];
  const overlays: StateOverlay[] = [m1.overlay];
  const plans = (c.changes ?? []).map((change, i) => {
    const slot =
      change.op === 'put' || change.op === 'delete'
        ? slotOf(app, 'identity-inline', { by: 'name', name: change.name })
        : change.op === 'attach' || change.op === 'detach'
          ? slotOf(app, 'identity-managed-attachment', { by: 'policy-arn', policyArn: change.policyArn })
          : slotOf(app, 'permissions-boundary', { by: 'singleton' });
    let value: string | null = change.op === 'attach' || change.op === 'limit' ? change.policyArn : null;
    if (change.op === 'put') {
      const { raw, canonical } = store.add(JSON.stringify(change.document));
      if (canonical === null) throw new Error('not a document');
      const written: WrittenDocument = { state: 'document', document: { state: 'accepted', file: `written-${String(i + 1)}.json`, raw, canonical, grammar: 'not-validated' } };
      value = m1ContentValue(written);
      if (change.supplied !== false) documents.push(written);
    }
    const writes: OverlayLayer['writes'] = [value === null ? { op: 'remove', slot } : { op: 'put', slot, value }];
    const before = overlays[i] as StateOverlay;
    const applied = applyWriteSet(before, writeSetDoc(before.overlayDigest, `ws-t-${String(i + 1)}`, writes, M1_ADAPTER_WRITER));
    if (!applied.ok) throw new Error(JSON.stringify(applied.issues));
    overlays.push(applied.value);
    return { change, slot, value, writes, before };
  });
  const assessment = assess(m1.state, { defaultMaxAgeSeconds: 365 * 86_400 });
  const w: EnvWorld = { state: m1.state, o0: m1.overlay, o1: overlays.at(-1) as StateOverlay, assessment, support: { state: m1.state, overlays, assessment } };
  const content = fact('written-value');
  const environment = after(w, created(w), ...(plans.length === 0 ? [opening(m1.overlay, 'r1')] : plans.map((p, i) => opening(p.before, `r${String(i + 1)}`, p.value === null ? [] : [D(content, val(p.value))]))));
  const { begins } = c;
  const session = { identityId: app, session: begins === undefined ? 's1' : INITIAL_SESSION };
  const sessionArn = begins === undefined ? APP_SESSION : `arn:aws:sts::${MEMBER}:assumed-role/app/${begins.sessionName}`;
  const entry = begins === undefined ? [assumeStep('s1', LONG_TERM(bob), { ...c.first, target: app })] : [];
  const changer = c.byUser === true ? { step: LONG_TERM(bob), arn: BOB_ARN, sessionPolicy: { state: 'unknown' } as const } : { step: session, arn: sessionArn, sessionPolicy: NO_SESSION_POLICY };
  const steps = [
    ...(c.byUser === true ? [] : entry),
    ...plans.map((p, i) => {
      const id = String(i + 1);
      const variable = p.value === null ? null : idOf(w, environment, i + 1, content);
      const effect = variable === null ? removeOf('e-1', p.slot) : setOf('e-1', p.slot, variable);
      const { operation, parameters, written } = callOf(p.change);
      return opStep(`o${id}`, changer.step, claimDoc(operation, app, parameters, variable === null ? {} : { [written]: variable }, transitionDoc(environment, [effect], p.writes, p.before, i + 1, `t-${id}`), { claimId: `c-${id}` }));
    }),
    ...(c.byUser === true ? entry : []),
    ...(c.launch !== undefined ? [{ kind: 'launch-instance', stepId: 's2', actor: session, target: { identityId: target }, instanceProfile: PROFILE, resources: LAUNCHED, ...c.launch }] : c.last === null ? [] : [assumeStep('s2', session, { ...c.last, target })]),
    ...(c.reads === undefined ? [] : [{ kind: 'read-object', stepId: 'r1', actor: c.last === null && c.launch === undefined ? session : { identityId: target, session: 's2' }, objectArn: OBJECT, encryption: PLAIN, ...c.reads.step }]),
    ...(c.returns === true ? [assumeStep('s3', { identityId: target, session: 's2' }, { target: app })] : []),
  ];
  const history = historyDoc(steps, begins === undefined ? bob : app, { ...(begins === undefined ? {} : { initial: { identityId: app, session: begins } }), pre: { environmentDigest: environment.environmentDigest, overlayDigest: m1.overlay.overlayDigest } }, environment) as unknown as ClassifyHistoryInput['history'];
  const record = recordTransitionHistory(history, { environment, support: w.support, m1 });

  const base: Pick<RequestSpec, 'schema' | 'resourceAccountId' | 'network' | 'declaredContext'> = { schema: REQUEST_SPEC_SCHEMA, resourceAccountId: MEMBER, network: NO_ENDPOINT, declaredContext: [] };
  const acts: Record<string, RequestSpec> = {
    s1: { ...base, requestId: 'req-s1', principalArn: BOB_ARN, action: 'sts:AssumeRole', resourceArn: CALLER, sessionPolicy: { state: 'unknown' } },
    s2: { ...base, requestId: 'req-s2', principalArn: sessionArn, action: c.launch === undefined ? 'sts:AssumeRole' : 'iam:PassRole', resourceArn: TARGET, sessionPolicy: NO_SESSION_POLICY },
    s3: { ...base, requestId: 'req-s3', principalArn: `arn:aws:sts::${MEMBER}:assumed-role/target/${c.launch === undefined ? 'session-s2' : LAUNCHED_SESSION_NAME}`, action: 'sts:AssumeRole', resourceArn: CALLER, sessionPolicy: NO_SESSION_POLICY },
  };
  acts['r1'] = { ...(acts[c.last === null && c.launch === undefined ? 's2' : 's3'] as RequestSpec), requestId: 'req-r1', action: 's3:GetObject', resourceArn: c.reads?.step?.objectArn ?? OBJECT, objectOwner: { state: 'bucket-owner-enforced', assumptionId: 'no-acls' } };
  const launched = c.launch === undefined ? [] : (c.launch.resources ?? LAUNCHED);
  plans.forEach((p, i) => {
    acts[`o${String(i + 1)}`] = { ...base, requestId: `req-o${String(i + 1)}`, principalArn: changer.arn, action: callOf(p.change).operation, resourceArn: CALLER, sessionPolicy: changer.sessionPolicy };
  });
  const requests = steps.flatMap(({ stepId }): PositionRequest[] => {
    const change = c.requests?.[stepId];
    const beside = (Object.keys(STEP_PARTS) as StepPart[]).flatMap((part): PositionRequest[] => {
      const id = partId(stepId, part);
      const own = c.requests?.[id];
      return own == null ? [] : [{ stepId: id, spec: { ...acts[stepId], requestId: `req-${id}`, action: STEP_PARTS[part], ...own }, domains: [...(c.domains?.[id] ?? [])] }];
    });
    const encryption = stepId === 'r1' ? c.reads?.step?.encryption : undefined;
    const own = c.requests?.['r1.decrypt'];
    if (encryption?.state === 'kms' && own !== null) {
      const spec = { ...acts['r1'], objectOwner: undefined, requestId: 'req-r1.decrypt', action: 'kms:Decrypt', resourceArn: encryption.keyArn, network: BY_S3, keyGrants: { state: 'none', assumptionId: 'no-grants' }, ...own };
      beside.push({ stepId: 'r1.decrypt', spec: Object.fromEntries(Object.entries(spec).filter(([, v]) => v !== undefined)), domains: [...(c.domains?.['r1.decrypt'] ?? [])] });
    }
    // One for each resource of a launch, and they are there unless they are left out.
    const resources = (stepId === 's2' ? launched : []).flatMap((resourceArn, i): PositionRequest[] => {
      const id = `s2.resource-${String(i + 1)}`;
      const own = c.requests?.[id];
      return own === null ? [] : [{ stepId: id, spec: { ...acts['s2'], requestId: `req-${id}`, action: 'ec2:RunInstances', resourceArn, ...own }, domains: [...(c.domains?.[id] ?? [])] }];
    });
    return [...(change === null ? [] : [{ stepId, spec: Object.fromEntries(Object.entries({ ...acts[stepId], ...change }).filter(([, v]) => v !== undefined)), domains: [...(c.domains?.[stepId] ?? [])] }]), ...beside, ...resources];
  });
  const ref = (fill: string) => ({ kind: 'canonical', sha256: fill.repeat(64), size: 1 }) as const;
  return { history, conclusion: record.conclusion, references: { suppliedHistory: ref('a'), historyVerification: ref('b') }, m1, overlays, snapshot: evidence.snapshot, requests, documents, store, evaluator, ...(groups === undefined ? {} : { groups: sources?.value, groupEvidence: groups.supply.evidence }) };
}

/**
 * Up to three role assumptions that begin with the long-term identity of the role
 * `app`: `app` assumes `target`, whose session assumes `app` again, and so on. The history contract
 * begins with a user; this input, with a conclusion written by hand, begins
 * with a role and needs no evidence about groups.
 */
export function establishedCase(c: Pick<HistoryCase, 'trust' | 'back' | 'requests' | 'inline'> & { readonly steps: 1 | 2 | 3 }, evaluator: Evaluator): HistoryInput {
  const base = historyCase({ ...c, requests: {} }, evaluator);
  const idOfArn = (arn: string): string => base.snapshot.identities.find((i) => i.arn === arn)?.identityId ?? 'none';
  const [app, target] = [idOfArn(CALLER), idOfArn(TARGET)];
  const steps = [assumeStep('s2', LONG_TERM(app), { target }), assumeStep('s3', { identityId: target, session: 's2' }, { target: app }), assumeStep('s4', { identityId: app, session: 's3' }, { target })].slice(0, c.steps);
  const principal = (identityId: string, session: string) => ({ identityId, session, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false });
  const done = [
    { stepId: 's2', kind: 'assume-role' as const, principal: principal(target, 's2'), chained: false },
    { stepId: 's3', kind: 'assume-role' as const, principal: principal(app, 's3'), chained: true },
    { stepId: 's4', kind: 'assume-role' as const, principal: principal(target, 's4'), chained: true },
  ].slice(0, c.steps);
  const s2 = (base.requests.find((r) => (r as PositionRequest).stepId === 's2') as { spec: RequestSpec }).spec;
  const acts: Record<string, RequestSpec> = {
    s2: { ...s2, principalArn: CALLER, sessionPolicy: { state: 'unknown' } },
    s3: { ...s2, requestId: 'req-s3', principalArn: `arn:aws:sts::${MEMBER}:assumed-role/target/session-s2`, resourceArn: CALLER },
    s4: { ...s2, requestId: 'req-s4', principalArn: `arn:aws:sts::${MEMBER}:assumed-role/app/session-s3` },
  };
  const conclusion = { outcome: 'consistent', historyId: 'h-1', steps: done, final: { principal: done.at(-1)?.principal, overlay: base.m1.overlay.overlayDigest }, undischarged: [] } as unknown as HistoryInput['conclusion'];
  return {
    ...base,
    history: { ...base.history, initial: { identityId: app }, steps },
    conclusion,
    requests: steps.map(({ stepId }) => ({ stepId, spec: { ...acts[stepId], ...c.requests?.[stepId] }, domains: [] })),
  };
}

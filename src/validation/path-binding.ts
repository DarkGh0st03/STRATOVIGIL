// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Binds a declared candidate path to a supplied history and to its requests
 * (M4d). It walks the steps of the history and the transitions of the
 * candidate side by side and names every difference. It repairs none, and it
 * completes neither side. Pure.
 */
import {
  AbstractTransition,
  AssumeRoleStep,
  CandidatePath,
  DeclaredKeyDomain,
  LONG_TERM_CAPABILITY,
  LaunchInstanceStep,
  ReadObjectStep,
  SESSION_CAPABILITY,
  OperationClaim,
  OperationStep,
  PATH_BINDING_LIMITS,
  PATH_BINDING_SCHEMA,
  PathBinding,
  PositionRequest,
  RequestSpec,
  STEP_FAMILY,
  decryptPartId,
  launchPartId,
  partId,
  StateWriteSet,
  WrittenDocument,
  type CanonicalRef,
  type EntityRef,
  type InitialSession,
  type HistoryContextBinding,
  type NameValue,
  type PathBindingIssue,
  type Snapshot,
  type TransitionHistory,
} from '../domain/index.js';
import { m1ContentValue } from '../evidence/index.js';
import { canonicalDigest, sha256Hex } from '../foundation/index.js';
import { operationEntry } from '../transitions/index.js';

export interface BindPathInput {
  readonly candidate: unknown;
  readonly history: TransitionHistory;
  readonly suppliedHistory: CanonicalRef;
  /** The overlay the history starts from, as its verified context names it. */
  readonly startOverlay: HistoryContextBinding['startOverlay'];
  readonly snapshot: Snapshot;
  readonly requests: readonly unknown[];
  /** The documents that steps of the history write. What a step writes says which of them it is. */
  readonly documents: readonly unknown[];
}
export type BindPathResult = { readonly ok: true; readonly value: PathBinding } | { readonly ok: false; readonly issues: readonly string[] };

/** What one step of a history is, in the words of a candidate. */
interface Act {
  readonly family: string | null;
  readonly action: string;
  readonly targetId: string | null;
  /** The object a step reads, which is no identity of the evidence. */
  readonly objectArn?: string;
  /** Text the step gives for a parameter; null: it has the parameter and this contract cannot compare it. */
  readonly parameters: ReadonlyMap<string, string | null>;
  /** What the step writes and no parameter of the claim says, by the name of its parameter: a value of the state. */
  readonly written: readonly [name: string, value: unknown] | null;
}

function actOf(raw: unknown): Act | null {
  const role = AssumeRoleStep.safeParse(raw);
  if (role.success) {
    const s = role.data;
    const parameters = new Map<string, string | null>([['RoleSessionName', s.sessionName]]);
    if (s.sourceIdentity !== null) parameters.set('SourceIdentity', s.sourceIdentity);
    if (s.sessionTags.length > 0) parameters.set('Tags', null);
    if (s.transitiveTagKeys.length > 0) parameters.set('TransitiveTagKeys', null);
    if (s.sessionPolicy) parameters.set('Policy', null);
    return { family: STEP_FAMILY['assume-role'], action: 'sts:AssumeRole', targetId: s.target.identityId, parameters, written: null };
  }
  const launch = LaunchInstanceStep.safeParse(raw);
  if (launch.success) {
    const { target, instanceProfile, resources } = launch.data;
    return { family: STEP_FAMILY['launch-instance'], action: 'iam:PassRole', targetId: target.identityId, parameters: new Map([['InstanceProfileArn', instanceProfile.arn], ...resources.map((arn, i): [string, string] => [`Resource.${String(i + 1)}`, arn])]), written: null };
  }
  const read = ReadObjectStep.safeParse(raw);
  if (read.success) {
    const { objectArn, encryption } = read.data;
    return { family: STEP_FAMILY['read-object'], action: 's3:GetObject', targetId: null, objectArn, parameters: new Map(encryption.state === 'kms' ? [['KmsKeyArn', encryption.keyArn]] : []), written: null };
  }
  const claim = OperationClaim.safeParse(OperationStep.safeParse(raw).data?.claim);
  if (!claim.success) return null;
  const entry = operationEntry(claim.data.operation);
  const parameters = new Map<string, string | null>(Object.entries(claim.data.parameters));
  const writes = Object.keys(claim.data.values).filter((name) => !parameters.has(name));
  for (const name of writes) parameters.set(name, null);
  const [only] = writes;
  const effect = StateWriteSet.safeParse(AbstractTransition.safeParse(claim.data.transition).data?.writeSet).data?.writes;
  const [write] = effect ?? [];
  const written = writes.length === 1 && only !== undefined && effect?.length === 1 && write?.op === 'put' ? ([only, write.value] as const) : null;
  return { family: entry === null ? null : STEP_FAMILY[entry.family], action: claim.data.operation, targetId: claim.data.target.identityId, parameters, written };
}

const isPrincipal = (e: EntityRef, arn: string | null): boolean => e.kind === 'principal' && e.arn === arn;
const isObject = (e: EntityRef, arn: string): boolean => e.kind === 'resource' && e.arn === arn;
const accountOf = (arn: string | null): string => arn?.split(':')[4] ?? '';

/** The assumptions a request and its declared domains rest on. */
function assumptionsOf(spec: RequestSpec, domains: readonly DeclaredKeyDomain[]): string[] {
  const { sessionPolicy, network, objectOwner, keyGrants } = spec;
  return [
    ...(objectOwner === undefined ? [] : [objectOwner.assumptionId]),
    ...(keyGrants === undefined ? [] : [keyGrants.assumptionId]),
    ...(sessionPolicy.state === 'unknown' ? [] : [sessionPolicy.assumptionId]),
    ...(network.state === 'unknown' ? [] : [network.assumptionId]),
    ...spec.declaredContext.flatMap((c) => (c.justification.kind === 'declared-assumption' ? [c.justification.assumptionId] : [])),
    ...domains.map((d) => d.assumptionId),
  ];
}

/**
 * The external identifier of the call of a request: undefined when it says
 * nothing of one, or that there is none; null when it speaks of one and not as
 * one text, as a list or a domain does.
 */
function externalIdOf(spec: RequestSpec, domains: readonly DeclaredKeyDomain[]): string | null | undefined {
  const about = (c: { readonly key: string }): boolean => c.key.toLowerCase() === 'sts:externalid';
  if (domains.some(about)) return null;
  const declared = spec.declaredContext.filter(about);
  const value = declared[0]?.value;
  if (value === undefined || (declared.length === 1 && value.state === 'known-absent')) return undefined;
  return declared.length === 1 && value.state === 'present' && typeof value.value === 'string' ? value.value : null;
}

/**
 * The keys of IAM that the request of an operation speaks of and that are not
 * the parameter of its step as one text. A policy ARN is compared. What such
 * a call has as its boundary, its tags or its template is not a parameter that
 * a candidate can state, so it cannot be bound.
 */
function unlikeOperation(act: Act, spec: RequestSpec, domains: readonly DeclaredKeyDomain[]): string[] {
  if (act.action === 'sts:AssumeRole' || act.action === 'iam:PassRole' || act.action === 's3:GetObject') return [];
  const same = (c: RequestSpec['declaredContext'][number]): boolean => c.key.toLowerCase() === 'iam:policyarn' && c.value.state === 'present' && typeof c.value.value === 'string' && c.value.value === act.parameters.get('PolicyArn');
  return [...spec.declaredContext.filter((c) => !same(c)), ...domains].map((c) => c.key).filter((k) => /^iam:/iu.test(k));
}

function isText({ document }: WrittenDocument, text: string): boolean {
  const bytes = new TextEncoder().encode(text);
  return document.raw.sha256 === sha256Hex(bytes) && document.raw.size === bytes.byteLength;
}

/** The regions a request says its call may name. */
function regionsOf(spec: RequestSpec, domains: readonly DeclaredKeyDomain[]): string[] {
  const about = (c: { readonly key: string }): boolean => c.key.toLowerCase() === 'aws:requestedregion';
  return [...spec.declaredContext.filter(about).flatMap((c) => (c.value.state === 'present' ? c.value.value : [])), ...domains.filter(about).flatMap((d) => d.values)];
}

/** What a candidate has to say of the session a history begins in; null: this contract has no words for it. */
function sessionState(held: InitialSession | undefined): Map<string, string | null> {
  const said = new Map<string, string | null>();
  if (held === undefined) return said;
  said.set('RoleSessionName', held.sessionName);
  if (held.origin.kind === 'ec2-instance') said.set('InstanceArn', held.origin.instanceArn);
  if (held.sourceIdentity !== null) said.set('SourceIdentity', held.sourceIdentity);
  if (held.transitiveTagKeys.length > 0) said.set('TransitiveTagKeys', null);
  if (held.sessionPolicy) said.set('Policy', null);
  return said;
}

/** The names of the requests a step has beside its own: a launch for each resource, a role assumption for what it passes or its session hands on, the reading of an object for its key. */
function partsOfSteps(history: TransitionHistory): Map<string, string[]> {
  const { session } = history.initial;
  let identity = (session?.sourceIdentity ?? null) !== null;
  let handedOn = (session?.transitiveTagKeys ?? []).length > 0;
  return new Map(
    history.steps.flatMap((raw): [string, string[]][] => {
      const launch = LaunchInstanceStep.safeParse(raw);
      if (launch.success) {
        // The session of the instance is a new one, and hands nothing on.
        [identity, handedOn] = [false, false];
        return [[launch.data.stepId, launch.data.resources.map((_r, i) => launchPartId(launch.data.stepId, i + 1))]];
      }
      const read = ReadObjectStep.safeParse(raw);
      if (read.success) return read.data.encryption.state === 'kms' ? [[read.data.stepId, [decryptPartId(read.data.stepId)]]] : [];
      const step = AssumeRoleStep.safeParse(raw);
      if (!step.success) return [];
      const { stepId, sourceIdentity, sessionTags, transitiveTagKeys } = step.data;
      identity ||= sourceIdentity !== null;
      const tags = handedOn || sessionTags.length + transitiveTagKeys.length > 0;
      handedOn ||= transitiveTagKeys.length > 0;
      return [[stepId, [...(identity ? [partId(stepId, 'set-source-identity')] : []), ...(tags ? [partId(stepId, 'tag-session')] : [])]]];
    }),
  );
}

export function bindPath(input: BindPathInput): BindPathResult {
  const candidate = CandidatePath.safeParse(input.candidate);
  const requests = PositionRequest.array().safeParse(input.requests);
  const documents = WrittenDocument.array().safeParse(input.documents);
  if (!candidate.success) return { ok: false, issues: candidate.error.issues.slice(0, 16).map((i) => `candidate/${i.path.join('/')}: ${i.message}`) };
  if (!requests.success) return { ok: false, issues: requests.error.issues.slice(0, 16).map((i) => `requests/${i.path.join('/')}: ${i.message}`) };
  if (!documents.success) return { ok: false, issues: documents.error.issues.slice(0, 16).map((i) => `documents/${i.path.join('/')}: ${i.message}`) };
  const c = candidate.data;
  const { history, snapshot } = input;
  const digests = [c, snapshot, requests.data].map((v) => canonicalDigest(v));
  const [candidateDigest, snapshotDigest, requestsDigest] = digests.map((d) => (d.ok ? d.value : ''));

  const issues: PathBindingIssue[] = [];
  const open = (code: PathBindingIssue['code'], subject: string, stepId: string | null = null): void => {
    issues.push({ code, stepId, subject: subject.slice(0, 512) });
  };
  const arnOf = (identityId: string): string | null => snapshot.identities.find((i) => i.identityId === identityId)?.arn ?? null;

  // The first state.
  if (input.startOverlay.generation !== 0) open('initial-state', 'the history starts from a state that was already changed');
  const held = history.initial.session;
  compareParameters(c.initialState.abstractState, sessionState(held), (name) => {
    open('initial-state', `abstract state ${name}`);
  });
  if (!isPrincipal(c.initialState.foothold, arnOf(history.initial.identityId))) open('foothold', 'the candidate begins as another principal');
  const capability = held === undefined ? LONG_TERM_CAPABILITY : SESSION_CAPABILITY;
  if (c.initialState.capabilities.join() !== capability) open('foothold', `the one capability has to be ${capability}`);
  for (const p of c.controlledParameters) open('free-parameter', p.name);

  // The steps, side by side.
  if (c.transitions.length !== history.steps.length) open('steps', `${String(c.transitions.length)} in the candidate, ${String(history.steps.length)} in the history`);
  if (c.transitions.some((t, i) => t.step !== i + 1)) open('steps', 'the candidate does not number its steps from 1');
  const [accounts, services, regions] = [new Set([accountOf(arnOf(history.initial.identityId))]), new Set<string>(), new Set<string>()];
  const steps: PathBinding['steps'] = [];
  const claimed = new Set<string>();
  for (const { assumptionId } of c.assumptions) {
    if (claimed.has(assumptionId)) open('assumption', `${assumptionId} is declared twice`);
    claimed.add(assumptionId);
  }
  const parts = partsOfSteps(history);
  const isTarget = (e: EntityRef, act: Act): boolean => (act.objectArn === undefined ? isPrincipal(e, arnOf(act.targetId ?? '')) : isObject(e, act.objectArn));
  let last: Act | null = null;
  history.steps.forEach((raw, i) => {
    const t = c.transitions[i];
    const { stepId, actor } = raw as { readonly stepId: string; readonly actor: { readonly identityId: string } };
    const act = actOf(raw);
    steps.push({ stepId, family: t?.family ?? null });
    last = act;
    if (act === null) { open('family', 'the step is not one a candidate can name', stepId); return; }
    if (act.targetId !== null) accounts.add(accountOf(arnOf(act.targetId)));
    services.add(act.action.split(':')[0] ?? '');
    const launch = LaunchInstanceStep.safeParse(raw).data;
    if (launch !== undefined) {
      services.add('ec2');
      for (const arn of [launch.instanceProfile.arn, ...launch.resources]) {
        if (accountOf(arn) !== '') accounts.add(accountOf(arn));
        const region = arn.split(':')[3] ?? '';
        if (region !== '') regions.add(region);
      }
      const { assumptionId } = launch.instanceProfile;
      if (!claimed.has(assumptionId)) open('assumption', assumptionId, stepId);
    }
    const read = ReadObjectStep.safeParse(raw).data;
    if (read !== undefined && !claimed.has(read.encryption.assumptionId)) open('assumption', read.encryption.assumptionId, stepId);
    if (read?.encryption.state === 'kms') {
      services.add('kms');
      accounts.add(accountOf(read.encryption.keyArn));
      regions.add(read.encryption.keyArn.split(':')[3] ?? '');
    }

    const requestOf = (id: string) => {
      const own = requests.data.filter((r) => r.stepId === id);
      const spec = RequestSpec.safeParse(own[0]?.spec);
      const domains = DeclaredKeyDomain.array().safeParse(own[0]?.domains);
      if (own.length !== 1 || !spec.success || !domains.success) open('request', `${String(own.length)} requests ${id}, or one that does not parse`, stepId);
      else {
        for (const a of new Set(assumptionsOf(spec.data, domains.data))) if (!claimed.has(a)) open('assumption', a, stepId);
        for (const region of regionsOf(spec.data, domains.data)) regions.add(region);
      }
      return { spec, domains };
    };
    const { spec, domains } = requestOf(stepId);
    for (const id of parts.get(stepId) ?? []) requestOf(id);
    // The ARN of an object has no account: its request names the one of the bucket.
    if (read !== undefined && spec.success) accounts.add(spec.data.resourceAccountId);

    if (t === undefined) return;
    if (act.family === null || t.family !== act.family) open('family', `${t.family} in the candidate, ${act.family ?? act.action} in the history`, stepId);
    if (!isPrincipal(t.actor, arnOf(actor.identityId))) open('actor', 'another principal acts', stepId);
    if (!isTarget(t.target, act)) open('target', 'the step is on something else', stepId);
    const said = new Map<string, string | null>(act.parameters);
    const external = act.action === 'sts:AssumeRole' && spec.success && domains.success ? externalIdOf(spec.data, domains.data) : undefined;
    if (external !== undefined) said.set('ExternalId', external);
    // A document is compared by its text: the bytes of what the candidate says are those of the document that the step writes.
    const [name, value] = act.written ?? [];
    const text = t.parameters.find((p) => p.name === name)?.value;
    if (name !== undefined && text !== undefined && documents.data.some((d) => m1ContentValue(d) === value && isText(d, text))) said.set(name, text);
    if (spec.success && domains.success) for (const key of unlikeOperation(act, spec.data, domains.data)) open('parameter', key, stepId);
    compareParameters(t.parameters, said, (name) => {
      open('parameter', name, stepId);
    });
  });
  const known = new Set(steps.flatMap((s) => [s.stepId, ...(parts.get(s.stepId) ?? [])]));
  for (const r of requests.data) if (!known.has(r.stepId)) open('request', `the history has no step ${r.stepId}`);

  // The goal is reached by the last step or not at all.
  const end = last as Act | null;
  if (end === null || c.goal.action !== end.action || !isTarget(c.goal.resource, end)) open('goal', `${c.goal.action} is not the act of the last step`);

  for (const a of accounts) if (!c.domain.accountIds.includes(a)) open('domain', `account ${a}`);
  for (const s of services) if (!c.domain.services.includes(s)) open('domain', `service ${s}`);
  for (const r of regions) if (!c.domain.regions.includes(r)) open('domain', `region ${r}`);
  if (c.bounds.maxSteps < history.steps.length) open('domain', 'more steps than the candidate allows');

  if (issues.length > PATH_BINDING_LIMITS.maxIssues) issues.length = PATH_BINDING_LIMITS.maxIssues;
  return { ok: true, value: PathBinding.parse({ schema: PATH_BINDING_SCHEMA, candidateDigest, candidateId: c.candidateId, suppliedHistory: input.suppliedHistory, snapshotDigest, requestsDigest, steps, bound: issues.length === 0, issues }) };
}

/** Every parameter has to be said once by the candidate and with the same text by the history or its request. */
function compareParameters(declared: readonly NameValue[], said: ReadonlyMap<string, string | null>, open: (name: string) => void): void {
  const names = declared.map((p) => p.name);
  for (const name of new Set([...names, ...said.keys()])) {
    const mine = declared.filter((p) => p.name === name);
    const theirs = said.get(name);
    if (mine.length !== 1 || theirs === undefined || theirs === null || mine[0]?.value !== theirs) open(name);
  }
}

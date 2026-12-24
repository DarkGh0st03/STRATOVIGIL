// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of a path binding, and the outcome of a candidate
 * path (M4d; MC4). It imports no engine code.
 *
 * It does not compare step by step as the engine does. It writes down the one
 * path the verified history and its requests describe, in the form of a
 * candidate, and asks whether the declared candidate is that path. Who acts
 * is what the last role assumption gave, not what a step says of itself.
 *
 * The outcome of a bound path is the one the verified classification of the
 * whole history has. The states between the steps were rebuilt there; labels
 * of single steps are not combined here. A path that is not bound has no
 * outcome, whatever its history has.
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
  PathBinding,
  PositionRequest,
  RequestSpec,
  StateWriteSet,
  WrittenDocument,
  type CanonicalRef,
  type ExposedOutcome,
  type HistoryContextBinding,
  type PathBindingIssue,
  type PathBindingVerification,
  type Snapshot,
  type TransitionHistory,
} from '../domain/index.js';
import { m1ContentValue } from '../evidence/index.js';
import { canonicalDigest, sha256Hex } from '../foundation/index.js';
import { operationEntry } from '../transitions/index.js';

export const PATH_BINDING_VERIFIER_VERSION = '0.9.0';

export interface PathBindingVerificationInput {
  readonly binding: unknown;
  readonly candidate: unknown;
  /** The history whose verification the caller required, and what its verified context says of its start. */
  readonly history: TransitionHistory;
  readonly suppliedHistory: CanonicalRef;
  readonly startOverlay: HistoryContextBinding['startOverlay'];
  /** The digest of the seed overlay of the adapter output of the snapshot. */
  readonly seedOverlayDigest: string;
  readonly snapshot: Snapshot;
  readonly requests: readonly unknown[];
  /** The documents that steps of the history write. */
  readonly documents: readonly unknown[];
  /** What the classification of the history was verified as, now and for the same inputs. */
  readonly classified: { readonly outcome: ExposedOutcome; readonly dependsOn: string | null };
}
export type PathBindingVerdict = Pick<PathBindingVerification, 'verificationStatus' | 'bound' | 'outcome' | 'dependsOn' | 'checks'>;

type Difference = readonly [code: PathBindingIssue['code'], stepId: string | null];
type Parameter = readonly [name: string, value: string];
/** One step of the path the history describes. */
interface Described {
  readonly stepId: string;
  readonly family: string | null;
  readonly actor: string | null;
  readonly target: string | null;
  readonly action: string | null;
  /** The requests that belong to the step: its own, and one for each permission it needs beside its action. */
  readonly asked: readonly string[];
  /** Name and value of every parameter; `complete` is false when the step has one whose value is not known as text. */
  readonly parameters: readonly Parameter[];
  readonly complete: boolean;
  /** The ARNs a launch names beside its role, and what it assumes of its instance profile. */
  readonly launch?: { readonly arns: readonly string[]; readonly assumptionId: string };
  /** For the reading of an object, whose ARN is the target: what it assumes of the encryption, and the key, if one encrypts it. */
  readonly read?: { readonly assumptionId: string; readonly key: string | null };
  /** The parameters whose text only a document has, and the content of the state after the step. */
  readonly documents: ReadonlyMap<string, string>;
}

/** The path of the history, with the acting principal followed from the first one. */
function describe(h: TransitionHistory, arn: (id: string) => string | null, externalId: (stepId: string) => readonly (string | null)[]): Described[] {
  let acting = h.initial.identityId;
  // What a session hands on: a source identity, and tags that are transitive.
  const goesOn = { identity: h.initial.session !== undefined && h.initial.session.sourceIdentity !== null, tags: h.initial.session !== undefined && h.initial.session.transitiveTagKeys.length > 0 };
  return h.steps.map((raw): Described => {
    const actor = arn(acting);
    const role = AssumeRoleStep.safeParse(raw);
    if (role.success) {
      const { stepId, target, sessionName, sourceIdentity, sessionTags, transitiveTagKeys, sessionPolicy } = role.data;
      acting = target.identityId;
      const external = externalId(stepId);
      if (sourceIdentity !== null) goesOn.identity = true;
      const tagged = goesOn.tags || sessionTags.length > 0 || transitiveTagKeys.length > 0;
      if (transitiveTagKeys.length > 0) goesOn.tags = true;
      const asked = [stepId, ...(goesOn.identity ? [`${stepId}.set-source-identity`] : []), ...(tagged ? [`${stepId}.tag-session`] : [])];
      const named: Parameter[] = [['RoleSessionName', sessionName]];
      if (sourceIdentity !== null) named.push(['SourceIdentity', sourceIdentity]);
      for (const v of external) if (v !== null) named.push(['ExternalId', v]);
      return { stepId, family: 'assume-role', actor, target: arn(target.identityId), action: 'sts:AssumeRole', asked, parameters: named, complete: sessionTags.length + transitiveTagKeys.length === 0 && !sessionPolicy && !external.includes(null), documents: new Map() };
    }
    const instance = LaunchInstanceStep.safeParse(raw).data;
    if (instance !== undefined) {
      const { stepId, target, resources, instanceProfile } = instance;
      acting = target.identityId;
      // Amazon EC2 opens the next session: what the caller hands on stops here.
      goesOn.identity = false;
      goesOn.tags = false;
      const numbered = resources.map((resource, i): Parameter => [`Resource.${String(i + 1)}`, resource]);
      return {
        stepId,
        family: 'pass-role-run-instances',
        actor,
        target: arn(target.identityId),
        action: 'iam:PassRole',
        asked: [stepId, ...resources.map((_r, i) => `${stepId}.resource-${String(i + 1)}`)],
        parameters: [['InstanceProfileArn', instanceProfile.arn], ...numbered],
        complete: true,
        launch: { arns: [instanceProfile.arn, ...resources], assumptionId: instanceProfile.assumptionId },
        documents: new Map(),
      };
    }
    const object = ReadObjectStep.safeParse(raw).data;
    if (object !== undefined) {
      const { stepId, objectArn, encryption } = object;
      const key = encryption.state === 'kms' ? encryption.keyArn : null;
      return { stepId, family: 's3-get-object', actor, target: objectArn, action: 's3:GetObject', asked: key === null ? [stepId] : [stepId, `${stepId}.decrypt`], parameters: key === null ? [] : [['KmsKeyArn', key]], complete: true, read: { assumptionId: encryption.assumptionId, key }, documents: new Map() };
    }
    const stepId = String((raw as { readonly stepId?: unknown }).stepId);
    const operation = OperationStep.safeParse(raw);
    const claim = OperationClaim.safeParse(operation.data?.claim);
    const entry = claim.success ? operationEntry(claim.data.operation) : null;
    if (!claim.success) return { stepId, family: null, actor, target: null, action: null, asked: [stepId], parameters: [], complete: false, documents: new Map() };
    const { parameters, values, transition } = claim.data;
    const unnamed = Object.keys(values).filter((n) => !Object.hasOwn(parameters, n));
    // The one write of a verified claim is the documented effect of its call.
    const writes = StateWriteSet.safeParse(AbstractTransition.safeParse(transition).data?.writeSet).data?.writes ?? [];
    const contents = writes.flatMap((w) => (w.op === 'put' && typeof w.value === 'string' ? [w.value] : []));
    return {
      stepId,
      family: entry?.effect === undefined ? null : entry.family === 'boundary-removal' ? 'remove-permissions-boundary' : 'modify-iam-policy',
      actor,
      target: arn(claim.data.target.identityId),
      action: claim.data.operation,
      asked: [stepId],
      parameters: Object.entries(parameters),
      complete: unnamed.length === 0 || (unnamed.length === 1 && writes.length === 1 && contents.length === 1),
      documents: new Map(unnamed.flatMap((n) => contents.map((v) => [n, v] as const))),
    };
  });
}

/** What the target of a step is for a candidate: the object that it reads, or a role or a user. */
const kindOf = (d: Described): 'resource' | 'principal' => (d.read === undefined ? 'principal' : 'resource');

/** One text for a list of parameters in any order. A name and its value stay apart: either may have a `=`. */
const listed = (parameters: readonly Parameter[]): string => JSON.stringify(parameters.map((p) => JSON.stringify(p)).sort());

/** Everything in which the declared candidate is not the path the history describes. */
function differences(p: PathBindingVerificationInput, c: CandidatePath, requests: readonly PositionRequest[]): Difference[] {
  const found: Difference[] = [];
  const check = (same: boolean, code: Difference[0], stepId: string | null = null): void => {
    if (!same) found.push([code, stepId]);
  };
  const arn = (id: string): string | null => p.snapshot.identities.find((i) => i.identityId === id)?.arn ?? null;
  const specs = new Map<string, { readonly spec: RequestSpec; readonly domains: readonly DeclaredKeyDomain[] }>();
  for (const r of requests) {
    const spec = RequestSpec.safeParse(r.spec);
    const domains = r.domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []);
    if (spec.success && domains.length === r.domains.length) specs.set(r.stepId, { spec: spec.data, domains });
  }
  /** What the request of a step says of one key: a text for each value; null for a value, or a set of them, it leaves open. */
  const stated = (stepId: string, key: string): (string | null)[] => {
    const own = specs.get(stepId);
    const values = [...(own?.spec.declaredContext ?? []).map((k) => [k.key, k.value] as const), ...(own?.domains ?? []).map((d) => [d.key, null] as const)].filter(([k]) => k.toLowerCase() === key).map(([, v]) => v);
    const [only] = values;
    if (values.length === 0 || (values.length === 1 && only?.state === 'known-absent')) return [];
    // Said more than once it is not one text, whatever each says.
    return [values.length === 1 && only?.state === 'present' && typeof only.value === 'string' ? only.value : null];
  };
  /** Whether all that the request of an operation says of keys of IAM is the policy its step names. */
  const fits = (d: Described): boolean => {
    const own = specs.get(d.stepId);
    const keys = [...(own?.spec.declaredContext ?? []), ...(own?.domains ?? [])].map((k) => k.key.toLowerCase()).filter((k) => k.startsWith('iam:'));
    if (d.action === 'sts:AssumeRole' || d.launch !== undefined || d.read !== undefined || keys.length === 0) return true;
    const [policy, ...more] = stated(d.stepId, 'iam:policyarn');
    return keys.length === 1 && more.length === 0 && typeof policy === 'string' && d.parameters.some(([name, value]) => name === 'PolicyArn' && value === policy);
  };
  const written = WrittenDocument.array().safeParse(p.documents).data ?? [];
  /** The state content of every supplied document that has this text. */
  const contentsOf = (text: string): string[] => {
    const bytes = new TextEncoder().encode(text);
    const sha256 = sha256Hex(bytes);
    return written.filter((d) => d.document.raw.sha256 === sha256 && d.document.raw.size === bytes.length).map((d) => m1ContentValue(d));
  };
  const path = describe(p.history, arn, (stepId) => stated(stepId, 'sts:externalid'));

  const session = p.history.initial.session ?? null;
  // What the session of the start carries: a name, the instance it is of and a source identity can be said, tags and a policy cannot.
  const start: Parameter[] = session === null ? [] : [['RoleSessionName', session.sessionName], ...(session.origin.kind === 'ec2-instance' ? [['InstanceArn', session.origin.instanceArn] as const] : []), ...(session.sourceIdentity === null ? [] : [['SourceIdentity', session.sourceIdentity] as const])];
  const sayable = session === null || (session.transitiveTagKeys.length === 0 && !session.sessionPolicy);
  check(p.startOverlay.overlayDigest === p.seedOverlayDigest && sayable && listed(c.initialState.abstractState.map((x) => [x.name, x.value])) === listed(start), 'initial-state');
  const first = c.initialState.foothold;
  check(first.kind === 'principal' && first.arn === arn(p.history.initial.identityId) && c.initialState.capabilities.length === 1 && c.initialState.capabilities[0] === (session === null ? LONG_TERM_CAPABILITY : SESSION_CAPABILITY), 'foothold');
  check(c.controlledParameters.length === 0, 'free-parameter');
  check(c.transitions.map((t) => t.step).join() === path.map((_, i) => i + 1).join(), 'steps');

  const declared = new Set(c.assumptions.map((a) => a.assumptionId));
  check(declared.size === c.assumptions.length, 'assumption');
  for (const [i, d] of path.entries()) {
    if (d.action === null) {
      check(false, 'family', d.stepId);
      continue;
    }
    for (const rest of [d.launch, d.read]) check(rest === undefined || declared.has(rest.assumptionId), 'assumption', d.stepId);
    for (const id of d.asked) {
      const spec = specs.get(id)?.spec;
      const own = requests.filter((r) => r.stepId === id);
      check(own.length === 1 && spec !== undefined, 'request', d.stepId);
      if (own.length !== 1 || spec === undefined) continue;
      // Every identifier of an assumption anywhere in the request and its domains.
      const named = [...JSON.stringify([spec, own[0]?.domains]).matchAll(/"assumptionId":"([^"]*)"/gu)].map((m) => m[1] ?? '');
      check(
        named.every((id) => declared.has(id)),
        'assumption',
        d.stepId,
      );
    }
    const t = c.transitions[i];
    if (t === undefined) continue;
    check(t.family === d.family, 'family', d.stepId);
    check(t.actor.kind === 'principal' && t.actor.arn === d.actor, 'actor', d.stepId);
    check(t.target.kind === kindOf(d) && t.target.arn === d.target, 'target', d.stepId);
    const [texts, others] = [t.parameters.filter((x) => d.documents.has(x.name)), t.parameters.filter((x) => !d.documents.has(x.name))];
    const same = texts.length === d.documents.size && texts.every((x) => contentsOf(x.value).includes(d.documents.get(x.name) ?? ''));
    check(d.complete && fits(d) && same && listed(others.map((x) => [x.name, x.value])) === listed(d.parameters), 'parameter', d.stepId);
  }
  check(
    requests.every((r) => path.some((d) => d.asked.includes(r.stepId))),
    'request',
  );
  const end = path.at(-1);
  check(end !== undefined && c.goal.resource.kind === kindOf(end) && c.goal.action === end.action && c.goal.resource.arn === end.target, 'goal');

  const arns = [arn(p.history.initial.identityId), ...path.flatMap((d) => (d.action === null || d.read !== undefined ? [] : [d.target]))];
  // The ARN of an object names no account. The request about it does.
  const buckets = path.flatMap((d) => (d.read === undefined ? [] : [specs.get(d.stepId)?.spec.resourceAccountId ?? []].flat()));
  // An image can be named without an account.
  const launched = path.flatMap((d) => d.launch?.arns ?? []).map((a) => a.split(':'));
  const keys = path.flatMap((d) => d.read?.key ?? []).map((a) => a.split(':'));
  const outside = (launched.length > 0 && !c.domain.services.includes('ec2')) || (keys.length > 0 && !c.domain.services.includes('kms')) || [...launched, ...keys].some(([, , , region = '', account = '']) => (region !== '' && !c.domain.regions.includes(region)) || (account !== '' && !c.domain.accountIds.includes(account)));
  const inside = !outside && buckets.every((a) => c.domain.accountIds.includes(a)) && arns.every((a) => a !== null && c.domain.accountIds.includes(a.split(':')[4] ?? '')) && path.every((d) => d.action === null || c.domain.services.includes(d.action.slice(0, d.action.indexOf(':'))));
  // A region a request names, alone, in a list or in a domain, is one of the candidate.
  const regions = path.flatMap((d) => d.asked).flatMap((id) => {
    const own = specs.get(id);
    const named = [...(own?.spec.declaredContext ?? []).map((k) => ({ key: k.key, values: k.value.state === 'present' ? [k.value.value].flat() : [] })), ...(own?.domains ?? [])];
    return named.flatMap((k) => (k.key.toLowerCase() === 'aws:requestedregion' ? k.values : []));
  });
  check(inside && path.length <= c.bounds.maxSteps && regions.every((x) => c.domain.regions.includes(x)), 'domain');
  return found;
}

/** Verifies a binding and gives the outcome of the candidate path. */
export function verifyPathBinding(input: PathBindingVerificationInput): PathBindingVerdict {
  const checks: PathBindingVerification['checks'] = [];
  const equal = (id: string, same: boolean, detail: string): void => {
    checks.push({ id, status: same ? 'pass' : 'fail', detail });
  };
  const failed = (): PathBindingVerdict => ({ verificationStatus: 'FAILED', bound: false, outcome: 'UNKNOWN', dependsOn: null, checks });
  const digest = (v: unknown): string | null => {
    const d = canonicalDigest(v);
    return d.ok ? d.value : null;
  };
  const claim = PathBinding.safeParse(input.binding);
  const candidate = CandidatePath.safeParse(input.candidate);
  const requests = PositionRequest.array().safeParse(input.requests);
  equal('structure', claim.success && candidate.success && requests.success, 'the binding, the candidate and the requests follow their contracts');
  if (!claim.success || !candidate.success || !requests.success) return failed();
  const b = claim.data;
  equal('binding:candidate', b.candidateDigest === digest(candidate.data) && b.candidateId === candidate.data.candidateId, 'the binding is about this candidate');
  equal('binding:history', digest(b.suppliedHistory) === digest(input.suppliedHistory) && b.snapshotDigest === digest(input.snapshot), 'the binding is about this history and its snapshot');
  equal('binding:requests', b.requestsDigest === digest(requests.data), 'the binding is about these requests');
  equal('steps', JSON.stringify(b.steps.map((s) => [s.stepId, s.family])) === JSON.stringify(input.history.steps.map((s, i) => [(s as { readonly stepId?: unknown }).stepId, candidate.data.transitions[i]?.family ?? null])), 'the steps are those of the history, with the families of the candidate');

  const found = differences(input, candidate.data, requests.data);
  const names = (list: readonly Difference[]): string => JSON.stringify([...new Set(list.map(([code, stepId]) => `${code} ${stepId ?? ''}`))].sort());
  const complete = b.issues.length < PATH_BINDING_LIMITS.maxIssues;
  equal('bound', b.bound === (found.length === 0), b.bound ? 'the candidate is the path the history describes' : 'the candidate is not the path the history describes');
  equal('issues', !complete || names(found) === names(b.issues.map((i) => [i.code, i.stepId])), 'the differences are those named');
  if (checks.some((c) => c.status === 'fail')) return failed();
  if (!b.bound) return { verificationStatus: 'VERIFIED', bound: false, outcome: 'UNKNOWN', dependsOn: null, checks };
  return { verificationStatus: 'VERIFIED', bound: true, ...input.classified, checks };
}

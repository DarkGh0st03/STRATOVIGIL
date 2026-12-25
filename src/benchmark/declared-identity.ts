// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a request of a path declares that the path itself rules out (M7b). It
 * is for whoever writes a scenario: such a request can never be made. The
 * product leaves the path unknown, and the baseline, which does not see the
 * earlier steps, may answer something else. That difference comes from the
 * scenario and not from composition.
 *
 * - The source identity, next to the one that the steps before it give.
 * - The keys that the credentials of its caller cannot have, or no call of a
 *   user or a session.
 * - The policy of its session, and what another request of the session says of
 *   its credentials.
 * - The times, next to those of the steps before it.
 * - The regions, next to those of the candidate.
 *
 * It says nothing where the caller is neither a user nor a session that the
 * path begins in or that a step of it opens. No command of a run uses it.
 */
import { DeclaredKeyDomain, LAUNCHED_SESSION_NAME, RequestSpec, type PathSpec } from '../domain/index.js';
import { FOR_A_RESOURCE, OF_AN_INSTANCE, OF_A_CALLING_SERVICE, SaidBefore, TimeSoFar, normalizeKey, ofOtherCredentials, unlikeInstance } from '../validation/index.js';

export interface DeclarationNotice {
  readonly code: 'contradicted-source-identity' | 'contradicted-credentials' | 'contradicted-time' | 'contradicted-region';
  readonly stepId: string;
  /** The key as the request writes it, or `sessionPolicy`. */
  readonly key: string;
}

const INSTANCE_ARN = 'ec2:sourceinstancearn';
const USER = /^arn:[^:]*:iam::[^:]*:user\//u;
/** The ARN of the session that a call opens, or null when the role is not named by its ARN. */
const opened = (roleArn: string, sessionName: string): string | null => {
  const [, partition, account, role] = /^arn:([^:]*):iam::([^:]*):role\/(?:.*\/)?([^/]+)$/u.exec(roleArn) ?? [];
  return partition === undefined || account === undefined || role === undefined ? null : `arn:${partition}:sts::${account}:assumed-role/${role}/${sessionName}`;
};

type Value = string | null;
/** The only values that a key can have where the credentials or the call settle it, null for an absent one; undefined where they do not. */
function settledBy(key: string, user: boolean, instance: boolean, assumes: boolean): readonly Value[] | undefined {
  if (instance && (key === INSTANCE_ARN || OF_AN_INSTANCE.has(key))) return undefined;
  if (ofOtherCredentials(key) || FOR_A_RESOURCE.includes(key)) return [null];
  if (assumes && OF_A_CALLING_SERVICE.includes(key)) return key === 'aws:viaawsservice' ? [null, 'false'] : [null];
  if (key === 'aws:tokenissuetime') return user ? [null] : undefined;
  // A user can pass the code of a second factor when it assumes a role, and no request of a user says that it did not. No credentials of a role hold one.
  if (key === 'aws:multifactorauthage') return user && assumes ? undefined : [null];
  if (key === 'aws:multifactorauthpresent') return user ? (assumes ? [null, 'true'] : [null]) : [null, 'false'];
  return undefined;
}

/** Every declaration that the path rules out, in the order of its steps. */
export function contradictedDeclarations({ candidate, start, startSession, steps, requests }: Pick<PathSpec, 'candidate' | 'start' | 'startSession' | 'steps' | 'requests'>): readonly DeclarationNotice[] {
  const notices: DeclarationNotice[] = [];
  /** The source identity of each session that the path opens; undefined when it cannot be known. */
  const sessions = new Map<string, Value | undefined>();
  /** What opened each one, and whether with a policy, undefined when it cannot be known. A second session with the same ARN is another one. */
  const openedBy = new Map<string, { readonly session: string; readonly policy: boolean | undefined }>();
  const open = (session: string, roleArn: string, sessionName: string, identity: Value | undefined, policy: boolean | undefined): void => {
    const arn = opened(roleArn, sessionName);
    if (arn === null) return;
    sessions.set(arn, identity);
    openedBy.set(arn, { session, policy });
  };
  if (startSession !== undefined) open('', start, startSession.sessionName, startSession.sourceIdentity, startSession.sessionPolicy);
  /** The sessions whose credentials Amazon EC2 gives to an instance, with its ARN: null when a step launches it, as the id comes only then. */
  const instances = new Map<string | null, string | null>(startSession?.origin.kind === 'ec2-instance' ? [[opened(start, startSession.sessionName), startSession.origin.instanceArn]] : []);
  const own = new Set(steps.map((s) => s.stepId));
  const [time, before] = [new TimeSoFar(startSession === undefined ? 'user' : startSession.origin.kind === 'ec2-instance' ? 'instance' : 'session'), new SaidBefore()];
  for (const step of steps) {
    time.next();
    const callerOf = (by: string): Value | undefined => (USER.test(by) ? null : sessions.get(by));
    const main = requests.find((r) => r.stepId === step.stepId);
    const caller = RequestSpec.safeParse(main?.spec).data?.principalArn ?? '';
    const passedOn = callerOf(caller);
    // AWS does not say whether the policy of a session goes on to one that it opens.
    const policy = (step.kind === 'assume-role' && step.sessionPolicy) || ((USER.test(caller) || openedBy.get(caller)?.policy === false) ? false : undefined);
    const called = step.kind === 'assume-role' ? (step.sourceIdentity ?? passedOn) : undefined;
    // The requests for what the call needs beside its action are named after the step.
    const asked = [...(main === undefined ? [] : [main]), ...requests.filter((r) => !own.has(r.stepId) && r.stepId.startsWith(`${step.stepId}.`))];
    for (const request of asked) {
      const spec = RequestSpec.safeParse(request.spec).data;
      if (spec === undefined) continue;
      const by = spec.principalArn;
      const [user, arn] = [USER.test(by), instances.get(by)];
      const known = user || sessions.has(by);
      const only = (key: string): readonly Value[] | undefined => {
        const identity = key === 'aws:sourceidentity' ? callerOf(by) : key === 'sts:sourceidentity' ? called : undefined;
        return identity !== undefined ? [identity] : known ? settledBy(key, user, arn !== undefined, step.kind === 'assume-role') : undefined;
      };
      const tell = (key: string): void => void notices.push({ code: normalizeKey(key).endsWith(':sourceidentity') ? 'contradicted-source-identity' : 'contradicted-credentials', stepId: request.stepId, key });
      const told = (key: string): boolean => notices.some((n) => n.stepId === request.stepId && normalizeKey(n.key) === normalizeKey(key));
      /** Whether credentials that an instance holds cannot have what is declared. */
      const unlike = (declaredContext: RequestSpec['declaredContext'], domains: Parameters<typeof unlikeInstance>[1]): boolean => arn !== undefined && unlikeInstance({ declaredContext }, domains, { arn }) !== null;
      /** The instance is one, so its ARN does not vary. */
      const fixed = (key: string): boolean => arn !== undefined && normalizeKey(key) === INSTANCE_ARN;
      for (const d of spec.declaredContext) {
        const { key, value: v, justification } = d;
        // The steps settle it, so it is no variable of the environment either.
        const right = only(normalizeKey(key));
        const said = v.state !== 'present' ? null : typeof v.value === 'string' ? v.value : v.value.length === 1 ? v.value[0] : v.value;
        const varies = justification.kind === 'environment';
        if ((right !== undefined && (varies || !right.some((x) => x === said))) || (fixed(key) && varies) || unlike([d], [])) tell(key);
      }
      // Nor does it vary over a domain.
      const domains = request.domains.flatMap((x) => DeclaredKeyDomain.safeParse(x).data ?? []);
      // Whether a user passes a code can be left open.
      const passesCode = (d: { readonly key: string; readonly values: readonly string[] }): boolean => user && step.kind === 'assume-role' && normalizeKey(d.key) === 'aws:multifactorauthpresent' && !d.values.includes('false');
      for (const d of domains) if ((only(normalizeKey(d.key)) !== undefined && !passesCode(d)) || fixed(d.key) || unlike([], [d])) tell(d.key);
      const held = openedBy.get(by);
      if (held?.policy !== undefined && spec.sessionPolicy.state === (held.policy ? 'none' : 'declared')) tell('sessionPolicy');
      for (const { key } of held === undefined ? [] : before.apart(held, arn !== undefined, spec, domains)) {
        const written = [...spec.declaredContext, ...domains].find((d) => normalizeKey(d.key) === key)?.key;
        if (written !== undefined && !told(written)) tell(written);
      }
      // The candidate says every region that its requests may name.
      const elsewhere = [...spec.declaredContext.map((d) => [d.key, d.value.state === 'present' ? [d.value.value].flat() : []] as const), ...domains.map((d) => [d.key, d.values] as const)].find(([key, values]) => normalizeKey(key) === 'aws:requestedregion' && values.some((v) => !candidate.domain.regions.includes(v)));
      if (elsewhere !== undefined) notices.push({ code: 'contradicted-region', stepId: request.stepId, key: elsewhere[0] });
      const late = (known ? time.apart(spec, request.domains) : null)?.key ?? null;
      if (late !== null && !told(late)) notices.push({ code: 'contradicted-time', stepId: request.stepId, key: late });
    }
    if (step.kind === 'assume-role') open(step.stepId, step.roleArn, step.sessionName, called, policy);
    if (step.kind === 'assume-role') time.gives(asked, !USER.test(caller));
    // An instance passes no source identity.
    if (step.kind !== 'launch-instance') continue;
    time.launches();
    open(step.stepId, step.roleArn, LAUNCHED_SESSION_NAME, null, false);
    instances.set(opened(step.roleArn, LAUNCHED_SESSION_NAME), null);
  }
  return notices;
}

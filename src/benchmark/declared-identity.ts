// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The source identity that a request says to have, next to the one that the
 * steps before it give its session (M7b). It is for whoever writes a scenario:
 * a request that names another one can never be made. The product leaves such a
 * path unknown, and the baseline, which does not see the earlier steps, may
 * deny it. That difference comes from the scenario and not from composition.
 *
 * The same holds for the keys that only credentials of another origin carry,
 * such as those that an identity provider gave.
 *
 * It says nothing where the caller is neither a user nor a session that the
 * path begins in or that a step of it opens. No command of a run uses it.
 */
import { DeclaredKeyDomain, LAUNCHED_SESSION_NAME, RequestSpec, type PathSpec } from '../domain/index.js';
import { OF_AN_INSTANCE, OTHER_CREDENTIALS, normalizeKey, unlikeInstance } from '../validation/index.js';

export interface IdentityNotice {
  readonly stepId: string;
  /** The key as the request writes it. */
  readonly key: string;
}

const INSTANCE_ARN = 'ec2:sourceinstancearn';
const USER = /^arn:[^:]*:iam::[^:]*:user\//u;
/** The ARN of the session that a call opens, or null when the role is not named by its ARN. */
const opened = (roleArn: string, sessionName: string): string | null => {
  const [, partition, account, role] = /^arn:([^:]*):iam::([^:]*):role\/(?:.*\/)?([^/]+)$/u.exec(roleArn) ?? [];
  return partition === undefined || account === undefined || role === undefined ? null : `arn:${partition}:sts::${account}:assumed-role/${role}/${sessionName}`;
};

/** Every declaration of a source identity, or of a key of other credentials, that the steps of the path contradict, in their order. */
export function contradictedIdentities({ start, startSession, steps, requests }: Pick<PathSpec, 'start' | 'startSession' | 'steps' | 'requests'>): readonly IdentityNotice[] {
  const notices: IdentityNotice[] = [];
  /** The source identity of each session that the path opens; undefined when it cannot be known. */
  const sessions = new Map<string, string | null | undefined>();
  const open = (roleArn: string, sessionName: string, identity: string | null | undefined): void => {
    const session = opened(roleArn, sessionName);
    if (session !== null) sessions.set(session, identity);
  };
  if (startSession !== undefined) open(start, startSession.sessionName, startSession.sourceIdentity);
  /** The sessions whose credentials Amazon EC2 gives to an instance, with its ARN: null when a step launches it, as the id comes only then. */
  const instances = new Map<string | null, string | null>(startSession?.origin.kind === 'ec2-instance' ? [[opened(start, startSession.sessionName), startSession.origin.instanceArn]] : []);
  const own = new Set(steps.map((s) => s.stepId));
  for (const step of steps) {
    const callerOf = (spec: unknown): string | null | undefined => {
      const by = RequestSpec.safeParse(spec).data?.principalArn ?? '';
      return USER.test(by) ? null : sessions.get(by);
    };
    const main = requests.find((r) => r.stepId === step.stepId);
    const passedOn = callerOf(main?.spec);
    const called = step.kind === 'assume-role' ? (step.sourceIdentity ?? passedOn) : undefined;
    // The requests for what the call needs beside its action are named after the step.
    for (const request of [...(main === undefined ? [] : [main]), ...requests.filter((r) => !own.has(r.stepId) && r.stepId.startsWith(`${step.stepId}.`))]) {
      const by = RequestSpec.safeParse(request.spec).data?.principalArn ?? '';
      const arn = instances.get(by);
      const others = !USER.test(by) && !sessions.has(by) ? [] : arn === undefined ? OTHER_CREDENTIALS : [...OTHER_CREDENTIALS.filter((key) => key !== INSTANCE_ARN && !OF_AN_INSTANCE.has(key)), 'aws:multifactorauthage'];
      /** Whether credentials that an instance holds cannot have what is declared. */
      const unlike = (declaredContext: RequestSpec['declaredContext'], domains: Parameters<typeof unlikeInstance>[1]): boolean => arn !== undefined && unlikeInstance({ declaredContext }, domains, { arn }) !== null;
      /** The instance is one, so its ARN does not vary. */
      const fixed = (key: string): boolean => arn !== undefined && normalizeKey(key) === INSTANCE_ARN;
      const has = new Map<string, string | null | undefined>([['aws:sourceidentity', callerOf(request.spec)], ['sts:sourceidentity', called], ...others.map((key) => [key, null] as const)]);
      for (const d of RequestSpec.safeParse(request.spec).data?.declaredContext ?? []) {
        const { key, value: v, justification } = d;
        // The steps settle it, so it is no variable of the environment either.
        const right = has.get(normalizeKey(key));
        const said = v.state !== 'present' ? null : typeof v.value === 'string' ? v.value : v.value.length === 1 ? v.value[0] : v.value;
        const varies = justification.kind === 'environment';
        if ((right !== undefined && (said !== right || varies)) || (fixed(key) && varies) || unlike([d], [])) notices.push({ stepId: request.stepId, key });
      }
      // Nor does it vary over a domain.
      for (const d of request.domains.flatMap((x) => DeclaredKeyDomain.safeParse(x).data ?? [])) if (has.get(normalizeKey(d.key)) !== undefined || fixed(d.key) || unlike([], [d])) notices.push({ stepId: request.stepId, key: d.key });
    }
    if (step.kind === 'assume-role') open(step.roleArn, step.sessionName, called);
    // An instance passes no source identity.
    if (step.kind !== 'launch-instance') continue;
    open(step.roleArn, LAUNCHED_SESSION_NAME, null);
    instances.set(opened(step.roleArn, LAUNCHED_SESSION_NAME), null);
  }
  return notices;
}

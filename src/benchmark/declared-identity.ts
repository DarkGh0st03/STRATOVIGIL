// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The source identity that a request says to have, next to the one that the
 * steps before it give its session (M7b). It is for whoever writes a scenario:
 * a request that names another one can never be made. The product leaves such a
 * path unknown, and the baseline, which does not see the earlier steps, may
 * deny it. That difference comes from the scenario and not from composition.
 *
 * It says nothing where the caller is neither a user nor a session that a
 * step of the path opens. No command of a run uses it.
 */
import { DeclaredKeyDomain, RequestSpec, type PathSpec } from '../domain/index.js';
import { normalizeKey } from '../validation/index.js';

export interface IdentityNotice {
  readonly stepId: string;
  /** The key as the request writes it. */
  readonly key: string;
}

const USER = /^arn:[^:]*:iam::[^:]*:user\//u;
/** The ARN of the session that a call opens, or null when the role is not named by its ARN. */
const opened = (roleArn: string, sessionName: string): string | null => {
  const [, partition, account, role] = /^arn:([^:]*):iam::([^:]*):role\/(?:.*\/)?([^/]+)$/u.exec(roleArn) ?? [];
  return partition === undefined || account === undefined || role === undefined ? null : `arn:${partition}:sts::${account}:assumed-role/${role}/${sessionName}`;
};

/** Every declaration of a source identity that the steps of the path contradict, in their order. */
export function contradictedIdentities({ steps, requests }: Pick<PathSpec, 'steps' | 'requests'>): readonly IdentityNotice[] {
  const notices: IdentityNotice[] = [];
  /** The source identity of each session that the path opens; undefined when it cannot be known. */
  const sessions = new Map<string, string | null | undefined>();
  for (const step of steps) {
    const request = requests.find((r) => r.stepId === step.stepId);
    const spec = RequestSpec.safeParse(request?.spec);
    const by = spec.data?.principalArn ?? '';
    const caller = USER.test(by) ? null : sessions.get(by);
    const called = step.kind === 'assume-role' ? (step.sourceIdentity ?? caller) : undefined;
    const has = new Map([['aws:sourceidentity', caller], ['sts:sourceidentity', called]]);
    for (const { key, value: v, justification } of spec.data?.declaredContext ?? []) {
      // The steps settle it, so it is no variable of the environment either.
      const right = has.get(normalizeKey(key));
      const said = v.state !== 'present' ? null : typeof v.value === 'string' ? v.value : v.value.length === 1 ? v.value[0] : v.value;
      if (right !== undefined && (said !== right || justification.kind === 'environment')) notices.push({ stepId: step.stepId, key });
    }
    // Nor does it vary over a domain.
    for (const { key } of (request?.domains ?? []).flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? [])) if (has.get(normalizeKey(key)) !== undefined) notices.push({ stepId: step.stepId, key });
    if (step.kind !== 'assume-role') continue;
    const session = opened(step.roleArn, step.sessionName);
    if (session !== null) sessions.set(session, called);
  }
  return notices;
}

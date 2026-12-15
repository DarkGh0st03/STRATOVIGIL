// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural validation of a decoded fixture bundle (M1c).
 *
 * Any violation is an input error for the whole bundle: no snapshot is built
 * from a bundle that is partly malformed, so a malformed observation can never
 * disappear silently from a "complete" snapshot.
 *
 * M1-R2/R3 additions: subject ARNs must match the subject kind; slot and
 * listing owners must match the slot class and the request partition and
 * account; slot keys and listing items must have the form of their class;
 * listing metadata must be internally consistent; resource regions must
 * agree; document file names must be lexically confined relative paths.
 */
import {
  ContentByKind,
  FixtureBundle,
  type SlotClass,
  type ContentOf,
  type FixtureBundle as FixtureBundleType,
  type ObservationInput,
  type SourceDeclaration,
  type SlotKey,
  type Subject,
  type TargetRef,
} from '../domain/index.js';
import { canonicalize, checkRelativePath, type JsonValue } from '../foundation/index.js';

export interface InputIssue {
  readonly code: string;
  readonly message: string;
  readonly pointer: string;
}

export type ParsedContent = {
  [K in keyof typeof ContentByKind]: { readonly kind: K; readonly value: ContentOf<K> };
}[keyof typeof ContentByKind];

export interface ValidatedObservation {
  readonly index: number;
  readonly input: ObservationInput;
  readonly source: SourceDeclaration;
  readonly content: ParsedContent | null;
}

export interface ValidatedBundle {
  readonly bundle: FixtureBundleType;
  readonly observations: readonly ValidatedObservation[];
  /** Every document file named by the bundle, sorted, without duplicates. */
  readonly documentFiles: readonly string[];
}

export type ValidationResult =
  | { readonly ok: true; readonly value: ValidatedBundle }
  | { readonly ok: false; readonly issues: readonly InputIssue[] };

const DOCUMENT_CLASSES = new Set<SlotClass>(['identity-inline', 'trust-policy', 'resource-policy']);
const ARN_ATTACHMENT_CLASSES = new Set<SlotClass>(['identity-managed-attachment', 'permissions-boundary']);
const ORG_ATTACHMENT_CLASSES = new Set<SlotClass>(['scp-attachment', 'rcp-attachment']);

function zodIssues(prefix: string, issues: readonly { path: readonly PropertyKey[]; message: string }[]): InputIssue[] {
  return issues.slice(0, 20).map((issue) => ({
    code: 'schema',
    message: issue.message,
    pointer: `${prefix}${issue.path.map((p) => `/${String(p)}`).join('')}`,
  }));
}

function parseContent(subject: Subject, content: unknown): { ok: true; value: ParsedContent } | { ok: false; issues: InputIssue[] } {
  const schema = ContentByKind[subject.kind];
  const parsed = schema.safeParse(content);
  if (!parsed.success) {
    return { ok: false, issues: zodIssues('/content', parsed.error.issues) };
  }
  return { ok: true, value: { kind: subject.kind, value: parsed.data } as ParsedContent };
}

function arnAccount(arn: string): string {
  return arn.split(':')[4] ?? '';
}

function subjectArn(subject: Subject): string | null {
  switch (subject.kind) {
    case 'principal':
    case 'managed-policy':
    case 'resource':
      return subject.arn;
    case 'session':
      return subject.sessionArn;
    default:
      return null;
  }
}

/** ARN fields: partition, service, region, account, resource. */
function arnParts(arn: string): { partition: string; service: string; region: string; account: string; resource: string } {
  const [, partition = '', service = '', region = '', account = '', ...rest] = arn.split(':');
  return { partition, service, region, account, resource: rest.join(':') };
}

/** Expected ARN shape of an IAM/STS subject or owner, or null when any service is allowed. */
function arnKindIssue(kind: 'role' | 'user' | 'managed-policy' | 'session', arn: string): string | null {
  const { service, resource } = arnParts(arn);
  switch (kind) {
    case 'role':
      return service === 'iam' && resource.startsWith('role/') ? null : 'a role must be an IAM role ARN (iam, role/)';
    case 'user':
      return service === 'iam' && resource.startsWith('user/') ? null : 'a user must be an IAM user ARN (iam, user/)';
    case 'managed-policy':
      return service === 'iam' && resource.startsWith('policy/') ? null : 'a managed policy must be an IAM policy ARN (iam, policy/)';
    case 'session':
      return service === 'sts' && resource.startsWith('assumed-role/') ? null : 'a session must be an STS assumed-role ARN (sts, assumed-role/)';
  }
}

/** Owner kinds admitted by each slot class. */
const OWNER_KINDS: Readonly<Record<SlotClass, readonly TargetRef['kind'][]>> = {
  'identity-inline': ['principal'],
  'identity-managed-attachment': ['principal'],
  'permissions-boundary': ['principal'],
  'trust-policy': ['principal'],
  'resource-policy': ['resource'],
  'scp-attachment': ['account', 'org-root', 'organizational-unit'],
  'rcp-attachment': ['account', 'org-root', 'organizational-unit'],
};

/** Slot key form of each slot class. */
const KEY_FORM: Readonly<Record<SlotClass, SlotKey['by']>> = {
  'identity-inline': 'name',
  'identity-managed-attachment': 'policy-arn',
  'permissions-boundary': 'singleton',
  'trust-policy': 'singleton',
  'resource-policy': 'singleton',
  'scp-attachment': 'org-policy-id',
  'rcp-attachment': 'org-policy-id',
};

function checkOwner(owner: TargetRef, slotClass: SlotClass, request: ObservationInput['request'], issue: (code: string, message: string) => void): void {
  if (!OWNER_KINDS[slotClass].includes(owner.kind)) issue('owner-kind', `${slotClass} cannot be owned by a ${owner.kind}`);
  if (slotClass === 'trust-policy' && owner.kind === 'principal' && owner.principalType !== 'role') issue('owner-kind', 'only a role has a trust policy');
  if (owner.kind === 'principal' || owner.kind === 'resource') {
    const parts = arnParts(owner.arn);
    if (parts.partition !== request.partition) issue('scope-mismatch', 'owner ARN partition differs from the request partition');
    if (parts.account !== '' && request.accountId !== null && parts.account !== request.accountId) {
      issue('scope-mismatch', 'owner ARN account differs from the request account');
    }
    if (owner.kind === 'principal') {
      const problem = arnKindIssue(owner.principalType, owner.arn);
      if (problem !== null) issue('subject-kind', `owner: ${problem}`);
    }
  }
}

function checkObservation(observation: ObservationInput, content: ParsedContent | null, pointer: string): InputIssue[] {
  const issues: InputIssue[] = [];
  const issue = (code: string, message: string): void => {
    issues.push({ code, message, pointer });
  };
  const { subject, request } = observation;
  const arn = subjectArn(subject);
  if (arn !== null) {
    if (arn.split(':')[1] !== request.partition) issue('scope-mismatch', 'subject ARN partition differs from the request partition');
    const account = arnAccount(arn);
    if (subject.kind !== 'managed-policy' || account !== 'aws') {
      if (account !== '' && request.accountId !== null && account !== request.accountId) {
        issue('scope-mismatch', 'subject ARN account differs from the request account');
      }
    }
  }
  // Subject kind and ARN shape agree.
  const kindProblem =
    subject.kind === 'principal'
      ? arnKindIssue(subject.principalType, subject.arn)
      : subject.kind === 'managed-policy'
        ? arnKindIssue('managed-policy', subject.arn)
        : subject.kind === 'session'
          ? arnKindIssue('session', subject.sessionArn)
          : null;
  if (kindProblem !== null) issue('subject-kind', kindProblem);
  if (subject.kind === 'session' && content?.kind === 'session') {
    const role = content.value.roleArn;
    const problem = arnKindIssue('role', role);
    if (problem !== null) issue('subject-kind', `session role: ${problem}`);
    const s = arnParts(subject.sessionArn);
    const r = arnParts(role);
    if (r.partition !== s.partition || r.account !== s.account) issue('scope-mismatch', 'session role ARN partition or account differs from the session ARN');
  }
  if (subject.kind === 'resource') {
    const arnRegion = arnParts(subject.arn).region;
    if (arnRegion !== '' && request.region !== null && arnRegion !== request.region) issue('scope-mismatch', 'resource ARN region differs from the request region');
    const reported = content?.kind === 'resource' ? content.value.region : null;
    if (reported !== null && ((arnRegion !== '' && reported !== arnRegion) || (request.region !== null && reported !== request.region))) {
      issue('scope-mismatch', 'reported resource region differs from the ARN or request region');
    }
  }
  if (subject.kind === 'policy-slot' || subject.kind === 'slot-listing') {
    checkOwner(subject.owner, subject.slotClass, request, issue);
  }
  if (subject.kind === 'policy-slot' && subject.slotKey.by !== KEY_FORM[subject.slotClass]) {
    issue('slot-shape', `${subject.slotClass} slot key must be by ${KEY_FORM[subject.slotClass]}`);
  }
  if (subject.kind === 'slot-listing' && content?.kind === 'slot-listing') {
    const { items, pagination } = content.value;
    const form = KEY_FORM[subject.slotClass];
    items.forEach((item, i) => {
      if (item.by !== form) issues.push({ code: 'listing-item', message: `${subject.slotClass} listing items must be by ${form}`, pointer: `${pointer}/content/items/${String(i)}` });
    });
    const texts = items.map((item) => {
      const text = canonicalize(item);
      return text.ok ? text.value : '';
    });
    if (new Set(texts).size !== texts.length) issue('listing-item', 'listing items repeated');
    if (form === 'singleton' && items.length > 1) issue('listing-item', `${subject.slotClass} has at most one slot`);
    if (pagination.pagesFetched === 0 && items.length > 0) issue('listing-metadata', 'a listing with no fetched page cannot carry items');
    if (pagination.pagesFetched === 0 && pagination.truncated === false) issue('listing-metadata', 'a listing with no fetched page cannot be untruncated (complete)');
  }
  if (subject.kind === 'policy-slot' && content?.kind === 'policy-slot') {
    const { slotClass, slotKey } = subject;
    const { documentFile, attachedPolicy } = content.value;
    if (DOCUMENT_CLASSES.has(slotClass)) {
      if (documentFile === null || attachedPolicy !== null) {
        issue('slot-shape', `${slotClass} slots carry a document file and no attached policy`);
      }
    } else if (ARN_ATTACHMENT_CLASSES.has(slotClass)) {
      if (documentFile !== null || attachedPolicy?.by !== 'policy-arn') {
        issue('slot-shape', `${slotClass} slots name an attached policy ARN and no document`);
      }
      if (slotClass === 'identity-managed-attachment') {
        if (slotKey.by !== 'policy-arn' || attachedPolicy?.by !== 'policy-arn' || slotKey.policyArn !== attachedPolicy.policyArn) {
          issue('slot-shape', 'managed attachment slot key must equal the attached policy ARN');
        }
      }
    } else if (ORG_ATTACHMENT_CLASSES.has(slotClass)) {
      if (documentFile !== null || attachedPolicy?.by !== 'org-policy-id' || slotKey.by !== 'org-policy-id' || slotKey.policyId !== attachedPolicy.policyId) {
        issue('slot-shape', `${slotClass} slot key must equal the attached Organizations policy id`);
      }
    }
  }
  return issues;
}

/** Validates the bundle schema, observation content per kind, ids and cross-field consistency. */
export function validateBundle(decoded: JsonValue): ValidationResult {
  const parsed = FixtureBundle.safeParse(decoded);
  if (!parsed.success) {
    return { ok: false, issues: zodIssues('', parsed.error.issues) };
  }
  const bundle = parsed.data;
  const issues: InputIssue[] = [];
  const sources = new Map<string, SourceDeclaration>();
  for (const [i, source] of bundle.sources.entries()) {
    if (sources.has(source.sourceId)) {
      issues.push({ code: 'duplicate-id', message: `duplicate source id ${source.sourceId}`, pointer: `/sources/${String(i)}` });
    }
    sources.set(source.sourceId, source);
  }
  const ids = new Set<string>();
  const observations: ValidatedObservation[] = [];
  const files = new Set<string>();
  for (const [index, input] of bundle.observations.entries()) {
    const pointer = `/observations/${String(index)}`;
    if (ids.has(input.observationId)) {
      issues.push({ code: 'duplicate-id', message: `duplicate observation id ${input.observationId}`, pointer });
    }
    ids.add(input.observationId);
    const source = sources.get(input.sourceId);
    if (source === undefined) {
      issues.push({ code: 'unknown-source', message: `undeclared source ${input.sourceId}`, pointer });
      continue;
    }
    let content: ParsedContent | null = null;
    if (input.transport.outcome === 'success') {
      if (input.content === null) {
        issues.push({ code: 'content-required', message: 'a successful observation must carry content', pointer });
        continue;
      }
      const result = parseContent(input.subject, input.content);
      if (!result.ok) {
        issues.push(...result.issues.map((i) => ({ ...i, pointer: `${pointer}${i.pointer}` })));
        continue;
      }
      content = result.value;
      if (content.kind === 'managed-policy' || content.kind === 'org-policy' || content.kind === 'policy-slot') {
        const file = content.value.documentFile;
        if (file !== null) {
          const checked = checkRelativePath(file);
          if (checked.ok) files.add(file);
          else issues.push({ code: 'document-path', message: `document file is not a confined relative path: ${checked.error}`, pointer: `${pointer}/content/documentFile` });
        }
      }
    } else if (input.content !== null) {
      issues.push({ code: 'content-forbidden', message: 'only a successful observation may carry content (use null)', pointer });
      continue;
    }
    issues.push(...checkObservation(input, content, pointer));
    observations.push({ index, input, source, content });
  }
  if (issues.length > 0) {
    return { ok: false, issues };
  }
  return { ok: true, value: { bundle, observations, documentFiles: [...files].sort() } };
}

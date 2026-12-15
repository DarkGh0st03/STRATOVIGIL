// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural validation of a decoded IAM group evidence bundle (group
 * evidence extension v0.1).
 *
 * Any violation is an input error for the whole bundle, as for the M1 fixture
 * bundle. Cross-field rules: every request is an IAM request (service `iam`,
 * no region: IAM is a global service) with the operation that produces the
 * subject; every ARN has the form of its kind and the request partition; the
 * group, user and customer managed policy ARNs are in the request account;
 * group and user names and paths agree with their ARN; listing items have the
 * form of the listing and are not repeated; a listing with no fetched page has
 * no items and is not untruncated; the managed listing filter is a path and
 * the inline listing has none; document file names are confined relative
 * paths.
 */
import {
  GroupContentByKind,
  GroupEvidenceBundle,
  type GroupContentOf,
  type GroupEvidenceBundle as GroupEvidenceBundleType,
  type GroupObservationInput,
  type GroupSubject,
  type SourceDeclaration,
} from '../domain/index.js';
import { checkRelativePath, type JsonValue } from '../foundation/index.js';
import type { InputIssue } from './validate.js';

export type GroupParsedContent = {
  [K in keyof typeof GroupContentByKind]: { readonly kind: K; readonly value: GroupContentOf<K> };
}[keyof typeof GroupContentByKind];

export interface ValidatedGroupObservation {
  readonly index: number;
  readonly input: GroupObservationInput;
  readonly source: SourceDeclaration;
  readonly content: GroupParsedContent | null;
}

export interface ValidatedGroupBundle {
  readonly bundle: GroupEvidenceBundleType;
  readonly observations: readonly ValidatedGroupObservation[];
  readonly documentFiles: readonly string[];
}

export type GroupValidationResult =
  | { readonly ok: true; readonly value: ValidatedGroupBundle }
  | { readonly ok: false; readonly issues: readonly InputIssue[] };

/** The IAM operation that produces each subject kind (official IAM API reference). */
export function expectedOperation(subject: GroupSubject): string {
  switch (subject.kind) {
    case 'group':
    case 'group-members':
      return 'GetGroup';
    case 'user':
      return 'GetUser';
    case 'user-groups':
      return 'ListGroupsForUser';
    case 'group-policy-listing':
      return subject.policyClass === 'group-inline' ? 'ListGroupPolicies' : 'ListAttachedGroupPolicies';
    case 'group-inline-policy':
      return 'GetGroupPolicy';
    case 'managed-policy':
      return 'GetPolicy';
    case 'managed-policy-version':
      return 'GetPolicyVersion';
  }
}

export interface IamArnParts {
  readonly partition: string;
  readonly account: string;
  readonly type: 'group' | 'user' | 'policy';
  /** Path including leading and trailing `/`. */
  readonly path: string;
  readonly name: string;
}

/** Parses `arn:<partition>:iam::<account|aws>:<group|user|policy>/<path...>/<name>`. */
export function parseIamArn(arn: string): IamArnParts | null {
  const m = /^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}|aws):(group|user|policy)(\/(?:[\x21-\x2e\x30-\x7e]+\/)*)([\w+=,.@-]{1,128})$/.exec(arn);
  if (m === null) return null;
  const [, partition = '', account = '', type = '', path = '/', name = ''] = m;
  return { partition, account, type: type as IamArnParts['type'], path, name };
}

function zodIssues(prefix: string, issues: readonly { path: readonly PropertyKey[]; message: string }[]): InputIssue[] {
  return issues.slice(0, 20).map((issue) => ({ code: 'schema', message: issue.message, pointer: `${prefix}${issue.path.map((p) => `/${String(p)}`).join('')}` }));
}

function parseContent(subject: GroupSubject, content: unknown): { ok: true; value: GroupParsedContent } | { ok: false; issues: InputIssue[] } {
  const parsed = GroupContentByKind[subject.kind].safeParse(content);
  if (!parsed.success) return { ok: false, issues: zodIssues('/content', parsed.error.issues) };
  return { ok: true, value: { kind: subject.kind, value: parsed.data } as GroupParsedContent };
}

function checkArn(arn: string, type: IamArnParts['type'], input: GroupObservationInput, pointer: string, issues: InputIssue[], sameAccount: boolean): IamArnParts | null {
  const parts = parseIamArn(arn);
  if (parts?.type !== type) {
    issues.push({ code: 'arn-kind', message: `${arn} is not an IAM ${type} ARN`, pointer });
    return null;
  }
  if (parts.partition !== input.request.partition) {
    issues.push({ code: 'partition-mismatch', message: `${arn} is not in the request partition ${input.request.partition}`, pointer });
  }
  if (type !== 'policy' && parts.account === 'aws') {
    issues.push({ code: 'arn-kind', message: `${arn}: only managed policies may be in the aws namespace`, pointer });
  }
  if (sameAccount && parts.account !== 'aws' && parts.account !== input.request.accountId) {
    issues.push({ code: 'account-mismatch', message: `${arn} is not in the request account ${String(input.request.accountId)}`, pointer });
  }
  return parts;
}

function duplicates(keys: readonly string[]): string[] {
  const seen = new Set<string>();
  const out = new Set<string>();
  for (const k of keys) {
    if (seen.has(k)) out.add(k);
    seen.add(k);
  }
  return [...out].sort();
}

function checkPagination(pagination: { pagesFetched: number; truncated: boolean | 'unknown' }, itemCount: number, pointer: string, issues: InputIssue[]): void {
  if (pagination.pagesFetched === 0 && (itemCount > 0 || pagination.truncated === false)) {
    issues.push({ code: 'listing-metadata', message: 'a listing with no fetched page carries no items and is not untruncated', pointer: `${pointer}/content/pagination` });
  }
}

function checkObservation(input: GroupObservationInput, content: GroupParsedContent | null, pointer: string): InputIssue[] {
  const issues: InputIssue[] = [];
  const subject = input.subject;
  if (input.request.service !== 'iam') issues.push({ code: 'request-service', message: 'group evidence requests are IAM requests (service "iam")', pointer: `${pointer}/request/service` });
  if (input.request.region !== null) issues.push({ code: 'request-region', message: 'IAM is a global service: the request region must be null', pointer: `${pointer}/request/region` });
  const operation = expectedOperation(subject);
  if (input.request.operation !== operation) {
    issues.push({ code: 'request-operation', message: `subject ${subject.kind} is produced by ${operation}, not ${input.request.operation}`, pointer: `${pointer}/request/operation` });
  }
  const sp = `${pointer}/subject`;
  switch (subject.kind) {
    case 'group': {
      const parts = checkArn(subject.arn, 'group', input, sp, issues, true);
      if (parts !== null && content?.kind === 'group' && (content.value.name !== parts.name || content.value.path !== parts.path)) {
        issues.push({ code: 'name-mismatch', message: `group name and path do not match ${subject.arn}`, pointer: `${pointer}/content` });
      }
      break;
    }
    case 'user': {
      const parts = checkArn(subject.arn, 'user', input, sp, issues, true);
      if (parts !== null && content?.kind === 'user' && (content.value.name !== parts.name || content.value.path !== parts.path)) {
        issues.push({ code: 'name-mismatch', message: `user name and path do not match ${subject.arn}`, pointer: `${pointer}/content` });
      }
      break;
    }
    case 'group-members':
      checkArn(subject.group.arn, 'group', input, `${sp}/group`, issues, true);
      if (content?.kind === 'group-members') {
        content.value.items.forEach((item, i) => checkArn(item.arn, 'user', input, `${pointer}/content/items/${String(i)}`, issues, false));
        for (const d of duplicates(content.value.items.map((i) => i.arn))) issues.push({ code: 'duplicate-item', message: `member ${d} listed twice`, pointer: `${pointer}/content/items` });
        checkPagination(content.value.pagination, content.value.items.length, pointer, issues);
      }
      break;
    case 'user-groups':
      checkArn(subject.user.arn, 'user', input, `${sp}/user`, issues, true);
      if (content?.kind === 'user-groups') {
        content.value.items.forEach((item, i) => checkArn(item.arn, 'group', input, `${pointer}/content/items/${String(i)}`, issues, false));
        for (const d of duplicates(content.value.items.map((i) => i.arn))) issues.push({ code: 'duplicate-item', message: `group ${d} listed twice`, pointer: `${pointer}/content/items` });
        checkPagination(content.value.pagination, content.value.items.length, pointer, issues);
      }
      break;
    case 'group-policy-listing':
      checkArn(subject.group.arn, 'group', input, `${sp}/group`, issues, true);
      if (content?.kind === 'group-policy-listing') {
        const inline = subject.policyClass === 'group-inline';
        content.value.items.forEach((item, i) => {
          const ip = `${pointer}/content/items/${String(i)}`;
          if (inline !== (item.by === 'name')) issues.push({ code: 'item-form', message: `${subject.policyClass} listings name policies by ${inline ? 'name' : 'policy ARN'}`, pointer: ip });
          if (item.by === 'policy-arn') checkArn(item.policyArn, 'policy', input, ip, issues, true);
        });
        for (const d of duplicates(content.value.items.map((i) => (i.by === 'name' ? `name:${i.name}` : `arn:${i.policyArn}`)))) issues.push({ code: 'duplicate-item', message: `policy ${d} listed twice`, pointer: `${pointer}/content/items` });
        if (inline !== (content.value.pathPrefix === null)) {
          issues.push({ code: 'listing-metadata', message: 'only ListAttachedGroupPolicies has a PathPrefix filter (inline listings: null)', pointer: `${pointer}/content/pathPrefix` });
        }
        checkPagination(content.value.pagination, content.value.items.length, pointer, issues);
      }
      break;
    case 'group-inline-policy':
      checkArn(subject.group.arn, 'group', input, `${sp}/group`, issues, true);
      break;
    case 'managed-policy':
      checkArn(subject.arn, 'policy', input, sp, issues, true);
      break;
    case 'managed-policy-version':
      checkArn(subject.policyArn, 'policy', input, `${sp}/policyArn`, issues, true);
      break;
  }
  return issues;
}

/** Validates the bundle schema, content per kind, ids and cross-field consistency. */
export function validateGroupBundle(decoded: JsonValue): GroupValidationResult {
  const parsed = GroupEvidenceBundle.safeParse(decoded);
  if (!parsed.success) return { ok: false, issues: zodIssues('', parsed.error.issues) };
  const bundle = parsed.data;
  const issues: InputIssue[] = [];
  const sources = new Map<string, SourceDeclaration>();
  for (const [i, source] of bundle.sources.entries()) {
    if (sources.has(source.sourceId)) issues.push({ code: 'duplicate-id', message: `duplicate source id ${source.sourceId}`, pointer: `/sources/${String(i)}` });
    sources.set(source.sourceId, source);
  }
  const ids = new Set<string>();
  const files = new Set<string>();
  const observations: ValidatedGroupObservation[] = [];
  for (const [index, input] of bundle.observations.entries()) {
    const pointer = `/observations/${String(index)}`;
    if (ids.has(input.observationId)) issues.push({ code: 'duplicate-id', message: `duplicate observation id ${input.observationId}`, pointer });
    ids.add(input.observationId);
    const source = sources.get(input.sourceId);
    if (source === undefined) {
      issues.push({ code: 'unknown-source', message: `undeclared source ${input.sourceId}`, pointer });
      continue;
    }
    let content: GroupParsedContent | null = null;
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
      if (content.kind === 'group-inline-policy' || content.kind === 'managed-policy-version') {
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
  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, value: { bundle, observations, documentFiles: [...files].sort() } };
}

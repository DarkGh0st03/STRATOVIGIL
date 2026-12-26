// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Policy grammar validation before evaluation (M2b.3; P5, D1, D6, ERR-03,
 * ERR-07, ERR-08, ERR-09).
 *
 * Every policy is classified as one of:
 *
 * - invalid: it violates the documented grammar for its policy class
 *   (IAM-GRAMMAR, IAM-PRIN, IAM-COND, ORG-SCPSYN, ORG-RCPSYN, VPCE). The
 *   request is an ERROR, never a decision;
 * - valid but unsupported: valid AWS input that this adapter or the pinned
 *   evaluator does not model. The request is UNKNOWN;
 * - supported: passed to the evaluator.
 *
 * Local, syntactic checks only; unknown action names are left to the
 * evaluator, which reports them. The check is conservative: when the
 * documentation read does not settle whether a construct is valid, it is
 * treated as unsupported, not as invalid and not as supported.
 *
 * Unsupported are also the comparisons that the pinned evaluator is known to
 * decide otherwise than IAM (`evaluator-condition`): a decision that rests on
 * one of them would be wrong in either direction.
 */
import { isIPv4, isIPv6 } from 'node:net';
import type { EvaluatorCall, PolicyClass, ValidationIssue } from '../../domain/index.js';
import { EVALUATION_LIMITS } from '../../domain/index.js';

export type GrammarVerdict = 'invalid' | 'unsupported';

export interface GrammarIssue extends ValidationIssue {
  readonly verdict: GrammarVerdict;
}

const BASE_OPERATORS = new Set([
  'StringEquals',
  'StringNotEquals',
  'StringEqualsIgnoreCase',
  'StringNotEqualsIgnoreCase',
  'StringLike',
  'StringNotLike',
  'NumericEquals',
  'NumericNotEquals',
  'NumericLessThan',
  'NumericLessThanEquals',
  'NumericGreaterThan',
  'NumericGreaterThanEquals',
  'DateEquals',
  'DateNotEquals',
  'DateLessThan',
  'DateLessThanEquals',
  'DateGreaterThan',
  'DateGreaterThanEquals',
  'Bool',
  'BinaryEquals',
  'IpAddress',
  'NotIpAddress',
  'ArnEquals',
  'ArnLike',
  'ArnNotEquals',
  'ArnNotLike',
  'Null',
]);

/** Documented operators the adapter does not model. */
const UNSUPPORTED_OPERATORS = new Set(['BinaryEquals']);

const STATEMENT_KEYS = new Set(['Sid', 'Effect', 'Principal', 'NotPrincipal', 'Action', 'NotAction', 'Resource', 'NotResource', 'Condition']);
const DOCUMENT_KEYS = new Set(['Version', 'Id', 'Statement']);
const ACTION = /^(\*|[a-zA-Z0-9-]+:[A-Za-z0-9*?]+)$/;
const CONTEXT_KEY = /^[\x21-\x7e]{1,256}$/;
const ACCOUNT = /^[0-9]{12}$/;
const IAM_PRINCIPAL_ARN = /^arn:(aws|aws-cn|aws-us-gov):(iam::([0-9]{12}):(root|user\/[\x21-\x7e]+|role\/[\x21-\x7e]+)|sts::([0-9]{12}):(assumed-role\/[^/]+\/[^/]+|federated-user\/[\x21-\x7e]+))$/;
const UNIQUE_ID = /^A[A-Z0-9]{15,127}$/;
const REQUEST_PRINCIPAL = /^arn:(aws|aws-cn|aws-us-gov):(iam::[0-9]{12}:(user|role)\/([\x21-\x7e]*\/)?[A-Za-z0-9+=,.@_-]{1,128}|sts::[0-9]{12}:assumed-role\/[A-Za-z0-9+=,.@_-]{1,128}\/[\w+=,.@-]{2,64})$/;

/** Issues collected before ranking; the reported list is bounded by EVALUATION_LIMITS.maxIssues, invalid first. */
const MAX_COLLECTED = 1024;

type Rec = Record<string, unknown>;
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);
const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : [v]);

interface Ctx {
  readonly policyClass: PolicyClass;
  readonly policyName: string;
  readonly customerRcp: boolean;
  readonly issues: GrammarIssue[];
  /** The values of the request, by lower-case key. */
  readonly context: ReadonlyMap<string, readonly string[]>;
}

function add(ctx: Ctx, verdict: GrammarVerdict, code: string, path: string, message: string): void {
  if (ctx.issues.length >= MAX_COLLECTED) return;
  ctx.issues.push({ verdict, code, policyClass: ctx.policyClass, policyName: ctx.policyName.slice(0, 256), path: path.slice(0, 512), message: message.slice(0, EVALUATION_LIMITS.maxMessageLength) });
}

function hasPolicyVariable(value: string): boolean {
  return value.includes('${');
}

function checkPattern(ctx: Ctx, value: unknown, path: string, kind: 'action' | 'resource'): void {
  if (typeof value !== 'string') {
    add(ctx, 'invalid', `${kind}-type`, path, `${kind} must be a string`);
    return;
  }
  if (value.length === 0 || value.length > EVALUATION_LIMITS.maxPatternLength) {
    add(ctx, 'invalid', `${kind}-length`, path, `${kind} length outside 1..${String(EVALUATION_LIMITS.maxPatternLength)}`);
    return;
  }
  if ((value.match(/[*?]/g) ?? []).length > EVALUATION_LIMITS.maxWildcardsPerPattern) add(ctx, 'unsupported', 'wildcard-bound', path, 'too many wildcards for the application bound');
  if (kind === 'action') {
    if (!ACTION.test(value)) add(ctx, 'invalid', 'action-grammar', path, `action "${value}" is not "*" or service:action`);
    return;
  }
  if (hasPolicyVariable(value)) add(ctx, 'unsupported', 'policy-variable', path, 'policy variables are not modelled (IAM-VARS)');
  else if (value !== '*' && !value.startsWith('arn:')) add(ctx, 'invalid', 'resource-grammar', path, `resource "${value}" is not "*" or an ARN`);
}

function checkPrincipalValue(ctx: Ctx, value: unknown, path: string): void {
  if (value === '*') return;
  if (!isRecord(value)) {
    add(ctx, 'invalid', 'principal-grammar', path, 'Principal must be "*" or an object');
    return;
  }
  const keys = Object.keys(value);
  if (keys.length === 0) add(ctx, 'invalid', 'principal-grammar', path, 'empty Principal object');
  for (const key of keys) {
    const entries = listOf(value[key]);
    if (entries.length === 0) add(ctx, 'invalid', 'principal-grammar', `${path}/${key}`, 'empty principal list');
    entries.forEach((entry, i) => {
      const at = `${path}/${key}${Array.isArray(value[key]) ? `/${String(i)}` : ''}`;
      if (typeof entry !== 'string') {
        add(ctx, 'invalid', 'principal-grammar', at, 'principal must be a string');
        return;
      }
      switch (key) {
        case 'AWS':
          if (entry !== '*' && !ACCOUNT.test(entry) && !IAM_PRINCIPAL_ARN.test(entry) && !UNIQUE_ID.test(entry)) {
            add(ctx, 'invalid', 'principal-grammar', at, `AWS principal "${entry.slice(0, 200)}" is not "*", an account id, an IAM or STS principal ARN, or a unique id (IAM-PRIN)`);
          }
          return;
        case 'Service':
          if (!/^[a-z0-9.-]+\.amazonaws\.com(\.cn)?$/.test(entry)) add(ctx, 'invalid', 'principal-grammar', at, `service principal "${entry.slice(0, 200)}" is malformed`);
          return;
        case 'Federated':
        case 'CanonicalUser':
          add(ctx, 'unsupported', 'principal-kind', at, `${key} principals are not modelled`);
          return;
        default:
          add(ctx, 'invalid', 'principal-grammar', at, `unknown principal type ${key}`);
      }
    });
  }
}

/** Digits from the first to the last that is not zero: up to 15 of them survive the evaluator's binary numbers. */
function significantDigits(text: string): number {
  const digits = (/^[+-]?([0-9.]*)/u.exec(text.trim())?.[1] ?? '').replace('.', '').replace(/^0+/u, '');
  return digits.replace(/0+$/u, '').length;
}

const WHOLE = /^\d+$/u;

/**
 * Why the evaluator would decide a comparison otherwise than IAM, or null.
 * `requested` holds the values of the request for the key; none when absent,
 * where no value is compared.
 */
function divergence(base: string, value: string, requested: readonly string[]): string | null {
  if (base.endsWith('IpAddress')) {
    const prefix = value.indexOf('/');
    // The evaluator reads /0 as /32.
    if (prefix >= 0) return isIPv4(value.slice(0, prefix)) && Number(value.slice(prefix + 1)) === 0 && requested.some((r) => isIPv4(r)) ? 'the IPv4 block of every address' : null;
    // It compares a single IPv6 address as text, and matches neither operator across families.
    if (isIPv6(value) && requested.some((r) => isIPv6(r))) return 'a single IPv6 address';
    return base === 'NotIpAddress' && requested.some((r) => isIPv4(r) !== isIPv4(value)) ? 'a single address and an address of the other family' : null;
  }
  if (base.startsWith('Numeric')) return requested.length > 0 && [value, ...requested].some((x) => significantDigits(x) > 15) ? 'a number of more than 15 significant digits' : null;
  // It reads whole digits as milliseconds. They can be seconds since 1970, or a year.
  if (base.startsWith('Date')) return requested.length > 0 && [value, ...requested].some((x) => WHOLE.test(x)) ? 'a date in whole digits' : null;
  if (base.startsWith('Arn') && requested.some((r) => !r.startsWith('arn:'))) return 'an ARN operator on a value that is not an ARN';
  // Its wildcards match neither a line break nor a character outside the basic plane.
  if (/Like$/u.test(base) || base.startsWith('Arn')) return /[*?]/u.test(value) && requested.some((r) => /[\n\r\u2028\u2029\ud800-\udfff]/.test(r)) ? 'a wildcard on a line break or a supplementary character' : null;
  return null;
}

function checkCondition(ctx: Ctx, condition: unknown, path: string): void {
  if (!isRecord(condition)) {
    add(ctx, 'invalid', 'condition-type', path, 'Condition must be an object');
    return;
  }
  for (const [operator, block] of Object.entries(condition)) {
    const at = `${path}/${operator}`;
    let base = operator;
    const set = /^(ForAnyValue|ForAllValues):(.+)$/.exec(base);
    if (set !== null) base = set[2] ?? '';
    const ifExists = base.endsWith('IfExists');
    if (ifExists) base = base.slice(0, -'IfExists'.length);
    if (!BASE_OPERATORS.has(base) || (ifExists && base === 'Null')) {
      const caseVariant = !BASE_OPERATORS.has(base) && [...BASE_OPERATORS].some((o) => o.toLowerCase() === base.toLowerCase());
      add(ctx, caseVariant ? 'unsupported' : 'invalid', 'condition-operator', at, `condition operator "${operator}" is not in the documented operator set (IAM-COND)`);
      continue;
    }
    if (UNSUPPORTED_OPERATORS.has(base)) add(ctx, 'unsupported', 'condition-operator', at, `${base} is not modelled`);
    if (!isRecord(block)) {
      add(ctx, 'invalid', 'condition-block', at, 'condition block must map keys to values');
      continue;
    }
    const seen = new Set<string>();
    for (const [key, values] of Object.entries(block)) {
      const kat = `${at}/${key}`;
      if (!CONTEXT_KEY.test(key)) add(ctx, 'invalid', 'condition-key', kat, 'condition key is not printable ASCII');
      const lower = key.toLowerCase();
      if (seen.has(lower)) add(ctx, 'unsupported', 'condition-key-case-duplicate', kat, 'the same condition key appears twice with different case');
      seen.add(lower);
      if (hasPolicyVariable(key)) add(ctx, 'unsupported', 'policy-variable', kat, 'policy variables are not modelled (IAM-VARS)');
      const list = listOf(values);
      // It takes a key with an empty list for one that is there; AWS does not say that `Null` does.
      if (base === 'Null' && ctx.context.get(lower)?.length === 0) add(ctx, 'unsupported', 'evaluator-condition', kat, 'AWS does not say whether a key with an empty list of values is there for Null');
      if (list.length === 0) add(ctx, 'invalid', 'condition-value', kat, 'empty condition value list');
      if (list.length > EVALUATION_LIMITS.maxConditionValues) add(ctx, 'unsupported', 'condition-value-bound', kat, 'too many condition values for the application bound');
      for (const v of list) {
        if (typeof v === 'string') {
          if (hasPolicyVariable(v)) add(ctx, 'unsupported', 'policy-variable', kat, 'policy variables are not modelled (IAM-VARS)');
        } else if (typeof v !== 'boolean' && typeof v !== 'number') {
          add(ctx, 'invalid', 'condition-value', kat, 'condition values must be strings, numbers or booleans');
          continue;
        }
        const why = divergence(base, String(v), ctx.context.get(lower) ?? []);
        if (why !== null) add(ctx, 'unsupported', 'evaluator-condition', kat, `the pinned evaluator does not compare ${why} as IAM does`);
      }
    }
  }
}

function checkStatement(ctx: Ctx, statement: unknown, path: string): void {
  if (!isRecord(statement)) {
    add(ctx, 'invalid', 'statement-type', path, 'statement must be an object');
    return;
  }
  for (const key of Object.keys(statement)) if (!STATEMENT_KEYS.has(key)) add(ctx, 'invalid', 'statement-element', `${path}/${key}`, `unknown statement element ${key}`);
  const effect = statement['Effect'];
  if (effect !== 'Allow' && effect !== 'Deny') add(ctx, 'invalid', 'effect', `${path}/Effect`, 'Effect must be Allow or Deny');
  const sid = statement['Sid'];
  if (sid !== undefined && (typeof sid !== 'string' || sid.length > 256)) add(ctx, 'invalid', 'sid', `${path}/Sid`, 'Sid must be a string');

  const has = (k: string): boolean => Object.prototype.hasOwnProperty.call(statement, k);
  // Action / NotAction: exactly one.
  if (has('Action') === has('NotAction')) add(ctx, 'invalid', 'action-element', path, 'exactly one of Action or NotAction is required');
  for (const k of ['Action', 'NotAction']) {
    if (!has(k)) continue;
    const list = listOf(statement[k]);
    if (list.length === 0) add(ctx, 'invalid', 'action-element', `${path}/${k}`, `empty ${k}`);
    list.forEach((a, i) => {
      checkPattern(ctx, a, `${path}/${k}/${String(i)}`, 'action');
    });
  }
  // Resource / NotResource.
  if (has('Resource') && has('NotResource')) add(ctx, 'invalid', 'resource-element', path, 'Resource and NotResource are exclusive');
  const resourceRequired = ['identity', 'session', 'permissions-boundary', 'scp', 'rcp'].includes(ctx.policyClass);
  if (resourceRequired && !has('Resource') && !has('NotResource')) add(ctx, 'invalid', 'resource-element', path, 'Resource or NotResource is required in this policy class');
  if (ctx.policyClass === 'trust' && (has('Resource') || has('NotResource'))) add(ctx, 'invalid', 'resource-element', path, 'a role trust policy has no Resource element');
  for (const k of ['Resource', 'NotResource']) {
    if (!has(k)) continue;
    const list = listOf(statement[k]);
    if (list.length === 0) add(ctx, 'invalid', 'resource-element', `${path}/${k}`, `empty ${k}`);
    list.forEach((r, i) => {
      checkPattern(ctx, r, `${path}/${k}/${String(i)}`, 'resource');
    });
  }
  // Principal / NotPrincipal by policy class.
  const principalAllowed = ctx.policyClass === 'resource' || ctx.policyClass === 'trust' || ctx.policyClass === 'rcp' || ctx.policyClass === 'vpc-endpoint';
  if (!principalAllowed && (has('Principal') || has('NotPrincipal'))) {
    add(ctx, 'invalid', 'principal-element', path, `${ctx.policyClass} policies admit neither Principal nor NotPrincipal (IAM-GRAMMAR, ORG-SCPSYN)`);
  }
  if (principalAllowed) {
    if (has('Principal') && has('NotPrincipal')) add(ctx, 'invalid', 'principal-element', path, 'Principal and NotPrincipal are exclusive');
    if (!has('Principal') && !has('NotPrincipal')) add(ctx, 'invalid', 'principal-element', path, `a ${ctx.policyClass} policy statement requires Principal or NotPrincipal (IAM-PRIN)`);
    if (has('Principal')) checkPrincipalValue(ctx, statement['Principal'], `${path}/Principal`);
    if (has('NotPrincipal')) {
      checkPrincipalValue(ctx, statement['NotPrincipal'], `${path}/NotPrincipal`);
      // M2b erratum (GR2-02): AWS documents NotPrincipal as not supported with Effect Allow (IAM-NOTPRIN), so it is invalid, not merely unmodelled.
      if (effect === 'Allow') add(ctx, 'invalid', 'notprincipal-allow', `${path}/NotPrincipal`, 'NotPrincipal is not supported with Effect Allow (IAM-NOTPRIN)');
      // Adapter 0.4.0: AWS documents that a trust policy cannot use it. A policy in the evidence that does has no documented meaning.
      else if (ctx.policyClass === 'trust') add(ctx, 'unsupported', 'notprincipal-trust', `${path}/NotPrincipal`, 'NotPrincipal cannot be used in a role trust policy (IAM-NOTPRIN)');
    }
  }
  // SCP rules (ORG-SCPSYN).
  if (ctx.policyClass === 'scp' && effect === 'Allow') {
    if (has('NotResource') || listOf(statement['Resource']).some((r) => r !== '*')) add(ctx, 'invalid', 'scp-allow-resource', path, 'SCP Allow statements accept only "*" in Resource (ORG-SCPSYN)');
  }
  // RCP rules (ORG-RCPSYN), customer RCPs only.
  if (ctx.policyClass === 'rcp' && ctx.customerRcp) {
    if (effect !== 'Deny') add(ctx, 'invalid', 'rcp-effect', `${path}/Effect`, 'customer RCP statements must be Deny (ORG-RCPSYN)');
    if (has('NotPrincipal')) add(ctx, 'invalid', 'rcp-notprincipal', path, 'RCPs do not support NotPrincipal (ORG-RCPSYN)');
    if (has('NotAction')) add(ctx, 'invalid', 'rcp-notaction', path, 'RCPs do not support NotAction (ORG-RCPSYN)');
    if (has('Principal') && statement['Principal'] !== '*') add(ctx, 'invalid', 'rcp-principal', `${path}/Principal`, 'RCP Principal must be "*" (ORG-RCPSYN)');
    const actions = listOf(statement['Action']);
    if (actions.length === 1 && actions[0] === '*') add(ctx, 'invalid', 'rcp-action', `${path}/Action`, 'a customer RCP cannot use "*" alone as Action (ORG-RCPSYN)');
  }
  if (has('Condition')) checkCondition(ctx, statement['Condition'], `${path}/Condition`);
}

/** Validates one policy document for its class. */
export function validatePolicy(policyClass: PolicyClass, policyName: string, document: unknown, options: { customerRcp?: boolean; context?: ReadonlyMap<string, readonly string[]> } = {}): GrammarIssue[] {
  const ctx: Ctx = { policyClass, policyName, customerRcp: options.customerRcp ?? true, issues: [], context: options.context ?? new Map() };
  if (!isRecord(document)) {
    add(ctx, 'invalid', 'document-type', '', 'policy document must be a JSON object');
    return ctx.issues;
  }
  for (const key of Object.keys(document)) if (!DOCUMENT_KEYS.has(key)) add(ctx, 'invalid', 'document-element', `/${key}`, `unknown policy element ${key}`);
  const version = document['Version'];
  if (version !== undefined && version !== '2012-10-17' && version !== '2008-10-17') add(ctx, 'invalid', 'version', '/Version', 'Version must be 2012-10-17 or 2008-10-17');
  if (!Object.prototype.hasOwnProperty.call(document, 'Statement')) {
    add(ctx, 'invalid', 'statement-missing', '/Statement', 'Statement is required');
    return ctx.issues;
  }
  const raw = document['Statement'];
  const statements = listOf(raw);
  if (statements.length === 0) add(ctx, 'invalid', 'statement-empty', '/Statement', 'Statement is empty');
  if (statements.length > EVALUATION_LIMITS.maxStatementsPerPolicy) {
    add(ctx, 'unsupported', 'statement-bound', '/Statement', 'too many statements for the application bound');
    return ctx.issues;
  }
  statements.forEach((s, i) => {
    checkStatement(ctx, s, Array.isArray(raw) ? `/Statement/${String(i)}` : '/Statement');
  });
  return ctx.issues;
}

/** Validates every policy of a call and the request principal (ERR-07). */
export function validateCall(call: EvaluatorCall): GrammarIssue[] {
  const issues: GrammarIssue[] = [];
  if (!REQUEST_PRINCIPAL.test(call.request.principal)) {
    issues.push({ verdict: 'invalid', code: 'request-principal', policyClass: null, policyName: null, path: null, message: 'request principal is not an IAM user, IAM role or assumed-role session ARN (IAM-PRIN)' });
  }
  const p = call.policies;
  const context = new Map(call.request.context.map((c) => [c.key.toLowerCase(), typeof c.value === 'string' ? [c.value] : c.value]));
  const options = { context };
  for (const x of p.identity) issues.push(...validatePolicy('identity', x.name, x.document, options));
  if (p.resource !== null) issues.push(...validatePolicy(p.resource.policyClass, p.resource.policy.name, p.resource.policy.document, options));
  for (const x of p.permissionsBoundary) issues.push(...validatePolicy('permissions-boundary', x.name, x.document, options));
  if (p.session !== null) issues.push(...validatePolicy('session', p.session.name, p.session.document, options));
  for (const level of p.scp) for (const x of level.policies) issues.push(...validatePolicy('scp', x.name, x.document, options));
  for (const level of p.rcp) for (const x of level.policies) issues.push(...validatePolicy('rcp', x.name, x.document, { ...options, customerRcp: true }));
  for (const x of p.vpcEndpoint) issues.push(...validatePolicy('vpc-endpoint', x.name, x.document, options));
  // Invalid issues first, so that the bound can never hide an invalid policy behind unsupported ones.
  return [...issues.filter((i) => i.verdict === 'invalid'), ...issues.filter((i) => i.verdict === 'unsupported')].slice(0, EVALUATION_LIMITS.maxIssues);
}

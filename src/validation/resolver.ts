// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Effective policy resolver (M2b.2; MC1, MC6, FR12, FR16, P3, P4, P6).
 *
 * Read-only over a verified M1 snapshot. For one concrete request it
 * establishes the request facts, selects the registry entry, and for every
 * policy class of that entry decides applicability and collects the
 * applicable policies with their provenance and coverage. Rules:
 *
 * - current state only through `currentSlotStatus` and
 *   `currentListingCompleteness` (M1-R1.1); observed historical state never
 *   makes a class complete;
 * - identities, accounts, organisation units and policies must be current;
 *   evidence that is stale, conflicting or of unknown existence is
 *   uncertainty, never absence;
 * - a missing or unusable policy document is never an empty policy: the class
 *   becomes incomplete; a document rejected at the M1 parsing boundary as
 *   invalid JSON or with duplicate keys is an input error (P6);
 * - managed policies are bound to their evidenced default version;
 * - SCP and RCP applicability follows the documented exemptions from
 *   recorded evidence (P3, P4); an unknown account role, membership or policy
 *   type leaves the class applicability unknown;
 * - AWS managed RCPs are recognised by provenance and content, never by
 *   display name (P4);
 * - allow-capable (AC) and deny-capable or filtering (DC) classes are
 *   reported separately in the coverage; the conclusion combines them;
 * - policies inherited by an IAM user from its groups are a class of their
 *   own; M1 records no group membership, so for a user the class is
 *   applicable with unknown completeness unless group evidence is supplied
 *   (`group-sources.ts`, version 0.3.0), and a complete listing of the
 *   user's own policies never makes it complete (M2b-R1);
 * - every resolved policy keeps the raw documents and observations that
 *   support it; a document is never taken from another observation merely
 *   because its canonical digest is equal (M2b-R4);
 * - an action outside the registry entry's supported actions is resolved
 *   only so that invalid input can be detected; it is a blocker (M2b-R4).
 *
 * The resolver performs no evaluation, no partitioning and no
 * environmental-domain exploration (M4). It is not shared with the verifier.
 */
import { canonicalDigest, sha256Hex } from '../foundation/index.js';
import type {
  AliasResolution,
  DocumentDisposition,
  DocumentSource,
  EffectiveValue,
  EvidenceAssertion,
  EvaluationBlocker,
  ListingCoverage,
  PolicyClass,
  PolicyDocumentRef,
  PolicyEntry,
  PolicySlot,
  RequestFacts,
  RequestSpec,
  Snapshot,
  SourceCoverage,
} from '../domain/index.js';
import { EVALUATION_LIMITS } from '../domain/index.js';
import { classifyDocument, currentListingCompleteness, currentSlotStatus } from '../evidence/index.js';
import { askedAs } from './call.js';
import type { GroupSources } from './group-sources.js';
import { SUBNET_REF, deriveNetwork, type DerivedNetwork } from './network.js';
import { REGISTRY_VERSION, launchedResource, rcpSupportsService, registryContextFor, type ClassRule, type RegistryEntry } from '../transitions/index.js';

export const RESOLVER_VERSION = '0.12.0';

/**
 * RCPFullAWSAccess content as published on ORG-RCPSYN (read 2026-12-08). Used
 * only to verify the content of a policy whose provenance already says it is
 * AWS managed and of type RCP; the name is never used.
 */
export const RCP_FULL_AWS_ACCESS_DOCUMENT = Object.freeze({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }],
});

/** Organisation facts of one account, from recorded evidence only. */
export interface AccountFacts {
  readonly accountId: string;
  readonly identityId: string | null;
  /** Derived `org.accountRole`; unknown unless evidenced. */
  readonly role: 'standalone' | 'member' | 'management' | 'unknown';
  readonly organizationId: string | null;
  /** Observation and assertion ids supporting the facts. */
  readonly evidence: readonly string[];
}

/** Resolver output: everything except the request context. */
export interface PolicyResolution {
  readonly facts: RequestFacts | null;
  readonly registryEntry: RegistryEntry | null;
  readonly policies: readonly PolicyEntry[];
  /** What the evidence says of the way of the request, when it declares its subnet and can go through an endpoint; else null. */
  readonly network: DerivedNetwork | null;
  /** The account of the endpoint that the evidence gives; else null. */
  readonly endpointAccount: AccountFacts | null;
  /** The documents that the request itself holds, by entry id: no store has them. */
  readonly given: ReadonlyMap<string, unknown>;
  readonly coverage: readonly SourceCoverage[];
  readonly blockers: readonly EvaluationBlocker[];
  readonly inputErrors: readonly EvaluationBlocker[];
  readonly principalAccount: AccountFacts | null;
  readonly resourceAccount: AccountFacts | null;
  /** Identity of the requesting user or role (for a session: its role), when current. */
  readonly principalIdentity: string | null;
  /** The unique id IAM gave that identity, when observed. */
  readonly principalUniqueId: string | null;
  readonly principalEvidence: readonly string[];
  /** The boundary that the role or user a request changes has now: the ARN of the policy, null for none, undefined when it is not established. */
  readonly targetBoundary?: string | null | undefined;
  /** The AWS managed RCP recognised per level (P4), for the record; never passed to the evaluator. */
  readonly awsManagedRcps: readonly { readonly level: string; readonly policyId: string }[];
  /** Organisation levels (root first) of applicable SCP and RCP classes. */
  readonly orgLevels: { readonly scp: readonly OrgLevel[]; readonly rcp: readonly OrgLevel[] };
}

export interface OrgLevel {
  readonly index: number;
  readonly target: string;
}

/** What the policy of the endpoint is called: a request goes through one. */
const ENDPOINT_ENTRY = 'vpc-endpoint';

const clip = (text: string): string => (text.length <= EVALUATION_LIMITS.maxMessageLength ? text : `${text.slice(0, EVALUATION_LIMITS.maxMessageLength - 3)}...`);
const blocker = (code: string, message: string, evidence: readonly string[] = []): EvaluationBlocker => ({
  code,
  message: clip(message),
  evidence: evidence.slice(0, 64).map((e) => e.slice(0, 4096)),
});

// ---------------------------------------------------------------------------
// ARN grammar for request facts

interface ParsedArn {
  readonly partition: string;
  readonly service: string;
  readonly region: string;
  readonly account: string;
  readonly resource: string;
}

function parseArn(arn: string): ParsedArn | null {
  const m = /^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]{1,64}):([a-z0-9-]{0,32}):([0-9]{12}|aws|):([\x21-\x7e]{1,1900})$/.exec(arn);
  if (m === null) return null;
  return { partition: m[1] ?? '', service: m[2] ?? '', region: m[3] ?? '', account: m[4] ?? '', resource: m[5] ?? '' };
}

const IAM_NAME = /^[A-Za-z0-9+=,.@_-]{1,128}$/;
const IAM_PATH = /^\/(?:[\x21-\x7e]{0,510}\/)?$/;

type ParsedPrincipal =
  | { readonly ok: true; readonly kind: 'iam-user' | 'iam-role'; readonly partition: string; readonly accountId: string; readonly name: string; readonly path: string; readonly arn: string }
  | { readonly ok: true; readonly kind: 'role-session'; readonly partition: string; readonly accountId: string; readonly roleName: string; readonly sessionName: string; readonly arn: string }
  | { readonly ok: false; readonly error: 'invalid' | 'unsupported'; readonly message: string };

/** IAM user, IAM role or STS assumed-role session ARN (IAM-PRIN, IAM-GRAMMAR); anything else is invalid or unsupported. */
export function parsePrincipalArn(arn: string): ParsedPrincipal {
  const p = parseArn(arn);
  if (p === null) return { ok: false, error: 'invalid', message: 'principal is not a well-formed ARN' };
  if (!/^[0-9]{12}$/.test(p.account)) return { ok: false, error: 'invalid', message: 'principal ARN has no 12-digit account' };
  if (p.region !== '') return { ok: false, error: 'invalid', message: 'IAM and STS principal ARNs have no region' };
  if (p.service === 'iam') {
    const m = /^(user|role)(\/.*)$/.exec(p.resource);
    if (m === null) return { ok: false, error: 'unsupported', message: `IAM principal kind not supported: ${p.resource.split('/')[0] ?? ''}` };
    const rest = m[2] ?? '';
    const cut = rest.lastIndexOf('/');
    const path = rest.slice(0, cut + 1);
    const name = rest.slice(cut + 1);
    if (!IAM_NAME.test(name) || !IAM_PATH.test(path)) return { ok: false, error: 'invalid', message: 'IAM user or role name or path violates the documented grammar' };
    return { ok: true, kind: m[1] === 'user' ? 'iam-user' : 'iam-role', partition: p.partition, accountId: p.account, name, path, arn };
  }
  if (p.service === 'sts') {
    const m = /^assumed-role\/([^/]+)\/([^/]+)$/.exec(p.resource);
    if (m === null) return { ok: false, error: 'unsupported', message: 'STS principal kind not supported (only assumed-role sessions)' };
    const roleName = m[1] ?? '';
    const sessionName = m[2] ?? '';
    if (!IAM_NAME.test(roleName) || !/^[\w+=,.@-]{2,64}$/.test(sessionName)) return { ok: false, error: 'invalid', message: 'role or session name violates the documented grammar' };
    return { ok: true, kind: 'role-session', partition: p.partition, accountId: p.account, roleName, sessionName, arn };
  }
  return { ok: false, error: 'unsupported', message: `principal service not supported: ${p.service}` };
}

/** Resource type from the ARN, for the registry (service-specific where the ARN has no type segment). */
export function resourceTypeOf(service: string, resource: string): string {
  if (service === 's3') return resource.includes('/') ? 'object' : 'bucket';
  if (service === 'sqs') return 'queue';
  if (service === 'sns') return 'topic';
  const m = /^([^/:]+)[/:]/.exec(resource);
  return m?.[1] ?? '';
}

// ---------------------------------------------------------------------------
// Snapshot index

class SnapshotIndex {
  private readonly aliases = new Map<string, AliasResolution>();
  private readonly effectiveValues = new Map<string, EffectiveValue>();
  private readonly slots = new Map<string, PolicySlot[]>();
  private readonly listings = new Map<string, ListingCoverage>();
  private readonly assertions = new Map<string, EvidenceAssertion>();
  private readonly docsByObservation = new Map<string, readonly DocumentDisposition[]>();
  private readonly identityEvidence = new Map<string, readonly string[]>();
  readonly snapshot: Snapshot;

  constructor(snapshot: Snapshot) {
    this.snapshot = snapshot;
    for (const a of snapshot.aliases) this.aliases.set(a.alias, a);
    for (const e of snapshot.effective) this.effectiveValues.set(`${e.subject}\u0000${e.predicate}`, e);
    for (const s of snapshot.policySlots) {
      const key = `${s.owner}\u0000${s.slotClass}`;
      const own = this.slots.get(key);
      if (own === undefined) this.slots.set(key, [s]);
      else own.push(s);
    }
    for (const l of snapshot.listings) this.listings.set(`${l.owner}\u0000${l.slotClass}`, l);
    for (const o of snapshot.observations) {
      if (o.scope.state !== 'in-scope') continue;
      this.docsByObservation.set(o.observationId, o.documents);
    }
    for (const a of snapshot.assertions) this.assertions.set(a.assertionId, a);
    for (const i of snapshot.identities) this.identityEvidence.set(i.identityId, i.evidence);
  }

  get partition(): string {
    return this.snapshot.scope.partition;
  }

  /** The current identity an alias names, or null with the reason. */
  current(kind: string, nativeId: string): { id: string | null; reason: string; evidence: readonly string[] } {
    const alias = this.aliases.get(`${this.partition}:${kind}:${nativeId}`);
    if (alias === undefined) return { id: null, reason: `${kind} ${nativeId} not in the snapshot`, evidence: [] };
    if (alias.current === null) return { id: null, reason: `${kind} ${nativeId} is not current (${alias.resolution}, existence ${alias.existence})`, evidence: alias.evidence };
    return { id: alias.current, reason: 'current', evidence: this.identityEvidence.get(alias.current) ?? alias.evidence };
  }

  /** Whether the snapshot names it at all, current or not. */
  knows(kind: string, nativeId: string): boolean {
    return this.aliases.has(`${this.partition}:${kind}:${nativeId}`);
  }

  /** Whether the evidence of a value contradicts itself without a resolution. */
  contested(subject: string, predicate: string): boolean {
    return this.effectiveValues.get(`${subject}\u0000${predicate}`)?.basis === 'conflict-unresolved';
  }

  /** The unresolved conflict recorded about a subject, with what supports each side; empty when there is none. */
  conflict(subject: string, predicate?: string): string {
    const c = this.snapshot.conflicts.find((x) => x.subject === subject && x.resolution.state === 'unresolved' && (predicate === undefined || x.predicate === predicate));
    return c === undefined ? '' : ` (conflict, ${c.predicate}: ${c.values.map((v) => v.assertions.join(' ')).join(' against ')})`;
  }

  /** A determined value: present and from fresh, agreeing or precedence-resolved evidence. */
  value(subject: string, predicate: string): { state: 'present'; value: string | number | boolean | null; assertions: readonly string[] } | { state: 'known-absent'; assertions: readonly string[] } | { state: 'unknown'; reason: string } {
    const e = this.effectiveValues.get(`${subject}\u0000${predicate}`);
    if (e === undefined) return { state: 'unknown', reason: `${predicate} not evidenced` };
    if (e.basis === 'not-fresh' || e.basis === 'conflict-unresolved') return { state: 'unknown', reason: `${predicate}: ${e.basis}` };
    if (e.value.state === 'present') return { state: 'present', value: e.value.value, assertions: e.assertions };
    if (e.value.state === 'known-absent') return { state: 'known-absent', assertions: e.assertions };
    return { state: 'unknown', reason: `${predicate}: ${e.value.state}` };
  }

  slotsOf(owner: string, slotClass: PolicySlot['slotClass']): readonly PolicySlot[] {
    return this.slots.get(`${owner}\u0000${slotClass}`) ?? [];
  }

  listingOf(owner: string, slotClass: PolicySlot['slotClass']): ListingCoverage | undefined {
    return this.listings.get(`${owner}\u0000${slotClass}`);
  }

  /**
   * Accepted documents with this canonical digest in the given observations
   * only (M2b-R4): the raw bytes and observation behind a policy, never a
   * document of another observation with the same canonical form.
   */
  documentSources(observations: readonly string[], canonicalSha256: string): { ref: PolicyDocumentRef; sources: DocumentSource[] } | null {
    const sources: DocumentSource[] = [];
    let canonical: PolicyDocumentRef['canonical'] | null = null;
    for (const o of [...new Set(observations)].sort()) {
      for (const d of this.docsByObservation.get(o) ?? []) {
        if (d.state !== 'accepted' || d.canonical.sha256 !== canonicalSha256) continue;
        canonical = d.canonical;
        if (!sources.some((s) => s.observationId === o && s.raw.sha256 === d.raw.sha256)) sources.push({ observationId: o, raw: d.raw });
      }
    }
    if (canonical === null) return null;
    const raws = new Set(sources.map((s) => s.raw.sha256));
    const first = sources[0];
    return { ref: { raw: raws.size === 1 && first !== undefined ? first.raw : null, canonical }, sources: sources.slice(0, 64) };
  }

  /** The document of an effective `policy.document` value, from the observations of its supporting assertions only. */
  documentOfValue(digest: string, assertions: readonly string[]): { ref: PolicyDocumentRef; sources: DocumentSource[] } | null {
    const m = /^sha256:([0-9a-f]{64})$/.exec(digest);
    if (m === null) return null;
    const observations = assertions.flatMap((id) => this.assertions.get(id)?.evidence ?? []);
    return this.documentSources(observations, m[1] ?? '');
  }

  /** A document rejected at the M1 parsing boundary among the given observations. */
  rejected(observations: readonly string[]): Extract<DocumentDisposition, { state: 'rejected' }> | null {
    for (const o of observations) {
      for (const d of this.docsByObservation.get(o) ?? []) if (d.state === 'rejected') return d;
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// Resolution

interface ClassResult {
  readonly applicability: SourceCoverage['applicability'];
  readonly applicabilityReason: string;
  readonly completeness: SourceCoverage['completeness'];
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
  readonly policies: readonly PolicyEntry[];
}

const notApplicable = (reason: string, evidence: readonly string[] = []): ClassResult => ({
  applicability: 'not-applicable',
  applicabilityReason: reason,
  completeness: 'not-applicable',
  reasons: [],
  evidence,
  policies: [],
});
const unknownApplicability = (reason: string, evidence: readonly string[] = []): ClassResult => ({
  applicability: 'unknown',
  applicabilityReason: reason,
  completeness: 'unknown',
  reasons: [reason],
  evidence,
  policies: [],
});

/** Mutable collector for one class. */
class Collector {
  readonly reasons: string[] = [];
  readonly evidence: string[] = [];
  readonly policies: PolicyEntry[] = [];
  incomplete(reason: string, ...evidence: string[]): void {
    this.reasons.push(clip(reason));
    this.evidence.push(...evidence);
  }
  result(reason: string): ClassResult {
    return {
      applicability: 'applicable',
      applicabilityReason: reason,
      completeness: this.reasons.length === 0 ? 'complete' : 'incomplete',
      reasons: this.reasons.slice(0, 64),
      evidence: [...new Set(this.evidence)].slice(0, 256),
      policies: this.policies,
    };
  }
}

/** `groups` must come from the snapshot, or from the one this snapshot is a projection of: the caller checks it. */
export function resolvePolicies(snapshot: Snapshot, spec: RequestSpec, groups?: GroupSources): PolicyResolution {
  const ix = new SnapshotIndex(snapshot);
  const blockers: EvaluationBlocker[] = [];
  const inputErrors: EvaluationBlocker[] = [];
  const empty = (): PolicyResolution => ({
    facts: null,
    registryEntry: null,
    policies: [],
    network: null,
    endpointAccount: null,
    given: new Map(),
    coverage: [],
    blockers,
    inputErrors,
    principalAccount: null,
    resourceAccount: null,
    principalIdentity: null,
    principalUniqueId: null,
    principalEvidence: [],
    awsManagedRcps: [],
    orgLevels: { scp: [], rcp: [] },
  });

  // Request facts ----------------------------------------------------------
  const principal = parsePrincipalArn(spec.principalArn);
  if (!principal.ok) {
    (principal.error === 'invalid' ? inputErrors : blockers).push(blocker(`principal-${principal.error}`, principal.message, [spec.principalArn]));
    return empty();
  }
  const resourceArn = parseArn(spec.resourceArn);
  if (resourceArn === null) {
    inputErrors.push(blocker('resource-invalid', 'resource is not a well-formed ARN', [spec.resourceArn]));
    return empty();
  }
  const [service = ''] = spec.action.split(':');
  if (principal.partition !== ix.partition || resourceArn.partition !== ix.partition) {
    inputErrors.push(blocker('partition-mismatch', `principal, resource and snapshot partitions differ (${principal.partition}, ${resourceArn.partition}, ${ix.partition})`));
    return empty();
  }
  // A request names a resource of its own service, except STS role operations, whose resource is an IAM role.
  const crossServiceResource = service === 'sts' && resourceArn.service === 'iam';
  if (resourceArn.service !== service && !crossServiceResource) {
    inputErrors.push(blocker('action-resource-mismatch', `action service ${service} does not match the resource service ${resourceArn.service}`));
    return empty();
  }
  if (resourceArn.account !== '' && resourceArn.account !== spec.resourceAccountId) {
    inputErrors.push(blocker('resource-account-mismatch', `resource ARN account ${resourceArn.account} differs from the declared resource account ${spec.resourceAccountId}`));
    return empty();
  }
  const resourceType = resourceTypeOf(resourceArn.service, resourceArn.resource);
  // The resource-owner identity: the role for IAM role resources, the bucket for S3 objects.
  const ownerArn = resourceArn.service === 's3' ? `arn:${ix.partition}:s3:::${resourceArn.resource.split('/')[0] ?? ''}` : spec.resourceArn;
  const ownerKind = resourceArn.service === 'iam' ? 'principal' : 'resource';
  const resourceOwner = ix.current(ownerKind, ownerArn);
  if (resourceArn.account === '' && resourceArn.service !== 'ec2') {
    // No account in the ARN (S3): the account must come from the resource evidence.
    const identity = resourceOwner.id === null ? undefined : snapshot.identities.find((i) => i.identityId === resourceOwner.id);
    if (identity?.accountId !== spec.resourceAccountId) {
      blockers.push(blocker('resource-account-not-evidenced', `the account of ${ownerArn} is not evidenced as ${spec.resourceAccountId}`, [ownerArn]));
    }
  }

  // Principal identity: user or role, or a session and its role.
  let roleArn: string | null = null;
  let principalIdentity: string | null = null;
  let principalUniqueId: string | null = null;
  let principalEvidence: readonly string[] = [];
  let serviceLinked = false;
  if (principal.kind === 'role-session') {
    const session = ix.current('session', principal.arn);
    if (session.id === null) {
      blockers.push(blocker('session-not-current', session.reason, [principal.arn]));
    } else {
      const evidenced = ix.value(session.id, 'sts.roleArn');
      const sessionName = ix.value(session.id, 'sts.sessionName');
      if (evidenced.state !== 'present' || typeof evidenced.value !== 'string') {
        blockers.push(blocker('session-role-unknown', 'the role of the session is not evidenced', [session.id]));
      } else {
        const parsed = parsePrincipalArn(evidenced.value);
        if (!parsed.ok || parsed.kind !== 'iam-role' || parsed.name !== principal.roleName || parsed.accountId !== principal.accountId) {
          inputErrors.push(blocker('session-role-mismatch', `session ${principal.arn} is evidenced for role ${evidenced.value}`, [session.id]));
          return empty();
        }
        if (sessionName.state === 'present' && sessionName.value !== principal.sessionName) {
          inputErrors.push(blocker('session-name-mismatch', 'the session name in the ARN differs from the evidenced session name', [session.id]));
          return empty();
        }
        roleArn = evidenced.value;
        serviceLinked = parsed.path.startsWith('/aws-service-role/');
      }
    }
  } else {
    roleArn = principal.kind === 'iam-role' ? principal.arn : null;
    serviceLinked = principal.kind === 'iam-role' && principal.path.startsWith('/aws-service-role/');
  }
  const identityArn = principal.kind === 'role-session' ? roleArn : principal.arn;
  if (identityArn !== null) {
    const identity = ix.current('principal', identityArn);
    if (identity.id === null) blockers.push(blocker('principal-not-current', identity.reason, [identityArn]));
    principalIdentity = identity.id;
    const uniqueId = snapshot.identities.find((i) => i.identityId === identity.id)?.uniqueId;
    principalUniqueId = uniqueId === undefined || uniqueId === 'unknown' || uniqueId === 'not-applicable' ? null : uniqueId;
    principalEvidence = identity.evidence;
  }

  const facts: RequestFacts = {
    partition: ix.partition as RequestFacts['partition'],
    service,
    action: spec.action,
    principal: { kind: principal.kind, arn: principal.arn, accountId: principal.accountId, roleArn, serviceLinked },
    resource: { arn: spec.resourceArn, accountId: spec.resourceAccountId, service: resourceArn.service, type: resourceType, ...(spec.objectOwner === undefined ? {} : { objectOwner: spec.objectOwner }), ...(spec.keyGrants === undefined ? {} : { keyGrants: spec.keyGrants }) },
    sameAccount: principal.accountId === spec.resourceAccountId,
  };

  const registryContext = registryContextFor(facts);
  const entry = registryContext?.entry ?? null;
  const principalAccount = accountFacts(ix, principal.accountId);
  const resourceAccount = accountFacts(ix, spec.resourceAccountId);
  if (registryContext !== null && !registryContext.actionSupported) {
    // Evaluated only so that an invalid action or policy is reported as an error; never a decision (M2b-R4).
    blockers.push(blocker('action-not-supported', `${spec.action} is not among the actions supported by registry entry ${registryContext.entry.entryId} (${registryContext.entry.actions.join(', ')}; registry ${REGISTRY_VERSION})`));
  }
  if (entry === null) {
    blockers.push(blocker('no-registry-entry', `no policy-source registry entry for ${spec.action} on a ${resourceType || 'untyped'} resource (registry ${REGISTRY_VERSION})`));
    return { ...empty(), facts, principalAccount, resourceAccount, principalIdentity, principalUniqueId, principalEvidence };
  }

  if (entry.ownerDeclared !== true && spec.objectOwner !== undefined) inputErrors.push(blocker('object-owner-not-applicable', 'an owner is declared for a resource that is not an object of Amazon S3', [spec.resourceArn]));
  if (entry.key !== true && spec.keyGrants !== undefined) inputErrors.push(blocker('key-grants-not-applicable', 'the grants of a key are declared for a resource that is not a key of AWS KMS', [spec.resourceArn]));
  if (entry.sameAccountOnly === true) {
    if (!facts.sameAccount) blockers.push(blocker('target-in-another-account', `${spec.action} acts on the account of the caller only`, [spec.resourceArn]));
  }
  if (entry.targetInEvidence === true && resourceOwner.id === null) blockers.push(blocker('target-not-current', resourceOwner.reason, [spec.resourceArn]));
  if (entry.changesTarget === true) {
    if (/:role\/aws-(?:service-role|reserved)\//u.test(spec.resourceArn)) blockers.push(blocker('target-not-modifiable', 'the role belongs to an AWS service, which alone defines its permissions', [spec.resourceArn]));
  }

  if (entry.launched !== undefined) {
    const { creates } = entry.launched;
    const launched = launchedResource(spec.resourceArn);
    if (launched === null || (creates !== 'unless-named' && launched.created !== (creates === 'always'))) blockers.push(blocker('launch-resource-name', creates === 'always' ? 'what a launch creates has no id yet: its ARN ends in /*' : 'the ARN does not name one resource of a region', [spec.resourceArn]));
  }

  // Policy classes ---------------------------------------------------------
  const policies: PolicyEntry[] = [];
  const coverage: SourceCoverage[] = [];
  const awsManagedRcps: { level: string; policyId: string }[] = [];
  const orgLevels: { scp: OrgLevel[]; rcp: OrgLevel[] } = { scp: [], rcp: [] };
  const given = new Map<string, unknown>();
  const network = spec.network.state === 'from-vpc-subnet' && entry.throughEndpoint === true ? deriveNetwork(snapshot, spec.network, spec.resourceArn) : null;
  if (network?.state === 'unknown') blockers.push(network.contradicted ? blocker('network-evidence-contradicted', network.reason, network.evidence) : blocker('network-not-derived', network.reason, network.evidence));
  const ctx: ClassContext = { ix, groups, spec, facts, principalIdentity, principalAccount, resourceAccount, resourceOwner: resourceOwner.id, resourceOwnerReason: resourceOwner.reason, ownerArn, inputErrors, awsManagedRcps, orgLevels, given, entry, network };
  for (const rule of entry.classes) {
    const result = resolveClass(ctx, rule);
    policies.push(...result.policies);
    coverage.push({
      policyClass: rule.policyClass,
      capability: { ...rule.capability },
      applicability: result.applicability,
      applicabilityReason: clip(result.applicabilityReason),
      completeness: result.completeness,
      reasons: result.reasons.map(clip).slice(0, 64),
      evidence: [...result.evidence].slice(0, 256),
    });
  }
  for (const [policyClass, list] of groupBy(policies, (p) => askedAs(p.policyClass))) {
    const limit = policyClass === 'scp' || policyClass === 'rcp' ? EVALUATION_LIMITS.maxPoliciesPerLevel * EVALUATION_LIMITS.maxOrgLevels : EVALUATION_LIMITS.maxPoliciesPerClass;
    if (list.length > limit) inputErrors.push(blocker('policy-count-bound', `${String(list.length)} ${policyClass} policies exceed the application bound ${String(limit)}`));
  }
  const targetBoundary = entry.changesTarget === true && resourceOwner.id !== null ? boundaryOf(ix, resourceOwner.id) : undefined;
  // Above a bound the request is an input error: the list of its policies is cut to what a record of it holds.
  return { facts, registryEntry: entry, policies: policies.slice(0, EVALUATION_LIMITS.maxPoliciesPerClass * 8), network, endpointAccount: network?.state === 'gateway' ? accountFacts(ix, network.accountId) : null, given, coverage, blockers, inputErrors, principalAccount, resourceAccount, principalIdentity, principalUniqueId, principalEvidence, targetBoundary, awsManagedRcps, orgLevels };
}

function groupBy<T>(items: readonly T[], key: (item: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const item of items) {
    const group = out.get(key(item));
    if (group === undefined) out.set(key(item), [item]);
    else group.push(item);
  }
  return out;
}

function accountFacts(ix: SnapshotIndex, accountId: string): AccountFacts {
  const account = ix.current('account', accountId);
  if (account.id === null) return { accountId, identityId: null, role: 'unknown', organizationId: null, evidence: account.evidence };
  const role = ix.value(account.id, 'org.accountRole');
  const org = ix.value(account.id, 'org.organizationId');
  const roleValue = role.state === 'present' && (role.value === 'standalone' || role.value === 'member' || role.value === 'management') ? role.value : 'unknown';
  return {
    accountId,
    identityId: account.id,
    role: roleValue,
    organizationId: roleValue !== 'standalone' && org.state === 'present' && typeof org.value === 'string' ? org.value : null,
    evidence: [...account.evidence, ...(role.state === 'present' ? role.assertions : []), ...(org.state === 'present' ? org.assertions : [])],
  };
}

interface ClassContext {
  readonly ix: SnapshotIndex;
  readonly groups: GroupSources | undefined;
  readonly spec: RequestSpec;
  readonly facts: RequestFacts;
  readonly principalIdentity: string | null;
  readonly principalAccount: AccountFacts;
  readonly resourceAccount: AccountFacts;
  readonly resourceOwner: string | null;
  readonly resourceOwnerReason: string;
  readonly ownerArn: string;
  readonly inputErrors: EvaluationBlocker[];
  readonly awsManagedRcps: { level: string; policyId: string }[];
  readonly orgLevels: { scp: OrgLevel[]; rcp: OrgLevel[] };
  readonly given: Map<string, unknown>;
  readonly entry: RegistryEntry;
  readonly network: DerivedNetwork | null;
}

function resolveClass(ctx: ClassContext, rule: ClassRule): ClassResult {
  switch (rule.applicability) {
    case 'principal-identity':
      return principalIdentityPolicies(ctx);
    case 'identity-group':
      return groupPolicies(ctx);
    case 'permissions-boundary':
      return permissionsBoundary(ctx);
    case 'trust-policy':
    case 'resource-policy':
      return resourcePolicy(ctx, rule.policyClass === 'trust' ? 'trust' : 'resource');
    case 'session-policy':
      return sessionPolicy(ctx);
    case 'scp':
      return orgPolicies(ctx, 'scp');
    case 'rcp':
      return orgPolicies(ctx, 'rcp');
    case 'vpc-endpoint':
      return endpointPolicy(ctx);
  }
}

/** Slot document: an accepted document with the observations that carried it, or why not. A document invalid at the M1 boundary is an input error (P6). */
function slotDocument(ctx: ClassContext, slot: PolicySlot, c: Collector): { ref: PolicyDocumentRef; sources: DocumentSource[] } | null {
  if (slot.content.state === 'document') {
    const d = slot.content.document;
    if (d.state === 'accepted') {
      const found = ctx.ix.documentSources(slot.evidence, d.canonical.sha256);
      // The slot's own document; its observations are recorded when they carry it.
      const sources = found?.sources.filter((s) => s.raw.sha256 === d.raw.sha256) ?? [];
      return { ref: { raw: d.raw, canonical: d.canonical }, sources: sources.length > 0 ? sources : [{ observationId: null, raw: d.raw }] };
    }
    if (d.state === 'rejected' && (d.category === 'duplicate-key' || d.category === 'invalid')) {
      ctx.inputErrors.push(blocker(`policy-document-${d.category}`, `${slot.slotId}: ${d.code}: ${d.message}`, [slot.slotId, `raw:${d.raw.sha256}`]));
    }
    c.incomplete(`${slot.slotId}: document ${d.state}`, slot.slotId);
    return null;
  }
  c.incomplete(`${slot.slotId}: no usable document (${slot.content.state})`, slot.slotId);
  return null;
}

/** Managed policy by ARN: current, default version evidenced, document accepted. */
function managedPolicy(ctx: ClassContext, policyArn: string, c: Collector, slot: PolicySlot, policyClass: PolicyClass, entryId: string): void {
  const identity = ctx.ix.current('managed-policy', policyArn);
  if (identity.id === null) {
    c.incomplete(`managed policy ${policyArn}: ${identity.reason}`, slot.slotId);
    return;
  }
  const doc = ctx.ix.value(identity.id, 'policy.document');
  const version = ctx.ix.value(identity.id, 'iam.defaultVersionId');
  const awsManaged = ctx.ix.value(identity.id, 'iam.awsManaged');
  if (doc.state !== 'present' || typeof doc.value !== 'string') {
    const rejected = ctx.ix.rejected(identity.evidence);
    if (rejected !== null && (rejected.category === 'duplicate-key' || rejected.category === 'invalid')) {
      ctx.inputErrors.push(blocker(`policy-document-${rejected.category}`, `${policyArn}: ${rejected.code}: ${rejected.message}`, [identity.id, `raw:${rejected.raw.sha256}`]));
    }
    c.incomplete(`managed policy ${policyArn}: document not usable (never treated as empty)${ctx.ix.conflict(identity.id, 'policy.document')}`, identity.id);
    return;
  }
  if (version.state !== 'present' || typeof version.value !== 'string' || !/^v[1-9][0-9]{0,4}$/.test(version.value)) {
    c.incomplete(`managed policy ${policyArn}: default version not evidenced${ctx.ix.conflict(identity.id, 'iam.defaultVersionId')}`, identity.id);
    return;
  }
  const found = ctx.ix.documentOfValue(doc.value, doc.assertions);
  if (found === null) {
    c.incomplete(`managed policy ${policyArn}: document digest without retained bytes in its supporting observations`, identity.id);
    return;
  }
  // The caller has this policy itself; group evidence may speak of the same one. Of two contents neither is known to apply.
  for (const g of ctx.groups?.managed(policyArn) ?? []) {
    const said = ctx.groups === undefined ? null : g.contradicted ? `managed policy ${policyArn}: the group evidence contradicts itself about it (conflict, managed policy)` : otherwise(ctx, ctx.groups, g, g.sha256);
    if (said === null) continue;
    c.incomplete(said, identity.id);
    return;
  }
  c.evidence.push(slot.slotId, identity.id);
  c.policies.push({
    entryId,
    policyClass,
    level: null,
    source: {
      kind: 'managed-policy',
      slotId: slot.slotId.slice(0, 8192),
      policyIdentity: identity.id.slice(0, 4096),
      policyArn,
      versionId: version.value,
      awsManaged: awsManaged.state === 'present' && awsManaged.value === true,
    },
    document: found.ref,
    documentSources: found.sources,
    evidence: [...new Set([...slot.evidence, ...identity.evidence])].slice(0, 256),
  });
}

function principalIdentityPolicies(ctx: ClassContext): ClassResult {
  const owner = ctx.principalIdentity;
  if (owner === null) return unknownApplicability('requesting user or role not current or not resolved');
  const c = new Collector();
  for (const slotClass of ['identity-inline', 'identity-managed-attachment'] as const) {
    const listing = ctx.ix.listingOf(owner, slotClass);
    if (listing === undefined) c.incomplete(`${slotClass}: no listing for the principal`);
    else if (currentListingCompleteness(listing) !== 'complete') c.incomplete(`${slotClass}: listing not currently complete (${listing.completeness}, applicability ${listing.applicability.state})${ctx.ix.conflict(listing.listingId)}`, listing.listingId);
    else c.evidence.push(listing.listingId);
    for (const slot of ctx.ix.slotsOf(owner, slotClass)) {
      const status = currentSlotStatus(slot);
      if (status === 'known-absent') continue;
      if (slotClass === 'identity-managed-attachment' && slot.slotKey.by === 'policy-arn' && (status === 'present' || status === 'present-content-unknown')) {
        managedPolicy(ctx, slot.slotKey.policyArn, c, slot, 'identity', `identity:managed:${slot.slotKey.policyArn}`);
        continue;
      }
      if (status !== 'present') {
        // The document is still checked for input errors, but a slot whose current status is not `present`
        // never contributes a policy and never leaves the class complete (M3 finding F-M3-01).
        if (slot.content.state === 'document') slotDocument(ctx, slot, c);
        c.incomplete(`${slot.slotId}: current status ${status}`, slot.slotId);
        continue;
      }
      const found = slotDocument(ctx, slot, c);
      if (found === null) continue;
      const name = slot.slotKey.by === 'name' ? slot.slotKey.name : slot.slotId;
      c.evidence.push(slot.slotId);
      c.policies.push({
        entryId: `identity:inline:${name}`.slice(0, 256),
        policyClass: 'identity',
        level: null,
        source: { kind: 'inline-slot', slotId: slot.slotId.slice(0, 8192), owner: owner.slice(0, 4096) },
        document: found.ref,
        documentSources: found.sources,
        evidence: slot.evidence.slice(0, 256),
      });
    }
  }
  return c.result('identity-based policies of the requesting user or role (IAM-EL)');
}

/**
 * Policies inherited from IAM groups (M2b-R1). Groups contain only users
 * (IAM-GROUPS). M1 records no group membership or group policy: without
 * group evidence the class can neither be shown empty nor complete for a
 * user, and its own complete listings do not change that. With it, the class
 * is what `group-sources.ts` establishes, as long as the snapshot says
 * nothing else of a managed policy of a group.
 */
function groupPolicies(ctx: ClassContext): ClassResult {
  if (ctx.facts.principal.kind !== 'iam-user') return notApplicable('IAM user groups contain only users; a role or role session inherits no group policy (IAM-GROUPS)');
  const user = ctx.groups === undefined ? undefined : ctx.ix.snapshot.identities.find((i) => i.identityId === ctx.principalIdentity);
  if (ctx.groups !== undefined && user !== undefined) {
    const found = ctx.groups.policiesOf(user);
    const c = new Collector();
    for (const p of found.policies) {
      const said = p.source.kind === 'group-managed' ? otherwise(ctx, ctx.groups, p.source, p.document.canonical.sha256) : null;
      if (said !== null) c.incomplete(said);
      // Of two contents of one policy neither is known to apply.
      else c.policies.push({ entryId: p.entryId, policyClass: 'identity-group', level: null, source: p.source, document: p.document, documentSources: p.documentSources, evidence: p.evidence.slice(0, 256) });
    }
    for (const r of found.reasons) c.incomplete(r);
    c.evidence.push(...found.evidence);
    // The first reason is the one a report quotes: a contradiction before a gap.
    c.reasons.sort((a, b) => Number(b.includes('(conflict,')) - Number(a.includes('(conflict,')));
    return c.result('policies of the IAM groups of the requesting user, from the supplied group evidence (IAM-GROUPS)');
  }
  const reason = 'group membership of the IAM user and the policies of its groups are not in the M1 evidence model: inherited policies may allow or deny (IAM-GROUPS)';
  return { applicability: 'applicable', applicabilityReason: reason, completeness: 'unknown', reasons: [reason], evidence: [], policies: [] };
}

/** What the snapshot says of a managed policy that the group evidence does not, or null. What the group evidence leaves open (null) is no disagreement. */
function otherwise(ctx: ClassContext, groups: GroupSources, p: { readonly policyArn: string; readonly policyIdentity: string | null; readonly versionId: string | null }, sha256: string | null): string | null {
  const { ix } = ctx;
  if (!ix.knows('managed-policy', p.policyArn)) return null;
  const { id, reason } = ix.current('managed-policy', p.policyArn);
  const differs = (what: string): string => `managed policy ${p.policyArn}: the snapshot and the group evidence disagree about ${what} (conflict, managed policy)`;
  if (id === null) return `managed policy ${p.policyArn}: ${reason}`;
  const own = ix.snapshot.identities.find((i) => i.identityId === id)?.uniqueId ?? 'unknown';
  const other = groups.uniqueIdOf(p.policyIdentity);
  if (own !== 'unknown' && other !== 'unknown' && own !== other) return differs('its unique identifier');
  for (const [predicate, value] of [['iam.defaultVersionId', p.versionId], ['policy.document', sha256 === null ? null : `sha256:${sha256}`]] as const) {
    if (value === null) continue;
    if (ix.contested(id, predicate)) return differs(predicate);
    const v = ix.value(id, predicate);
    if (v.state === 'known-absent' || (v.state === 'present' && v.value !== value)) return differs(predicate);
  }
  return null;
}

/** The policy that is the boundary of an identity now, null for none, undefined when the evidence does not establish it. */
function boundaryOf(ix: ClassContext['ix'], identityId: string): string | null | undefined {
  const [slot, ...more] = ix.slotsOf(identityId, 'permissions-boundary');
  if (slot === undefined || more.length > 0) return undefined;
  const status = currentSlotStatus(slot);
  if (status === 'known-absent') return null;
  return status === 'present' && slot.content.state === 'attached-policy' && slot.content.target.by === 'policy-arn' ? slot.content.target.policyArn : undefined;
}

function permissionsBoundary(ctx: ClassContext): ClassResult {
  const owner = ctx.principalIdentity;
  if (owner === null) return unknownApplicability('requesting user or role not current or not resolved');
  const slots = ctx.ix.slotsOf(owner, 'permissions-boundary');
  const slot = slots[0];
  if (slot === undefined || slots.length > 1) return unknownApplicability('permissions boundary not evidenced for the principal');
  const status = currentSlotStatus(slot);
  if (status === 'known-absent') return notApplicable('no permissions boundary is set (evidenced absence)', [slot.slotId]);
  if (status !== 'present' || slot.content.state !== 'attached-policy' || slot.content.target.by !== 'policy-arn') {
    return unknownApplicability(`permissions boundary: current status ${status}`, [slot.slotId]);
  }
  const c = new Collector();
  managedPolicy(ctx, slot.content.target.policyArn, c, slot, 'permissions-boundary', `boundary:${slot.content.target.policyArn}`);
  return c.result('permissions boundary of the requesting user or role (IAM-BND)');
}

function resourcePolicy(ctx: ClassContext, policyClass: 'resource' | 'trust'): ClassResult {
  const owner = ctx.resourceOwner;
  const slotClass = policyClass === 'trust' ? 'trust-policy' : 'resource-policy';
  const label = policyClass === 'trust' ? 'trust policy of the role' : 'resource-based policy of the resource';
  if (owner === null) return { ...unknownApplicability(`${label}: ${ctx.resourceOwnerReason}`), applicability: 'applicable', completeness: 'unknown' };
  const c = new Collector();
  const slots = ctx.ix.slotsOf(owner, slotClass);
  const slot = slots[0];
  if (slot === undefined || slots.length > 1) {
    c.incomplete(`${label}: not evidenced`);
    return c.result(label);
  }
  const status = currentSlotStatus(slot);
  if (status === 'known-absent') {
    if (policyClass === 'trust' || ctx.facts.service === 'kms') {
      c.incomplete(`${slot.slotId}: evidenced absent, but every ${policyClass === 'trust' ? 'role has a trust policy' : 'KMS key has a key policy'} (KMS-KP, IAM-ROLEUSER)`, slot.slotId);
    } else {
      c.evidence.push(slot.slotId);
    }
    return c.result(label);
  }
  if (status !== 'present') {
    // As for identity slots: checked for input errors, never used, class incomplete (M3 finding F-M3-01).
    if (slot.content.state === 'document') slotDocument(ctx, slot, c);
    c.incomplete(`${slot.slotId}: current status ${status}`, slot.slotId);
    return c.result(label);
  }
  const found = slotDocument(ctx, slot, c);
  if (found !== null) {
    c.evidence.push(slot.slotId);
    c.policies.push({
      entryId: policyClass,
      policyClass,
      level: null,
      source: { kind: 'resource-slot', slotId: slot.slotId.slice(0, 8192), owner: owner.slice(0, 4096) },
      document: found.ref,
      documentSources: found.sources,
      evidence: slot.evidence.slice(0, 256),
    });
  }
  return c.result(label);
}

function sessionPolicy(ctx: ClassContext): ClassResult {
  if (ctx.facts.principal.kind !== 'role-session') return notApplicable('principal is not a role session');
  const s = ctx.spec.sessionPolicy;
  if (s.state === 'unknown') return unknownApplicability('session policy of the role session unknown (not recorded by M1; not declared)');
  if (s.state === 'none') return notApplicable(`no session policy (declared assumption ${s.assumptionId})`, [`assumption:${s.assumptionId}`]);
  const c = new Collector();
  c.evidence.push(`assumption:${s.assumptionId}`);
  c.policies.push({
    entryId: 'session',
    policyClass: 'session',
    level: null,
    source: { kind: 'declared', assumptionId: s.assumptionId },
    document: s.document,
    documentSources: s.document.raw === null ? [] : [{ observationId: null, raw: s.document.raw }],
    evidence: [`assumption:${s.assumptionId}`],
  });
  return c.result(`session policy declared with the request (assumption ${s.assumptionId})`);
}

/** Whether a statement is about every caller, in the one form the evaluator reads. */
export const aboutEveryone = (statement: unknown): boolean => (statement as { readonly Principal?: unknown } | null | undefined)?.Principal === '*';

/**
 * The policy of the VPC endpoint that the request declares. It only filters:
 * it does not replace the other policies (VPCE). A statement about some
 * callers is not modelled: the policy of a gateway endpoint names them by
 * condition keys, and an account named there is its root user only.
 */
function endpointPolicy(ctx: ClassContext): ClassResult {
  const n = ctx.spec.network;
  if (n.state === 'unknown') return unknownApplicability('network path unknown: a VPC endpoint policy may apply (FR41); no endpoint evidence model in M1');
  const assumption = `assumption:${n.assumptionId}`;
  if (n.state === 'not-via-vpc-endpoint') return notApplicable(`request declared not to traverse a VPC endpoint (assumption ${n.assumptionId})`, [assumption]);
  if (n.state === 'by-amazon-s3') {
    if (ctx.entry.key !== true) return unknownApplicability(`Amazon S3 is not modelled as the maker of ${ctx.spec.action}`);
    return notApplicable(`request declared to be made by Amazon S3 for the caller, which uses no VPC endpoint of the caller (assumption ${n.assumptionId})`, [assumption]);
  }
  if (ctx.entry.throughEndpoint !== true) return unknownApplicability(`how the policy of a VPC endpoint takes part in ${ctx.spec.action} is not modelled`);
  if (n.state === 'from-vpc-subnet') return derivedEndpointPolicy(ctx, [assumption, `${SUBNET_REF}${n.subnetArn}`]);
  const c = new Collector();
  c.evidence.push(assumption);
  const reason = `the request goes through ${n.endpointId}, whose policy it declares (assumption ${n.assumptionId})`;
  const bytes = new TextEncoder().encode(n.policy);
  const read = classifyDocument(bytes);
  if (read.state === 'rejected') {
    if (read.error.category === 'duplicate-key' || read.error.category === 'invalid') ctx.inputErrors.push(blocker(`policy-document-${read.error.category}`, `policy of ${n.endpointId}: ${read.error.code}: ${read.error.message}`));
    c.incomplete(`the policy of ${n.endpointId} is not usable (${read.error.code})`);
    return c.result(reason);
  }
  if (![(read.value as { readonly Statement?: unknown } | null)?.Statement].flat().every(aboutEveryone)) {
    c.incomplete(`a statement of the policy of ${n.endpointId} does not have the Principal "*"`);
    return c.result(reason);
  }
  const raw = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.length } as const;
  ctx.given.set(ENDPOINT_ENTRY, read.value);
  c.policies.push({
    entryId: ENDPOINT_ENTRY,
    policyClass: 'vpc-endpoint',
    level: null,
    source: { kind: 'declared', assumptionId: n.assumptionId },
    document: { raw, canonical: { kind: 'canonical', sha256: sha256Hex(read.canonical), size: read.canonical.length } },
    documentSources: [{ observationId: null, raw }],
    evidence: [assumption],
  });
  return c.result(reason);
}

/** The policy of the endpoint that the evidence gives, from its own slot. One that is not there is not known: AWS attaches one to every endpoint. */
function derivedEndpointPolicy(ctx: ClassContext, declared: readonly string[]): ClassResult {
  const { network } = ctx;
  if (network === null || network.state === 'unknown') return unknownApplicability(`the way of the request is not derived: ${network?.reason ?? 'nothing was read'}`, [...declared, ...(network?.evidence ?? [])]);
  if (network.state === 'direct') return notApplicable('the evidence has the request leave by an internet gateway, and through no VPC endpoint', [...declared, ...network.evidence]);
  const reason = `the evidence has the request go through ${network.endpointId}`;
  const c = new Collector();
  c.evidence.push(...declared, ...network.evidence);
  const owner = ctx.ix.current('resource', network.endpointArn);
  const [slot, ...others] = owner.id === null ? [] : ctx.ix.slotsOf(owner.id, 'resource-policy');
  if (slot === undefined || others.length > 0) c.incomplete(`the policy of ${network.endpointId} is not evidenced`);
  else if (currentSlotStatus(slot) !== 'present') c.incomplete(`${slot.slotId}: current status ${currentSlotStatus(slot)}`, slot.slotId);
  else {
    const found = slotDocument(ctx, slot, c);
    if (found !== null) {
      c.evidence.push(slot.slotId);
      c.policies.push({
        entryId: ENDPOINT_ENTRY,
        policyClass: 'vpc-endpoint',
        level: null,
        source: { kind: 'resource-slot', slotId: slot.slotId.slice(0, 8192), owner: slot.owner.slice(0, 4096) },
        document: found.ref,
        documentSources: found.sources,
        evidence: slot.evidence.slice(0, 256),
      });
    }
  }
  return c.result(reason);
}

/** Organisation path of an account, root first: [root, OUs from the root down, account]. */
function orgPath(ix: SnapshotIndex, account: AccountFacts): { levels: { target: string; owner: string }[] } | { reason: string } {
  if (account.identityId === null || account.organizationId === null) return { reason: `account ${account.accountId}: organisation not evidenced` };
  const org = ix.current('organization', account.organizationId);
  if (org.id === null) return { reason: org.reason };
  const rootId = ix.value(org.id, 'org.rootId');
  if (rootId.state !== 'present' || typeof rootId.value !== 'string') return { reason: 'organisation root not evidenced' };
  const chain: { target: string; owner: string }[] = [{ target: account.accountId, owner: account.identityId }];
  let parent = ix.value(account.identityId, 'org.parentId');
  for (let depth = 0; depth <= EVALUATION_LIMITS.maxOrgLevels; depth++) {
    if (parent.state !== 'present' || typeof parent.value !== 'string') return { reason: `parent of ${chain[0]?.target ?? ''} not evidenced` };
    const id = parent.value;
    if (id.startsWith('r-')) {
      if (id !== rootId.value) return { reason: `parent root ${id} is not the organisation root ${rootId.value}` };
      const root = ix.current('org-root', id);
      if (root.id === null) return { reason: root.reason };
      chain.unshift({ target: id, owner: root.id });
      return chain.length > EVALUATION_LIMITS.maxOrgLevels ? { reason: 'organisation path exceeds the level bound' } : { levels: chain };
    }
    const ou = ix.current('organizational-unit', id);
    if (ou.id === null) return { reason: ou.reason };
    const ouOrg = ix.value(ou.id, 'org.organizationId');
    if (ouOrg.state !== 'present' || ouOrg.value !== account.organizationId) return { reason: `organisational unit ${id} not evidenced in ${account.organizationId}` };
    chain.unshift({ target: id, owner: ou.id });
    parent = ix.value(ou.id, 'org.parentId');
  }
  return { reason: 'organisation path exceeds the level bound' };
}

function policyTypeState(ix: SnapshotIndex, organizationId: string, type: 'SERVICE_CONTROL_POLICY' | 'RESOURCE_CONTROL_POLICY'): 'enabled' | 'disabled' | 'unknown' {
  const org = ix.current('organization', organizationId);
  if (org.id === null) return 'unknown';
  const v = ix.value(org.id, `org.policyType.${type}`);
  if (v.state === 'known-absent') return 'disabled';
  if (v.state === 'present' && v.value === 'ENABLED') return 'enabled';
  return 'unknown';
}

/** SCPs of the principal's account (P3) or RCPs of the resource's account (P4). */
function orgPolicies(ctx: ClassContext, kind: 'scp' | 'rcp'): ClassResult {
  const { ix, facts } = ctx;
  const account = kind === 'scp' ? ctx.principalAccount : ctx.resourceAccount;
  const type = kind === 'scp' ? 'SERVICE_CONTROL_POLICY' : 'RESOURCE_CONTROL_POLICY';
  const evidence = [...account.evidence];
  if (facts.principal.serviceLinked) return notApplicable(`${kind.toUpperCase()}s do not affect service-linked roles (${kind === 'scp' ? 'ORG-SCP' : 'ORG-RCP'})`, evidence);
  if (kind === 'rcp' && !rcpSupportsService(facts.service)) return notApplicable(`service ${facts.service} is not listed as supporting RCPs (ORG-RCP)`);
  if (kind === 'scp' && facts.principal.kind === 'role-session' && facts.principal.roleArn === null) return unknownApplicability('role of the session unknown: service-linked status cannot be established');
  switch (account.role) {
    case 'unknown':
      return unknownApplicability(`account ${account.accountId}: organisation membership or account role not evidenced`, evidence);
    case 'standalone':
      return notApplicable(`account ${account.accountId} is not a member of an organisation`, evidence);
    case 'management':
      return notApplicable(`${kind.toUpperCase()}s do not affect the management account ${account.accountId} (${kind === 'scp' ? 'ORG-SCP' : 'ORG-RCP'})`, evidence);
    case 'member':
      break;
  }
  // Only for member accounts: a standalone or management account needs no key-manager evidence.
  if (kind === 'rcp' && facts.service === 'kms') {
    const keyManager = ctx.resourceOwner === null ? { state: 'unknown' as const, reason: 'key not current' } : ix.value(ctx.resourceOwner, 'resource.attr.KeyManager');
    if (keyManager.state !== 'present') return unknownApplicability('KMS key manager not evidenced: RCPs do not apply to AWS managed keys (ORG-RCP)');
    if (keyManager.value === 'AWS') return notApplicable('RCPs do not apply to AWS managed KMS keys (ORG-RCP)');
    if (keyManager.value !== 'CUSTOMER') return unknownApplicability(`KMS key manager ${String(keyManager.value)} not recognised`);
  }
  if (account.organizationId === null) return unknownApplicability(`account ${account.accountId}: organisation not evidenced`, evidence);
  const typeState = policyTypeState(ix, account.organizationId, type);
  if (typeState === 'unknown') return unknownApplicability(`${type} enablement in ${account.organizationId} not evidenced`, evidence);
  if (typeState === 'disabled') return notApplicable(`${type} is not enabled in ${account.organizationId} (complete policy-type listing)`, evidence);
  const path = orgPath(ix, account);
  if ('reason' in path) return { ...unknownApplicability(path.reason, evidence), applicability: 'applicable', completeness: 'unknown' };
  const c = new Collector();
  c.evidence.push(...evidence);
  const slotClass = kind === 'scp' ? 'scp-attachment' : 'rcp-attachment';
  ctx.orgLevels[kind].push(...path.levels.map((level, index) => ({ index, target: level.target })));
  path.levels.forEach((level, index) => {
    const listing = ix.listingOf(level.owner, slotClass);
    const complete = listing !== undefined && currentListingCompleteness(listing) === 'complete';
    if (listing === undefined) c.incomplete(`${slotClass} of ${level.target}: no listing`);
    else if (!complete) c.incomplete(`${slotClass} of ${level.target}: listing not currently complete (${listing.completeness}, applicability ${listing.applicability.state})`, listing.listingId);
    else c.evidence.push(listing.listingId);
    let awsManagedSeen = false;
    for (const slot of ix.slotsOf(level.owner, slotClass)) {
      const status = currentSlotStatus(slot);
      if (status === 'known-absent') continue;
      if (slot.slotKey.by !== 'org-policy-id' || (status !== 'present' && status !== 'present-content-unknown')) {
        c.incomplete(`${slot.slotId}: current status ${status}`, slot.slotId);
        continue;
      }
      const policyId = slot.slotKey.policyId;
      const policy = ix.current('org-policy', policyId);
      if (policy.id === null) {
        c.incomplete(`${policyId}: ${policy.reason}`, slot.slotId);
        continue;
      }
      const policyType = ix.value(policy.id, 'org.policyType');
      if (policyType.state !== 'present' || policyType.value !== type) {
        c.incomplete(`${policyId}: attached as ${kind.toUpperCase()} but its type is ${policyType.state === 'present' ? String(policyType.value) : 'not evidenced'}`, policy.id);
        continue;
      }
      const doc = ix.value(policy.id, 'policy.document');
      const found = doc.state === 'present' && typeof doc.value === 'string' ? ix.documentOfValue(doc.value, doc.assertions) : null;
      if (found === null) {
        const rejected = ix.rejected(policy.evidence);
        if (rejected !== null && (rejected.category === 'duplicate-key' || rejected.category === 'invalid')) {
          ctx.inputErrors.push(blocker(`policy-document-${rejected.category}`, `${policyId}: ${rejected.code}: ${rejected.message}`, [policy.id, `raw:${rejected.raw.sha256}`]));
        }
        c.incomplete(`${policyId}: document not usable (never treated as empty)`, policy.id);
        continue;
      }
      const awsManaged = ix.value(policy.id, 'org.awsManaged');
      if (kind === 'rcp') {
        if (awsManaged.state !== 'present' || typeof awsManaged.value !== 'boolean') {
          c.incomplete(`${policyId}: AWS managed provenance not evidenced (P4)`, policy.id);
          continue;
        }
        if (awsManaged.value) {
          // P4: AWS managed RCP, recognised by provenance and verified by content; the evaluator adds it itself.
          if (found.ref.canonical.sha256 !== RCP_FULL_AWS_ACCESS_DIGEST) {
            c.incomplete(`${policyId}: AWS managed RCP whose content is not RCPFullAWSAccess (P4)`, policy.id);
            continue;
          }
          awsManagedSeen = true;
          ctx.awsManagedRcps.push({ level: level.target, policyId });
          c.evidence.push(slot.slotId, policy.id);
          continue;
        }
      }
      c.evidence.push(slot.slotId, policy.id);
      c.policies.push({
        entryId: `${kind}:${String(index)}:${policyId}`,
        policyClass: kind,
        level: { index, target: level.target },
        source: {
          kind: 'org-policy',
          slotId: slot.slotId.slice(0, 8192),
          policyIdentity: policy.id.slice(0, 4096),
          policyId,
          target: level.target,
          awsManaged: awsManaged.state === 'present' && awsManaged.value === true,
        },
        document: found.ref,
        documentSources: found.sources,
        evidence: [...new Set([...slot.evidence, ...policy.evidence])].slice(0, 256),
      });
    }
    if (kind === 'rcp' && complete && !awsManagedSeen) {
      c.incomplete(`${level.target}: complete RCP listing without the AWS managed RCP, which is attached everywhere and cannot be detached (ORG-RCPSYN)`, listing.listingId);
    }
  });
  return c.result(`${kind.toUpperCase()}s of the ${kind === 'scp' ? 'principal' : 'resource'} account ${account.accountId}, member of ${account.organizationId}`);
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(`internal: ${d.error}`);
  return d.value;
}

/** Canonical (JCS) SHA-256 of RCPFullAWSAccess, comparable with M1 canonical document digests. */
export const RCP_FULL_AWS_ACCESS_DIGEST = digestOf(RCP_FULL_AWS_ACCESS_DOCUMENT);

export { digestOf };

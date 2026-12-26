// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Builds the view of a stored run (M5; FR21, FR22, FR39, FR40, MC8a). The
 * kind of run comes from its manifest. Everything is read from the store and
 * parsed by its contract, the ingest run with its full integrity; a view that
 * cannot be built completely is refused.
 *
 * Nothing is decided here. The label is the one of the exposing function of
 * the artefact, a verification record counts only when it is bound to this
 * run and this build, and neither the engine nor an evaluator is reachable
 * from this module. Texts of an artefact that may repeat a value or a
 * document are left out. See docs/phase-08/m5/RESULT_VIEW_MODEL.md.
 */
import type {
  Snapshot} from '../domain/index.js';
import {
  ANALYSIS_RUN_SCHEMA,
  CandidatePath,
  ClassificationRunManifest,
  ClassificationVerification,
  DeclaredKeyDomain,
  EvaluationRecord,
  HistoryClassification,
  HistoryClassificationVerification,
  HistoryVerificationRecord,
  IngestConfig,
  PATH_LIMITS,
  PathBinding,
  PathBindingVerification,
  PathCertificate,
  PathResult,
  PositionRequest,
  REQUEST_CLASSIFICATION_LIMITS,
  RESULT_VIEW_LIMITS,
  RESULT_VIEW_SCHEMA,
  RESULT_VIEW_TEXTS,
  RequestClassification,
  RequestSpec,
  ResultView,
  SuppliedHistoryManifest,
  TransitionHistory,
  TransitionHistoryRecord,
  TransitionRecord,
  UNCERTAINTY_LIMITS,
  UncertaintyReport,
  ValidateConfiguration,
  exposedLabelOf,
  uncertaintyClass,
  type BindingReason,
  type BuildIdentity,
  type CanonicalRef,
  type ClassificationCheck,
  type ClassificationStatus,
  type ComponentVersions,
  type HistoryStatus,
  type HistoryStepRecord,
  type RunManifest,
  type ValidationSpec,
  type VerificationRecord,
  type VerificationStatus,
  type ViewTransition,
  type ViewUncertainty,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { CATALOG_VERSION, DOC_SOURCES, REGISTRY, REGISTRY_VERSION, familyById, type Citation } from '../transitions/index.js';
import { CLASSIFICATION_EVALUATION_DEADLINE_MS, classifyOutputs, readAnalysisRun } from './analysis-run.js';
import { buildIdentity, classificationBuildIdentity } from './build-info.js';
import { bindClassificationRecord } from './classification-record-binding.js';
import { conditionalStatement } from './conditional-statement.js';
import { exposureView } from './exposure-view.js';
import { verifyPublishedRun } from './integrity.js';
import { networkOfClassification, networkOfEvaluation } from './network-coverage.js';
import { componentVersions, fail, outputRef, readJson, readPathRun, readSnapshot } from './path-common.js';
import { NO_RECORD, bindPathRecord, type VerificationBinding } from './path-record-binding.js';
import { preconditionsOf } from './step-preconditions.js';

const L = RESULT_VIEW_LIMITS;
type View = ResultView;
type Parser<T> = { readonly safeParse: (v: unknown) => { readonly success: true; readonly data: T } | { readonly success: false } };

export interface ResultViewRequest {
  readonly store: ArtifactStore;
  readonly run: string;
  /** The run that published a verification record; null when none is named. */
  readonly verification: string | null;
  /** The run that imported internet exposure to repeat next to the result; null or absent when none is named. */
  readonly exposure?: string | null;
  /** Test seams: the running build. */
  readonly components?: ComponentVersions;
  readonly build?: BuildIdentity;
}

const unique = <T extends string>(list: readonly T[]): T[] => [...new Set(list)].sort();
const accountOf = (arn: string): string | null => /^arn:[^:]*:[^:]*:[^:]*:([0-9]{12}):/u.exec(arn)?.[1] ?? null;
const digestOf = (value: unknown): string => {
  const d = canonicalDigest(value);
  return d.ok ? d.value : fail('input-error', 'result-view', { code: 'no-canonical-form', message: 'a part of the run has no canonical form' });
};
async function object<T>(store: ArtifactStore, ref: CanonicalRef, contract: Parser<T>, what: string): Promise<T> {
  const parsed = contract.safeParse(await readJson(store, ref, what));
  return parsed.success ? parsed.data : fail('input-error', what, { code: 'malformed-object', message: 'an object of the run does not follow the contract this build reads' });
}
async function listOf<T>(store: ArtifactStore, ref: CanonicalRef, contract: Parser<T>, what: string): Promise<T[]> {
  const value = await readJson(store, ref, what);
  const parsed = Array.isArray(value) ? value.map((v) => contract.safeParse(v)) : null;
  return parsed === null || parsed.some((p) => !p.success) ? fail('input-error', what, { code: 'malformed-object', message: 'an object of the run does not follow the contract this build reads' }) : parsed.flatMap((p) => (p.success ? [p.data] : []));
}

// ---------------------------------------------------------------------------
// The ingest run: evidence and configuration

interface Ingest {
  readonly runId: string;
  readonly manifest: RunManifest;
  readonly snapshot: Snapshot;
  readonly config: IngestConfig;
}

/** The ingest run a run rests on. It has to be the one the run names by digest, with the snapshot the run is about. */
async function ingestOf(store: ArtifactStore, named: { readonly dependsOnRuns: readonly { readonly role: string; readonly runId: string }[] }, semanticDigest: string | undefined, snapshot: CanonicalRef): Promise<Ingest> {
  const runId = named.dependsOnRuns.find((d) => d.role === 'ingest-run')?.runId;
  if (runId === undefined) return fail('input-error', 'ingest-run', { code: 'no-ingest-run', message: 'the run does not name its ingest run' });
  const verified = await verifyPublishedRun(store, runId);
  if (!verified.ok) return fail(verified.stage === 'store' ? 'store-error' : 'input-error', `ingest-run-${verified.stage}`, ...verified.issues);
  const manifest = verified.value.manifest;
  if (manifest.semantic.command !== 'ingest') return fail('input-error', 'ingest-run', { code: 'wrong-run-kind', message: 'the run is not an ingest run' });
  const own = manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
  if (manifest.semanticDigest !== semanticDigest || own?.sha256 !== snapshot.sha256) return fail('input-error', 'ingest-run', { code: 'other-ingest-run', message: 'the ingest run is not the one the result rests on' });
  const configuration = (await readJson(store, manifest.semantic.configuration, 'ingest-configuration')) as { readonly config?: unknown };
  const config = IngestConfig.safeParse(configuration.config);
  if (!config.success) return fail('input-error', 'ingest-configuration', { code: 'malformed-object', message: 'the ingest configuration does not follow the contract this build reads' });
  return { runId, manifest: manifest as RunManifest, snapshot: await readSnapshot(store, snapshot), config: config.data };
}

/** The coverage of the evidence by class, and every cell of it that is not complete and fresh; those over the bound are counted. */
export function evidenceCoverage({ coverage }: Pick<Snapshot, 'coverage'>): Pick<View['coverage'], 'evidence' | 'missing'> & { readonly omitted: number } {
  const tally = <T extends string>(values: readonly T[]): { value: T; count: number }[] => unique(values).map((value) => ({ value, count: values.filter((v) => v === value).length }));
  const evidence = unique(coverage.map((c) => c.evidenceClass)).map((evidenceClass) => {
    const of = coverage.filter((c) => c.evidenceClass === evidenceClass);
    return { evidenceClass, status: tally(of.map((c) => c.status)), freshness: tally(of.map((c) => c.freshness)), completeness: tally(of.map((c) => c.completeness)) };
  });
  const open = coverage.filter((c) => !['ok', 'evidenced-absent'].includes(c.status) || ['incomplete', 'unknown'].includes(c.completeness) || ['stale', 'time-unknown', 'after-analysis-time'].includes(c.freshness));
  const missing = open.slice(0, L.maxMissing).map((c) => ({ evidenceClass: c.evidenceClass, accountId: c.accountId, region: c.region, selector: c.selector, status: c.status, completeness: c.completeness }));
  return { evidence, missing, omitted: open.length - missing.length };
}

function subjectOf(kind: View['subject']['kind'], ids: View['subject']['ids'], arns: readonly string[], uniqueIds: readonly string[], { snapshot }: Ingest): View['subject'] {
  const named = unique(arns);
  const current = snapshot.identities.filter((i) => i.existence === 'current' && i.arn !== null && named.includes(i.arn)).map((i) => i.uniqueId);
  return { kind, ids, accountIds: unique(named.flatMap((a) => accountOf(a) ?? [])), arns: named, uniqueIds: unique([...uniqueIds, ...current].filter((u) => u !== 'unknown' && u !== 'not-applicable')) };
}

interface Budget {
  readonly name: string;
  readonly value: number;
  /** Null where there is no default: the caller always states the value. */
  readonly default: number | null;
}
function configurationOf(p: { readonly digest: string; readonly profile: View['configuration']['profile']; readonly domains: View['configuration']['domains']; readonly budgets: readonly Budget[] }, { manifest, config }: Ingest): View['configuration'] {
  const { freshness } = config;
  const classes = freshness.perClass.map((c) => ({ name: `freshness.${c.evidenceClass}`, value: c.maxAgeSeconds, default: freshness.defaultMaxAgeSeconds }));
  return {
    semanticConfigDigest: p.digest,
    ingestSemanticConfigDigest: manifest.semantic.semanticConfigDigest,
    analysisAsOf: config.analysisAsOf,
    profile: p.profile,
    freshness: { policyVersion: freshness.policyVersion, defaultMaxAgeSeconds: freshness.defaultMaxAgeSeconds, perClass: freshness.perClass },
    consistencyWindowSeconds: config.consistencyWindowSeconds,
    domains: p.domains,
    budgets: p.budgets.map(({ name, value }) => ({ name, value })),
    nonDefault: [...p.budgets, ...classes].flatMap((b) => (b.default === null || b.default === b.value ? [] : [{ name: b.name, value: b.value, default: b.default }])),
  };
}

/** The declared assumptions with their use. The words are those of whoever declared them, and of the ingest configuration. */
function assumptionsOf(used: readonly (readonly [assumptionId: string, use: string | null])[], words: ReadonlyMap<string, string>, possession: string | null, { config }: Ingest): View['assumptions'] {
  const out = new Map<string, Set<string>>();
  const say = new Map(words);
  for (const a of config.assumptions) if (!say.has(a.assumptionId)) say.set(a.assumptionId, a.statement);
  for (const [id, use] of [...used, ...config.assumptions.map((a) => [a.assumptionId, `evidence: ${a.scope}`] as const)]) {
    const uses = out.get(id) ?? new Set<string>();
    if (use !== null) uses.add(use);
    out.set(id, uses);
  }
  return [...out].sort(([a], [b]) => (a < b ? -1 : 1)).map(([assumptionId, uses]) => ({ assumptionId, statement: say.get(assumptionId) ?? null, usedFor: [...uses].sort(), initialPossession: assumptionId === possession }));
}

const cited = (list: readonly Citation[]): View['rules']['catalog'][number]['citations'] => list.map(({ source, section }) => ({ source, section, url: DOC_SOURCES[source] }));
/** The registry entries of the actions, with what they cite. */
const registryOf = (actions: readonly string[]): View['rules']['registry'] =>
  REGISTRY.filter((e) => actions.some((a) => e.actions.some((own) => `${e.service}:${own}`.toLowerCase() === a.toLowerCase()))).map((e) => ({ entryId: e.entryId, version: REGISTRY_VERSION, citations: cited(e.citations) }));

/** The view after its contract and its size were checked. */
function finished(view: View): View {
  const parsed = ResultView.safeParse(view);
  if (!parsed.success) return fail('input-error', 'result-view', { code: 'not-viewable', message: `the run does not give a complete view: ${parsed.error.issues[0]?.path.join('/') ?? ''}` });
  const bytes = canonicalBytes(parsed.data);
  if (!bytes.ok || bytes.value.byteLength > L.maxBytes) return fail('input-error', 'result-view', { code: 'view-bound', message: `the view is larger than ${String(L.maxBytes)} bytes` });
  return parsed.data;
}

const refs = (list: readonly { readonly role: string; readonly ref: { readonly sha256: string } }[]): { role: string; sha256: string }[] => list.map(({ role, ref }) => ({ role, sha256: ref.sha256 }));

type Bound<R> = VerificationBinding<R> & { readonly named: boolean };
const reasonsOf = (b: Bound<unknown>): BindingReason[] => (b.state === 'bound' ? [] : [...b.reasons]);

// ---------------------------------------------------------------------------
// Uncertainty

/**
 * The codes whose text names policy classes, places, keys, statements or
 * bounds, and nothing else. The text of any other code may repeat a value of
 * the context, a parameter or a part of a document, so only the code is shown.
 */
const PLAIN_TEXT_CODES: ReadonlySet<string> = new Set([
  'source-not-complete',
  'deny-sources-incomplete',
  'denying-class-incomplete',
  'grant-sources-incomplete',
  'inherited-deny-possible',
  'inherited-grant-possible',
  'action-not-supported',
  'no-registry-entry',
  'target-in-another-account',
  'target-not-modifiable',
  'launch-resource-name',
  'object-owner-not-declared',
  'additional-permission-not-modelled',
  'permission-not-documented',
  'permission-in-one-policy',
  'service-trust-not-established',
  'notprincipal-not-established',
  'set-operator-missing',
  'unmodelled-deny-source',
  'unmodelled-grant-source',
  'session-arn-grant',
  'condition-not-read',
  'statement-not-read',
  'key-not-split',
  'deny-not-robust',
  'domain-for-determined-key',
  'domain-against-evidence',
  'history-not-established',
  'material-unknown-key',
  'ignored-context-key',
  'strict-residual',
  'condition-not-attributable',
  'several-positions-depend',
  'cell-budget',
  'policy-budget',
  'history-cell-budget',
  'reasons-truncated',
  'policy-count-bound',
  'context-bound',
  'context-key-form',
  'not-evaluated',
  'no-request',
]);
/** Codes that say which check did not pass; the check is named and its detail is not. */
const NAMED_CHECK_CODES: ReadonlySet<string> = new Set(['verification-fail', 'verification-inconclusive']);

function shown(u: Pick<ViewUncertainty, 'class' | 'code' | 'stage' | 'stepId' | 'bearing'> & { readonly subject: string; readonly source: string }): ViewUncertainty {
  const plain = PLAIN_TEXT_CODES.has(u.code);
  return { class: u.class, code: u.code, stage: u.stage, stepId: u.stepId, bearing: u.bearing, subject: plain || NAMED_CHECK_CODES.has(u.code) ? u.subject : null, source: plain ? u.source : null };
}

// ---------------------------------------------------------------------------
// Paths

/** Every limit of the configuration, so that a later one is shown too. */
const PATH_BUDGETS = Object.keys(PATH_LIMITS) as (keyof typeof PATH_LIMITS)[];

function pathAssumptions(spec: ValidationSpec, ingest: Ingest): View['assumptions'] {
  const { session, possession } = spec.initialState;
  const { network } = spec.transition;
  const used: (readonly [string, string | null])[] = [
    ...spec.assumptions.map((a) => [a.assumptionId, null] as const),
    [possession.assumptionId, 'possession of the initial session'],
    [session.attributesAssumption, 'attributes of the initial session'],
    ...(network.state === 'unknown' ? [] : [[network.assumptionId, 'network path of the request'] as const]),
  ];
  return assumptionsOf(used, new Map(spec.assumptions.map((a) => [a.assumptionId, a.statement])), possession.assumptionId, ingest);
}

async function pathView(p: ResultViewRequest): Promise<View> {
  const { store } = p;
  const { manifest } = await readPathRun(store, p.run, 'validate');
  const { semantic } = manifest;
  const resultRef = outputRef(manifest, 'path-result');
  if (resultRef === null) return fail('input-error', 'validate-run', { code: 'no-result', message: 'the validate run has no single path result' });
  const result = await object(store, resultRef, PathResult, 'path-result');
  const configuration = await object(store, semantic.configuration, ValidateConfiguration, 'configuration');
  const { spec } = configuration;
  const ingest = await ingestOf(store, manifest.provenance, result.bindings.ingestRunSemantic, result.bindings.snapshot);
  const certificate = result.certificate === null ? null : await object(store, result.certificate, PathCertificate, 'certificate');
  const transition = result.records.transition === null ? null : await object(store, result.records.transition, TransitionRecord, 'transition-record');
  const evaluation = result.records.evaluation === null ? null : await object(store, result.records.evaluation, EvaluationRecord, 'evaluation-record');
  const build = p.build ?? (await buildIdentity());

  let binding: Bound<VerificationRecord> = { ...NO_RECORD, named: false };
  if (p.verification !== null) {
    const v = await readPathRun(store, p.verification, 'verify');
    const ref = outputRef(v.manifest, 'verification-record');
    binding = { ...(ref === null ? NO_RECORD : bindPathRecord({ manifest, resultRef, result, certificate, verifyManifest: v.manifest, components: p.components ?? componentVersions(), build }, await readJson(store, ref, 'verification-record'))), named: true };
  }
  const status: VerificationStatus = binding.state === 'bound' ? binding.record.verificationStatus : 'PENDING';
  const { session } = spec.initialState;
  const { request } = spec.transition;
  const documents = new Map(evaluation?.conclusion.provenance.policies.map((x) => [x.entryId, x.document.canonical.sha256]));
  const decisive = certificate === null ? [] : certificate.kind === 'witness' ? certificate.decisive : certificate.refutation.decisive;
  const family = familyById(spec.transition.family);
  const { evidence, missing, omitted } = evidenceCoverage(ingest.snapshot);
  const effect = transition?.effect ?? null;
  const uncertainty = result.blockers
    // `request-unknown` only points at the reasons of the request, which follow it.
    .filter((b) => b.code !== 'request-unknown')
    .map((b) => shown({ class: uncertaintyClass(b.code), code: b.code, stage: 'path', stepId: null, bearing: 'blocks', subject: b.message, source: b.evidence[0] ?? '' }));
  return finished({
    schema: RESULT_VIEW_SCHEMA,
    subject: subjectOf('path', [{ role: 'candidate', id: result.candidateId }, { role: 'specification', id: result.specId }], [session.sessionArn, session.roleArn, request.roleArn, spec.goal.roleArn], [session.roleUniqueId], ingest),
    outcome: {
      engineLabel: result.engineLabel,
      verificationStatus: status,
      exposed: exposedLabelOf(result.engineLabel, status),
      inputError: result.engineLabel === 'INPUT_ERROR',
      content: status === 'VERIFIED' ? 'verified' : 'claimed',
      verification: binding.named ? 'stored-record' : 'none',
      notBound: reasonsOf(binding),
      notPassed: binding.state === 'bound' ? binding.record.checks.filter((c) => c.status !== 'pass').map((c) => c.checkId) : [],
      refutation: certificate?.kind === 'direct-refutation' ? certificate.refutation.kind : null,
    },
    scope: {
      statement: result.scope.statement,
      limitations: [...result.scope.limitations, ...(result.engineLabel === 'REJECTED' ? [RESULT_VIEW_TEXTS.refutationScope] : []), RESULT_VIEW_TEXTS.hypotheticalSteps, RESULT_VIEW_TEXTS.suppliedOnly, RESULT_VIEW_TEXTS.authorizationOnly, RESULT_VIEW_TEXTS.modelVersion],
      authorization: 'not-established',
    },
    assumptions: pathAssumptions(spec, ingest),
    configuration: configurationOf(
      {
        digest: semantic.semanticConfigDigest,
        profile: { state: 'not-used', reason: 'a path of one step is evaluated with one concrete request' },
        domains: [],
        budgets: [{ name: 'evaluationDeadlineMs', value: spec.bounds.evaluationDeadlineMs, default: null }, ...PATH_BUDGETS.map((name) => ({ name, value: configuration.limits[name], default: PATH_LIMITS[name] }))],
      },
      ingest,
    ),
    transitions: [
      {
        step: 1,
        stepId: null,
        actor: session.sessionArn,
        action: request.action,
        resource: request.roleArn,
        preconditions: (transition?.preconditions ?? []).map((c) => ({ id: c.preconditionId, kind: c.kind, status: c.status })),
        effect: effect === null ? null : effect.state === 'applied' ? effect.effect : 'not-applied',
        stateBefore: transition?.fromState ?? null,
        stateAfter: effect?.state === 'applied' ? effect.toState : null,
        outcome: null,
      },
    ],
    rules: {
      decisive: decisive.map((a) => ({ stepId: null, policy: a.policyName ?? a.policyClass, policyClass: a.policyClass, documentSha256: documents.get(a.policyName ?? '') ?? null, statement: a.statementIndex, sid: a.statementId })),
      registry: registryOf([request.action]),
      catalog: family === null ? [] : [{ familyId: family.familyId, version: CATALOG_VERSION, citations: cited(family.citations) }],
    },
    coverage: { evidence, missing, policySources: (evaluation?.resolved.coverage ?? []).map((c) => ({ stepId: null, policyClass: c.policyClass, applicability: c.applicability, completeness: c.completeness })), network: [networkOfEvaluation(spec.transition.network, evaluation, status === 'VERIFIED')] },
    uncertainty,
    conditional: null,
    provenance: {
      runId: p.run,
      runSemanticDigest: manifest.semanticDigest,
      verificationRunId: p.verification,
      ingestRunId: ingest.runId,
      ingestRunSemanticDigest: ingest.manifest.semanticDigest,
      inputs: refs(semantic.inputs),
      outputs: refs(semantic.outputs),
      versions: semantic.versions,
      build,
    },
    omitted: { evidence: omitted, rules: 0, uncertainty: 0 },
  });
}

// ---------------------------------------------------------------------------
// Classifications of requests and histories

/** One request of the run, with its classification: the only one, or that of a step. */
interface Position {
  readonly stepId: string | null;
  /** The place of its step; a permission that a step needs beside its action has that of the step. */
  readonly step: number;
  readonly spec: RequestSpec | null;
  readonly domains: readonly unknown[];
  readonly classification: RequestClassification | null;
  /** Given whether the claim was verified. */
  readonly preconditions: (verified: boolean) => ViewTransition['preconditions'];
  readonly transition: Pick<ViewTransition, 'effect' | 'stateBefore' | 'stateAfter' | 'outcome'>;
}
interface Positions {
  readonly list: readonly Position[];
  readonly engineStatus: ClassificationStatus | HistoryStatus;
  readonly ids: View['subject']['ids'];
  readonly maxCells: Budget;
  /** The verification the run names; it counts only with a record. */
  readonly verification: ClassificationVerification | HistoryClassificationVerification;
}

async function requestPosition(store: ArtifactStore, m: ClassificationRunManifest, spec: CanonicalRef, domains: CanonicalRef): Promise<Positions> {
  const s = await object(store, spec, RequestSpec, 'request');
  const c = await object(store, m.classification, RequestClassification, 'classification');
  const position: Position = { stepId: null, step: 1, spec: s, domains: await listOf(store, domains, DeclaredKeyDomain, 'domains'), classification: c, preconditions: () => [], transition: { effect: null, stateBefore: null, stateAfter: null, outcome: null } };
  return { list: [position], engineStatus: c.engineStatus, ids: [{ role: 'request', id: s.requestId }], maxCells: { name: 'maxCells', value: c.limits.maxCells, default: REQUEST_CLASSIFICATION_LIMITS.maxCells }, verification: await object(store, m.verification, ClassificationVerification, 'verification') };
}

async function historyPositions(store: ArtifactStore, m: ClassificationRunManifest & { readonly inputs: { readonly scope: 'history' } }): Promise<Positions> {
  const c = await object(store, m.classification, HistoryClassification, 'classification');
  const requests = await listOf(store, m.inputs.requests, PositionRequest, 'requests');
  const supplied = await object(store, m.inputs.suppliedHistory, SuppliedHistoryManifest, 'supplied-history');
  const { pre } = await object(store, supplied.history, TransitionHistory, 'history');
  const structure = await object(store, m.inputs.historyVerification, HistoryVerificationRecord, 'history-verification');
  const { conclusion } = await object(store, structure.engineRecord, TransitionHistoryRecord, 'history-record');
  const steps = new Map<string, HistoryStepRecord>(conclusion.outcome === 'refused' ? [] : conclusion.steps.map((s) => [s.stepId, s]));
  const verification = await object(store, m.verification, HistoryClassificationVerification, 'verification');
  const outcomes = new Map(verification.positions.map((x) => [x.stepId, x.outcome]));
  let place = 0;
  // Only an operation changes the state: the step after it begins where it ended.
  let state: string = pre.overlayDigest;
  const list = c.positions.map((x): Position => {
    if (x.kind !== 'part') place += 1;
    const own = requests.find((r) => r.stepId === x.stepId);
    const spec = RequestSpec.safeParse(own?.spec);
    const step = steps.get(x.stepId);
    const stateBefore = state;
    if (step?.kind === 'operation') state = step.postOverlay;
    return {
      stepId: x.stepId,
      step: place,
      spec: spec.success ? spec.data : null,
      domains: own?.domains ?? [],
      classification: x.classification,
      preconditions: (verified) => preconditionsOf(step, x.classification?.engineStatus ?? null, verified),
      transition: {
        ...(step === undefined ? { effect: null, stateBefore: null, stateAfter: null } : { effect: 'hypothetical', stateBefore, stateAfter: state }),
        outcome: outcomes.get(x.stepId) ?? 'UNKNOWN',
      },
    };
  });
  const ids: View['subject']['ids'] = [...(conclusion.outcome === 'refused' ? [] : [{ role: 'history' as const, id: conclusion.historyId }]), ...list.flatMap((x) => (x.spec === null ? [] : [{ role: 'request' as const, id: x.spec.requestId }]))];
  return { list, engineStatus: c.engineStatus, ids, maxCells: { name: 'maxCells', value: c.limits.maxCells, default: null }, verification };
}

/** The statements the decisions of a position rest on. For a decision that depends on the context only their number is given: which statement decides would tell apart the states. */
function decisiveOf(list: readonly Position[]): { readonly decisive: View['rules']['decisive']; readonly omitted: number } {
  const [all, withheld]: [View['rules']['decisive'], number[]] = [[], []];
  for (const { stepId, classification: c } of list) {
    if (c === null) continue;
    const named = new Map(c.cells.flatMap((x) => x.decisive.map((d) => [`${String(d.policy)}#${String(d.statement)}`, d] as const)));
    if (c.engineStatus !== 'allowed-in-every-region' && c.engineStatus !== 'denied-in-every-region') {
      withheld.push(named.size);
      continue;
    }
    for (const d of [...named.values()].sort((a, b) => a.policy - b.policy || a.statement - b.statement)) {
      const policy = c.policies[d.policy];
      if (policy !== undefined) all.push({ stepId, policy: policy.entryId, policyClass: policy.policyClass, documentSha256: policy.sha256, statement: d.statement, sid: null });
    }
  }
  const decisive = all.slice(0, L.maxRules);
  return { decisive, omitted: all.length - decisive.length + withheld.reduce((a, b) => a + b, 0) };
}

const domainsOf = (list: readonly Position[]): View['configuration']['domains'] =>
  list.flatMap(({ stepId, domains }) =>
    domains.flatMap((d) => {
      const parsed = DeclaredKeyDomain.safeParse(d);
      return parsed.success ? [{ stepId, key: parsed.data.key, assumptionId: parsed.data.assumptionId, absent: parsed.data.absent, empty: parsed.data.empty, values: parsed.data.values.length, sha256: digestOf(parsed.data) }] : [];
    }),
  );

async function classificationView(p: ResultViewRequest): Promise<View> {
  const { store } = p;
  const manifest = await readAnalysisRun(store, p.run, 'classify');
  const { semantic } = manifest;
  const { classification: output, path } = classifyOutputs(semantic);
  const m = await object(store, output, ClassificationRunManifest, 'classification');
  const declared = path === null ? null : { candidate: await object(store, path.candidate, CandidatePath, 'candidate'), binding: await object(store, path.binding, PathBinding, 'path-binding'), verification: await object(store, path.verification, PathBindingVerification, 'path-verification') };
  const ingest = await ingestOf(store, manifest.provenance, semantic.dependsOn.find((d) => d.role === 'ingest-run')?.semanticDigest, m.inputs.snapshot);
  const build = p.build ?? (await classificationBuildIdentity());

  const { inputs } = m;
  const at = inputs.scope === 'request' ? await requestPosition(store, m, inputs.spec, inputs.domains) : await historyPositions(store, { ...m, inputs });
  let binding: Bound<ClassificationCheck> = { ...NO_RECORD, named: false };
  if (p.verification !== null) {
    const v = await readAnalysisRun(store, p.verification, 'verify-classification');
    const [own] = v.semantic.outputs;
    const question = { manifest, classificationRef: output, classification: m, claimed: { engineStatus: at.engineStatus, positions: at.list.map((x) => ({ stepId: x.stepId, engineStatus: x.classification?.engineStatus ?? null })) }, verification: at.verification, outcome: declared === null ? m.outcome : declared.binding.bound ? declared.verification.outcome : 'UNKNOWN', ingestSemanticConfigDigest: ingest.manifest.semantic.semanticConfigDigest, verifyManifest: v, build };
    binding = { ...(v.semantic.outputs.length !== 1 || own?.role !== 'classification-check' ? NO_RECORD : bindClassificationRecord(question, await readJson(store, own.ref, 'classification-check'))), named: true };
  }
  const status: VerificationStatus = binding.state === 'bound' ? binding.record.verificationStatus : 'PENDING';
  const verified = status === 'VERIFIED';
  const report = await object(store, m.uncertainty, UncertaintyReport, 'uncertainty-report');
  const { decisive, omitted: withheld } = decisiveOf(at.list);
  const { evidence, missing, omitted } = evidenceCoverage(ingest.snapshot);
  const specs = at.list.flatMap((x) => x.spec ?? []);
  const outcome = binding.state === 'bound' ? binding.record.outcome : 'UNKNOWN';
  // Between the candidate and its history: the subject names a part of the path and never a value.
  const differences = (declared?.binding.issues ?? []).map((i): ViewUncertainty => ({ class: 'input-mismatch', code: `path-${i.code}`, stage: 'path', stepId: i.stepId, bearing: 'blocks', subject: i.subject, source: 'the candidate, the history and its requests' }));
  // The statement is made from the stored verification, which the bound record says is the one obtained again.
  const [only] = at.list;
  const conditional =
    verified && outcome === 'CONDITIONAL' && inputs.scope === 'request' && only !== undefined && only.classification !== null
      ? conditionalStatement({ outcome, dependsOn: at.verification.dependsOn, classification: only.classification, verification: at.verification as ClassificationVerification })
      : null;
  const kind = declared === null ? inputs.scope : 'declared-path';
  return finished({
    schema: RESULT_VIEW_SCHEMA,
    subject: subjectOf(kind, [...(declared === null ? [] : [{ role: 'candidate' as const, id: declared.candidate.candidateId }]), ...at.ids], specs.flatMap((s) => [s.principalArn, s.resourceArn]), [], ingest),
    outcome: {
      engineLabel: at.engineStatus,
      verificationStatus: status,
      exposed: { label: outcome, provisional: false, blocker: status === 'PENDING' ? 'verification-pending' : status === 'FAILED' ? 'verification-failed' : status === 'INCONCLUSIVE' ? 'verification-inconclusive' : null },
      inputError: false,
      // Of an unknown only the inputs were verified: its reasons are those the engine gives.
      content: verified && at.engineStatus !== 'unknown' ? 'verified' : 'claimed',
      verification: binding.named ? 'stored-record' : 'none',
      notBound: reasonsOf(binding),
      notPassed: binding.state === 'bound' ? binding.record.checks.filter((c) => c.status !== 'pass').map((c) => c.id) : [],
      refutation: null,
    },
    scope: {
      statement: { request: RESULT_VIEW_TEXTS.requestScope, history: RESULT_VIEW_TEXTS.historyScope, 'declared-path': RESULT_VIEW_TEXTS.declaredPathScope }[kind],
      limitations: [...(kind === 'declared-path' && outcome === 'REJECTED' ? [RESULT_VIEW_TEXTS.refutationScope] : []), ...(inputs.scope === 'history' ? [RESULT_VIEW_TEXTS.hypotheticalSteps] : []), RESULT_VIEW_TEXTS.suppliedOnly, RESULT_VIEW_TEXTS.authorizationOnly, RESULT_VIEW_TEXTS.modelVersion],
      authorization: 'not-established',
    },
    assumptions: assumptionsOf(at.list.flatMap(({ stepId, classification }) => (classification?.assumptions ?? []).map((a) => [a.assumptionId, stepId === null ? a.subject : `${stepId}: ${a.subject}`] as const)), new Map(declared?.candidate.assumptions.map((a) => [a.assumptionId, a.statement])), null, ingest),
    configuration: configurationOf(
      { digest: semantic.semanticConfigDigest, profile: semantic.profile, domains: domainsOf(at.list), budgets: [{ name: 'evaluationDeadlineMs', value: CLASSIFICATION_EVALUATION_DEADLINE_MS, default: null }, at.maxCells] },
      ingest,
    ),
    transitions: at.list.map(({ stepId, spec, transition, step, preconditions }) => ({ step, stepId, actor: spec?.principalArn ?? null, action: spec?.action ?? null, resource: spec?.resourceArn ?? null, preconditions: preconditions(verified), ...transition, outcome: verified ? transition.outcome : null })),
    rules: { decisive, registry: registryOf(specs.map((s) => s.action)), catalog: [] },
    coverage: { evidence, missing, policySources: at.list.flatMap(({ stepId, classification }) => (classification?.coverage ?? []).map((c) => ({ stepId, ...c }))), network: at.list.map((x) => networkOfClassification(x.stepId, x.spec, x.classification, verified)) },
    uncertainty: [...differences, ...report.entries.map(shown)].slice(0, UNCERTAINTY_LIMITS.maxEntries),
    conditional,
    provenance: {
      runId: p.run,
      runSemanticDigest: manifest.semanticDigest,
      verificationRunId: p.verification,
      ingestRunId: ingest.runId,
      ingestRunSemanticDigest: ingest.manifest.semanticDigest,
      inputs: refs(semantic.inputs),
      outputs: [...refs(semantic.outputs), { role: 'claim', sha256: m.classification.sha256 }, { role: 'uncertainty-report', sha256: m.uncertainty.sha256 }, { role: 'verification', sha256: m.verification.sha256 }],
      versions: semantic.versions,
      build,
    },
    omitted: { evidence: omitted, rules: withheld, uncertainty: report.total + differences.length - Math.min(UNCERTAINTY_LIMITS.maxEntries, differences.length + report.entries.length) },
  });
}

/** The view of a validate run or of a classify run. Reads only; a refusal is a `CommandFailure`. */
export async function resultView(p: ResultViewRequest): Promise<ResultView> {
  const run = await p.store.readRun(p.run);
  if (!run.ok) return fail('store-error', 'run', { code: run.error.code, message: run.error.message });
  const view = await (run.value.manifest.schema === ANALYSIS_RUN_SCHEMA ? classificationView(p) : pathView(p));
  return p.exposure === undefined || p.exposure === null ? view : finished({ ...view, exposure: await exposureView(p.store, p.exposure, view) });
}

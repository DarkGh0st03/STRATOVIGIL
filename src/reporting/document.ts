// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The content of a report as sections of plain blocks (M5; FR21, FR22, MC8a).
 * Every form a person reads is made from these blocks, so that no form says
 * more than another. Strings are data here: escaping belongs to the renderer
 * of each form. Nothing is computed from evidence and no label is derived.
 */
import type { ResultView } from '../domain/index.js';
import {
  BINDING_WORDS,
  CLAIMED,
  ENGINE_WORDS,
  EXPOSURE_NOT_VALIDATED,
  EXPOSURE_WORDS,
  INITIAL_POSSESSION,
  LABEL_WORDS,
  LIMITATION_WORDS,
  NETWORK_KEYS_READ,
  NONE,
  NOT_AN_AUTHORIZATION,
  NOT_RECORDED,
  NO_EXPOSURE,
  NO_GAPS,
  NO_RULES,
  ONE_STEP,
  PROVISIONAL,
  RULES_WITHHELD,
  STATUS_WORDS,
  STORED_RECORD,
  TEXT_WITHHELD,
  TITLES,
  UNCERTAINTY_WORDS,
  type SectionId,
} from './words.js';

export type Block =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'items'; readonly items: readonly string[] }
  | { readonly kind: 'facts'; readonly rows: readonly (readonly [term: string, value: string])[] }
  | { readonly kind: 'table'; readonly head: readonly string[]; readonly rows: readonly (readonly string[])[] };

export interface Section {
  readonly id: SectionId;
  readonly title: string;
  readonly blocks: readonly Block[];
}
export interface ReportDocument {
  /** The exposed label, before anything else. */
  readonly label: ResultView['outcome']['exposed']['label'];
  readonly provisional: boolean;
  readonly sections: readonly Section[];
}

const text = (t: string): Block => ({ kind: 'text', text: t });
const table = (head: readonly string[], rows: readonly (readonly string[])[], none: string = NONE): Block => (rows.length === 0 ? text(none) : { kind: 'table', head, rows });
const list = (items: readonly string[]): string => (items.length === 0 ? NONE : items.join(', '));
const or = (value: string | null, other: string = NOT_RECORDED): string => value ?? other;
const yes = (value: boolean): string => (value ? 'yes' : 'no');

function conclusion({ outcome: o, subject, scope, conditional }: ResultView): Block[] {
  const facts: (readonly [string, string])[] = [['Outcome shown', o.exposed.label]];
  if (o.engineLabel !== o.exposed.label) facts.push(['Claim of the engine', ENGINE_WORDS[o.engineLabel]]);
  facts.push(['Verification', `${o.verificationStatus}: ${STATUS_WORDS[o.verificationStatus]}`]);
  if (o.notBound.length > 0) facts.push(['Why no record counts', o.notBound.map((r) => BINDING_WORDS[r]).join('; ')]);
  if (o.notPassed.length > 0) facts.push(['Checks not passed', list(o.notPassed)]);
  if (o.refutation !== null) facts.push(['Kind of refutation', o.refutation]);
  const dependent: Block[] =
    conditional === null
      ? []
      : [{ kind: 'facts', rows: [['The decision changes with', conditional.dependsOn], ['Under the assumptions', list([...new Set(conditional.assumptions.map((a) => a.assumptionId))])]] }, { kind: 'items', items: conditional.limitations.map((l) => LIMITATION_WORDS[l]) }];
  return [
    text(LABEL_WORDS[o.exposed.label][subject.kind]),
    ...(o.exposed.provisional ? [text(PROVISIONAL)] : []),
    { kind: 'facts', rows: facts },
    ...dependent,
    ...(o.verification === 'stored-record' && o.notBound.length === 0 ? [text(STORED_RECORD)] : []),
    text(scope.statement),
    { kind: 'items', items: scope.limitations },
    text(NOT_AN_AUTHORIZATION),
    ...(o.content === 'claimed' ? [text(CLAIMED)] : []),
  ];
}

const about = ({ subject: s }: ResultView): Block[] => [
  { kind: 'facts', rows: [['Kind', s.kind], ...s.ids.map((i) => [`Id of the ${i.role}`, i.id] as const), ['Accounts', list(s.accountIds)], ['ARNs', list(s.arns)], ['IAM unique ids', list(s.uniqueIds)]] },
];

function steps(view: ResultView): Block[] {
  return view.transitions.flatMap((t) => [
    {
      kind: 'facts',
      rows: [
        ['Step', t.stepId === null ? String(t.step) : `${String(t.step)} (${t.stepId})`],
        ['Actor', or(t.actor, 'no request was supplied for this step')],
        ['Action', or(t.action)],
        ['Resource', or(t.resource)],
        ...(t.outcome === null ? [] : [['Outcome at this step', t.outcome] as const]),
        ['Effect in the model', or(t.effect, NONE)],
        ['State before', or(t.stateBefore)],
        ['State after', or(t.stateAfter)],
      ],
    } satisfies Block,
    ...(t.preconditions.length === 0 ? [] : [table(['Precondition', 'Kind', 'Status'], t.preconditions.map((c) => [c.id, c.kind, c.status]))]),
  ]);
}

function rules({ rules: r, omitted }: ResultView): Block[] {
  const cited = (id: string, version: string, citations: ResultView['rules']['catalog'][number]['citations']): string[][] => citations.map((c) => [id, version, c.source, c.section, c.url]);
  return [
    table(['Step', 'Policy', 'Class', 'Statement, from 0', 'Sid', 'SHA-256 of the document'], r.decisive.map((d) => [or(d.stepId, '1'), d.policy, d.policyClass, String(d.statement), or(d.sid), or(d.documentSha256)]), NO_RULES),
    ...(omitted.rules === 0 ? [] : [text(RULES_WITHHELD), { kind: 'facts', rows: [['Statements left out', String(omitted.rules)]] } satisfies Block]),
    table(['Rule', 'Version', 'Source', 'Part', 'Address'], [...r.registry.flatMap((e) => cited(e.entryId, e.version, e.citations)), ...r.catalog.flatMap((e) => cited(e.familyId, e.version, e.citations))]),
  ];
}

const assumptions = (view: ResultView): Block[] => [
  table(['Assumption', 'Statement', 'Used for'], view.assumptions.map((a) => [a.assumptionId, or(a.statement, 'an assumption of the model'), [...a.usedFor, ...(a.initialPossession ? [INITIAL_POSSESSION] : [])].join('; ') || NONE])),
];

/** The keys of each status together, in the order in which the statuses first occur. */
const keysByStatus = (keys: ResultView['coverage']['network'][number]['keys']): string => [...new Set(keys.map((k) => k.status))].map((s) => `${s}: ${keys.flatMap((k) => (k.status === s ? [k.key] : [])).join(', ')}`).join('; ');

function missing({ outcome, uncertainty, coverage: c, omitted }: ResultView): Block[] {
  const left: (readonly [string, string])[] = [];
  if (omitted.uncertainty > 0) left.push(['Reasons left out', String(omitted.uncertainty)]);
  if (omitted.evidence > 0) left.push(['Gaps of evidence left out', String(omitted.evidence)]);
  const tally = (t: readonly { readonly value: string; readonly count: number }[]): string => t.map((x) => `${x.value} ${String(x.count)}`).join(', ');
  return [
    table(['Step', 'Reason', 'Code', 'About', 'Found in', 'Effect on the outcome'], uncertainty.map((u) => [or(u.stepId, 'all'), UNCERTAINTY_WORDS[u.class], u.code, or(u.subject, TEXT_WITHHELD), or(u.source, TEXT_WITHHELD), u.bearing === 'blocks' ? 'no conclusion with it' : 'recorded']), NO_GAPS),
    table(['Step', 'Policies', 'Applicable', 'Complete'], c.policySources.map((s) => [or(s.stepId, '1'), s.policyClass, s.applicability, s.completeness])),
    text(NETWORK_KEYS_READ),
    ...(outcome.content === 'claimed' ? [text(CLAIMED)] : []),
    table(['Step', 'Network path declared', 'Under the assumption', 'Network keys'], c.network.map((n) => [or(n.stepId, '1'), or(n.state, 'no request was supplied for this step'), or(n.assumptionId, NONE), keysByStatus(n.keys)])),
    table(['Evidence', 'Acquisition', 'Freshness', 'Completeness'], c.evidence.map((e) => [e.evidenceClass, tally(e.status), tally(e.freshness), tally(e.completeness)])),
    ...(c.missing.length === 0 ? [] : [table(['Gap of evidence', 'Account', 'Region', 'Place', 'Acquisition', 'Completeness'], c.missing.map((m) => [m.evidenceClass, or(m.accountId, NONE), or(m.region, NONE), m.selector, m.status, m.completeness]))]),
    ...(left.length === 0 ? [] : [{ kind: 'facts', rows: left } satisfies Block]),
  ];
}

/** Nothing when no import was named: a report without one says nothing about exposure. */
function exposure({ exposure: e }: ResultView): Section[] {
  if (e === undefined) return [];
  return [
    section('exposure', [
      text(EXPOSURE_NOT_VALIDATED),
      { kind: 'facts', rows: [['Validation', e.validation], ['The source calls itself', `"${e.source.tool}", version "${e.source.toolVersion}"`], ['It calls its method', `"${e.source.method}"`], ['It calls the evidence', `"${e.evidenceId}"`], ['Evidence, SHA-256', e.evidenceSha256], ['Import run', e.runId]] },
      table(['Resource', 'Part of the result', 'In the snapshot', 'What the claims say', 'Exposed', 'Not exposed', 'Undetermined', 'Not current: exposed', 'Not current: not exposed', 'Not current: undetermined'], e.resources.map((r) => [r.arn, yes(r.inResult), r.inSnapshot === null ? NOT_RECORDED : yes(r.inSnapshot), EXPOSURE_WORDS[r.state], ...[r.current, r.notCurrent].flatMap((c) => [c.exposed, c.notExposed, c.undetermined].map(String))]), NO_EXPOSURE),
      { kind: 'facts', rows: [['Resources of the snapshot', String(e.coverage.snapshotResources)], ['With a claim', String(e.coverage.withClaim)], ['Without a claim, so nothing is known', String(e.coverage.withoutClaim)], ...(e.omitted === 0 ? [] : [['Resources left out', String(e.omitted)] as const])] },
    ]),
  ];
}

function configuration({ configuration: c }: ResultView): Block[] {
  return [
    {
      kind: 'facts',
      rows: [
        ['Analysis time', c.analysisAsOf],
        ['Configuration, SHA-256', c.semanticConfigDigest],
        ['Ingest configuration, SHA-256', c.ingestSemanticConfigDigest],
        ['Semantic profile', c.profile.state === 'used' ? `${c.profile.schema} ${c.profile.digest}` : `not used: ${c.profile.reason}`],
        ['Freshness policy', `${c.freshness.policyVersion}: ${String(c.freshness.defaultMaxAgeSeconds)} s, unless listed below`],
        ['Consistency window', `${String(c.consistencyWindowSeconds)} s`],
        ...c.freshness.perClass.map((f) => [`Freshness of ${f.evidenceClass}`, `${String(f.maxAgeSeconds)} s`] as const),
        ...c.budgets.map((b) => [`Bound ${b.name}`, String(b.value)] as const),
      ],
    },
    table(['Setting that differs from its default', 'Value', 'Default'], c.nonDefault.map((n) => [n.name, String(n.value), String(n.default)]), 'No setting differs from its default.'),
    ...(c.domains.length === 0 ? [] : [table(['Step', 'Declared key', 'Assumption', 'May be absent', 'May be empty', 'Number of values', 'SHA-256 of the declaration'], c.domains.map((d) => [or(d.stepId, '1'), d.key, d.assumptionId, yes(d.absent), yes(d.empty), String(d.values), d.sha256]))]),
  ];
}

const provenance = ({ provenance: p }: ResultView): Block[] => [
  {
    kind: 'facts',
    rows: [
      ['Run', p.runId],
      ['Semantic digest of the run', p.runSemanticDigest],
      ['Verification run', or(p.verificationRunId, NONE)],
      ['Ingest run', p.ingestRunId],
      ['Semantic digest of the ingest run', p.ingestRunSemanticDigest],
      ['Build', p.build.product],
      ['Version of the verifier', p.build.verifierVersion],
      ['Trusted modules, SHA-256', p.build.distributionSha256],
      ['Lockfile, SHA-256', p.build.lockfileSha256],
      ['Integrity of the evaluator', p.build.evaluatorIntegrity],
    ],
  },
  table(['Input or output', 'SHA-256'], [...p.inputs, ...p.outputs].map((x) => [x.role, x.sha256])),
  table(['Component', 'Version'], p.versions.map((v) => [v.name, v.value])),
];

const section = (id: SectionId, blocks: readonly Block[]): Section => ({ id, title: TITLES[id], blocks });

/** The whole report. */
export function reportDocument(view: ResultView): ReportDocument {
  return {
    label: view.outcome.exposed.label,
    provisional: view.outcome.exposed.provisional,
    sections: [
      section('conclusion', conclusion(view)),
      section('subject', about(view)),
      section('steps', steps(view)),
      section('rules', rules(view)),
      section('assumptions', assumptions(view)),
      section('missing', missing(view)),
      ...exposure(view),
      section('configuration', configuration(view)),
      section('provenance', provenance(view)),
    ],
  };
}

/** The conclusion with what belongs to one step, or null when there is no such step. */
export function stepDocument(view: ResultView, step: number): ReportDocument | null {
  const found = view.transitions.find((t) => t.step === step);
  if (found === undefined) return null;
  const own = (x: { readonly stepId: string | null }): boolean => x.stepId === found.stepId;
  const one: ResultView = {
    ...view,
    transitions: [found],
    rules: { ...view.rules, decisive: view.rules.decisive.filter(own) },
    coverage: { ...view.coverage, policySources: view.coverage.policySources.filter(own), network: view.coverage.network.filter(own) },
    // What is not known of the whole history bears on every step.
    uncertainty: view.uncertainty.filter((u) => u.stepId === null || own(u)),
  };
  return {
    label: view.outcome.exposed.label,
    provisional: view.outcome.exposed.provisional,
    sections: [section('conclusion', [...conclusion(view), text(ONE_STEP)]), section('steps', steps(one)), section('rules', rules(one)), section('missing', missing(one))],
  };
}

// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Every fixed sentence of a report (M5; MC8a, FR40). They describe the
 * decision of a model and promise nothing about a real system; a test holds
 * them against a list of words that would. `docs/phase-08/m5/REPORT_FORMATS.md`
 * says why.
 */
import type { BindingReason, ConditionalStatement, ResultView, UncertaintyClass, VerificationStatus } from '../domain/index.js';

type Label = ResultView['outcome']['exposed']['label'];
type EngineClaim = ResultView['outcome']['engineLabel'];
type Kind = ResultView['subject']['kind'];

export const TITLES = Object.freeze({
  conclusion: 'What was concluded',
  subject: 'What it is about',
  steps: 'Step by step',
  rules: 'What the conclusion rests on',
  assumptions: 'What is assumed',
  missing: 'What is missing or not known',
  exposure: 'Internet exposure reported by another tool',
  configuration: 'How it was computed',
  provenance: 'Where it comes from',
});
export type SectionId = keyof typeof TITLES;

export const LABEL_WORDS: Readonly<Record<Label, Readonly<Record<Kind, string>>>> = Object.freeze({
  VALIDATED: {
    path: 'In the model the step reaches its goal, with the recorded evidence and under the listed assumptions.',
    request: 'In the model the request is granted in every state its context may be in, with the recorded evidence and under the listed assumptions.',
    history: 'In the model every supplied request is granted at its step, with the recorded evidence and under the listed assumptions.',
    'declared-path': 'In the model the request of every step of the declared path is granted, with the recorded evidence and under the listed assumptions.',
  },
  REJECTED: {
    path: 'The model refutes this candidate: the step is denied with the recorded evidence.',
    request: 'In the model the request is denied in every state its context may be in.',
    history: 'The model refutes this history: a step is denied, or a constraint that its sessions carry is violated.',
    'declared-path': 'The model refutes this candidate: a step is denied, or a constraint that its sessions carry is violated.',
  },
  CONDITIONAL: {
    path: 'The decision of the model depends on the request context.',
    request: 'The decision of the model changes with one key of the request context.',
    history: 'The decision of the model at one step changes with one key of its request context. A history has no statement about that key.',
    'declared-path': 'The decision of the model at one step changes with one key of its request context. A path has no statement about that key.',
  },
  UNKNOWN: {
    path: 'There is no conclusion. This says neither that the step works nor that it does not.',
    request: 'There is no conclusion. This says neither that the request is granted nor that it is denied.',
    history: 'There is no conclusion. This says neither that the steps are granted nor that they are denied.',
    'declared-path': 'There is no conclusion. This says neither that the declared path works nor that it does not.',
  },
  INPUT_ERROR: {
    path: 'The input was refused. This is not a conclusion about the candidate.',
    request: 'The input was refused. This is not a conclusion about the request.',
    history: 'The input was refused. This is not a conclusion about the history.',
    'declared-path': 'The input was refused. This is not a conclusion about the candidate.',
  },
});
export const PROVISIONAL = 'This is provisional: it is the claim of the engine alone.';

export const ENGINE_WORDS: Readonly<Record<EngineClaim, string>> = Object.freeze({
  VALIDATED: 'the step reaches its goal',
  REJECTED: 'the candidate is refuted',
  CONDITIONAL: 'the decision depends on the context',
  UNKNOWN: 'no conclusion',
  INPUT_ERROR: 'the input was refused',
  'allowed-in-every-region': 'the request is granted in every state of its context',
  'denied-in-every-region': 'the request is denied in every state of its context',
  'depends-on-context': 'the decision depends on the context',
  unknown: 'no conclusion',
  'allowed-at-every-position': 'every request is granted at its step',
  'denied-at-a-position': 'a request is denied at its step',
  'constraint-violated': 'a constraint carried by a session is violated',
});

export const STATUS_WORDS: Readonly<Record<VerificationStatus, string>> = Object.freeze({
  VERIFIED: 'verified by the independent verifier, relative to its trusted base',
  FAILED: 'the independent verifier did not confirm the claim, so no conclusion is shown',
  INCONCLUSIVE: 'the independent verifier could neither confirm nor refute the claim',
  PENDING: 'no record of the independent verifier counts for this result',
});
export const STORED_RECORD = 'The status is read from a stored record, which this build accepts for exactly this result. Nothing was checked again for this report. A stored record shows integrity, not who wrote it.';
export const CLAIMED = 'What follows is what the run says of itself. The independent verifier did not confirm it.';

export const BINDING_WORDS: Readonly<Record<BindingReason, string>> = Object.freeze({
  'no-record': 'no verification record was named, or the named run has none',
  'other-result': 'the record is about another run or result',
  'other-certificate': 'the record is about another certificate',
  'other-snapshot': 'the record is about other evidence',
  'other-specification': 'the record is about another specification or candidate',
  'other-configuration': 'the record was made under another configuration',
  'other-profile': 'the record was made under another semantic profile',
  'other-components': 'the record was made by other component versions',
  'other-build': 'the record or the result was made by another build',
  'malformed-record': 'the record does not follow from its own checks',
  'unsupported-version': 'the record has a version this build does not read',
});

export const UNCERTAINTY_WORDS: Readonly<Record<UncertaintyClass, string>> = Object.freeze({
  'constraint-failure': 'a constraint that persists in the history is violated',
  'incomplete-evidence': 'evidence is missing, stale or not complete',
  'unsupported-semantics': 'outside what is modelled',
  'contradictory-observations': 'pieces of evidence, or evidence and a declaration, exclude each other',
  'unverifiable-state-change': 'the state after a step is not established',
  'context-gap': 'values of the request context are not known',
  'budget-exhausted': 'a declared bound was reached, and something was not looked at',
  'evaluator-failure': 'the evaluator gave no usable answer',
  'verification-failure': 'the independent verifier did not confirm this',
  'input-mismatch': 'the supplied input is missing, malformed or about something else',
  unclassified: 'a reason this version cannot classify',
});
export const TEXT_WITHHELD = 'text left out: it may repeat a value';

export const LIMITATION_WORDS: Readonly<Record<ConditionalStatement['limitations'][number], string>> = Object.freeze({
  'model-only': 'It is the decision of the model over the recorded evidence.',
  'supplied-request-only': 'It is about the supplied request and no other one.',
  'no-state-given': 'It does not say which values of the key give which decision.',
  'reachability-not-established': 'It does not say that the environment can take those values.',
  'success-not-established': 'A granted request may still fail, or not be made.',
});

export const EXPOSURE_NOT_VALIDATED = 'STRATOVIGIL did not validate this. It repeats what the named source reported, tested no connection, and the outcome does not depend on it.';
export const EXPOSURE_WORDS: Readonly<Record<NonNullable<ResultView['exposure']>['resources'][number]['state'], string>> = Object.freeze({
  'reported-exposed': 'the source reports it as exposed',
  'reported-not-exposed': 'the source reports it as not exposed',
  conflicting: 'the source makes claims that exclude each other',
  unknown: 'the claims do not determine it',
  'not-supplied': 'the source says nothing about it',
});
export const NO_EXPOSURE = 'The source makes no claim, and the result names no resource it could be about.';

export const NOT_AN_AUTHORIZATION = 'This is not an authorization, and it is no evidence that anything was or can be done in a real account.';
export const NETWORK_KEYS_READ = 'The network path of a request is what its input declares, or follows from the evidence about the subnet that it declares, and no connection was made. The keys are all unknown without a verification that counts. A key is not-referenced only when all the policies that may apply were read and none compares it.';
export const NO_GAPS = 'No reason is recorded. The limits above still hold.';
export const RULES_WITHHELD = 'The decision depends on the context, or the list was at its bound. The number of statements left out is given, and not which they are.';
export const NO_RULES = 'No deciding statement is listed.';
export const NONE = 'none';
export const NOT_RECORDED = 'not recorded';
export const INITIAL_POSSESSION = 'possession of the initial session is assumed, not shown';
export const ONE_STEP = 'Only one step is shown.';

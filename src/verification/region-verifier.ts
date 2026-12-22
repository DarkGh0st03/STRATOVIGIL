// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of condition region proofs (M4c; MC4, MC5).
 *
 * A proof lists, for every key a condition tests, the regions of its
 * possible states. The verifier reads the policies again
 * (`condition-reading.ts`), takes the possible states from its own caller,
 * never from the proof, computes the truth vectors some possible state has
 * (`condition-truth.ts`) and requires the proof to list exactly those.
 * Regions that are each valid are not a partition: completeness is shown
 * over all the possible states.
 *
 * - FAILED: a digest, the profile, a key, its states, its tests or a region
 *   is not the rebuilt one; a region is missing, repeated or of no possible
 *   state; a witness is not in its region; a construct that cannot be read
 *   is not declared in `unread`.
 * - INCONCLUSIVE: the proof splits a key the verifier cannot decide.
 * - VERIFIED: otherwise. What the proof declares unread or unsplit stays so:
 *   VERIFIED says that the listed regions are right and nothing is hidden,
 *   not that every condition was read.
 *
 * Imports no engine code. Pure. See
 * docs/phase-08/m4c/INDEPENDENT_PARTITION_MODEL.md.
 */
import { CONDITION_REGION_PROOF_LIMITS, ConditionRegionProof, type ConditionKeyProof, type ConditionPointer, type ConditionRegion, type HistoryVerificationStatus, type KeyState, type PossibleStates } from '../domain/index.js';
import { canonicalDigest, decodeJson, type JsonLimits } from '../foundation/index.js';
import { readConditions, readPoint, type ConditionReading, type ConditionTest, type UnreadCondition } from './condition-reading.js';
import { absentHolds, presentVectors, setHolds, setVectors, valueHolds, vectorOf, type Undecided, type Vector } from './condition-truth.js';

export const REGION_VERIFIER_VERSION = '0.1.0';

export interface RegionCheck {
  readonly id: string;
  readonly status: 'pass' | 'fail' | 'inconclusive';
  readonly detail: string;
}

/** A key whose regions the verifier rebuilt and found as the proof lists them. */
export interface VerifiedKey {
  readonly key: string;
  readonly states: PossibleStates;
  readonly tests: readonly ConditionTest[];
  readonly regions: readonly ConditionRegion[];
}

export interface RegionVerification {
  readonly status: HistoryVerificationStatus;
  readonly verifierVersion: typeof REGION_VERIFIER_VERSION;
  readonly checks: readonly RegionCheck[];
  /** Only with status VERIFIED. */
  readonly keys: readonly VerifiedKey[];
  /** Keys declared unsplit, and conditions declared or found unread: what stays unknown. Only with status VERIFIED. */
  readonly unsplit: readonly string[];
  readonly unread: readonly UnreadCondition[];
}

export interface RegionVerificationInput {
  readonly proof: unknown;
  /** The parsed policies, in order. */
  readonly policies: readonly unknown[];
  /** The digest of the semantic profile the verification is for. */
  readonly profileDigest: string;
  /** The possible states of each key, by folded key, as the verifier's caller established them; a key it does not hold is unknown. */
  readonly states: ReadonlyMap<string, PossibleStates>;
}

/** What is possible for a key nothing is known of: anything, absence included. */
export const UNKNOWN_KEY: PossibleStates = Object.freeze({ valued: 'single', classification: 'U', absent: true, empty: false, values: 'any' });

const bySort = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const uniqueSorted = (xs: readonly string[]): string[] => [...new Set(xs)].sort(bySort);

function sameStates(a: PossibleStates, b: PossibleStates): boolean {
  const values = (s: PossibleStates): string => (s.values === 'any' ? 'any' : JSON.stringify(uniqueSorted(s.values)));
  return a.valued === b.valued && a.classification === b.classification && a.absent === b.absent && a.empty === b.empty && values(a) === values(b);
}

type Expected = { readonly ok: true; readonly regions: ReadonlySet<string> } | { readonly ok: false; readonly why: Undecided };
const regionName = (presence: ConditionRegion['presence'], vector: Vector): string => `${presence}:${vector}`;

/** The regions of a key: every presence and truth vector some possible state has. */
export function expectedRegions(tests: readonly ConditionTest[], states: PossibleStates): Expected {
  const multi = states.valued === 'multi';
  if (tests.some((t) => t.type !== 'presence' && (t.quantifier !== null) !== multi)) return { ok: false, why: 'valuedness' };
  if (multi && states.empty && tests.some((t) => t.type === 'presence')) return { ok: false, why: 'empty-set-presence' };
  const regions = new Set<string>();
  if (states.absent) regions.add(regionName('absent', vectorOf(tests.map(absentHolds)) ?? ''));
  if (multi && states.empty) regions.add(regionName('empty', vectorOf(tests.map((t) => setHolds(t, []))) ?? ''));
  if (multi && states.classification === 'D') {
    // A known set is one state, not every set of its values.
    if (states.values !== 'any' && states.values.length > 0) {
      const found = presentVectors(tests, states.values);
      if (!found.ok) return found;
      const known = states.values;
      regions.add(regionName('present', vectorOf(tests.map((t) => setHolds(t, known))) ?? ''));
    }
    return { ok: true, regions };
  }
  const found = multi ? setVectors(tests, states.values) : presentVectors(tests, states.values);
  if (!found.ok) return found;
  for (const v of found.vectors) regions.add(regionName('present', v));
  return { ok: true, regions };
}

/** The region a witness is in, or null when it is not a possible state or is not decided. */
function regionOfState(tests: readonly ConditionTest[], states: PossibleStates, state: KeyState): string | null {
  // One number, instant or address may be written in several ways: the state is the point, not its text.
  const ordered = tests.find((t) => t.type !== 'text' && t.type !== 'presence')?.type;
  const pointName = (v: string): string | null => {
    const p = ordered === undefined ? null : readPoint(ordered, v);
    return p === null ? null : `${p.line}:${String(p.at)}`;
  };
  const allowed = (v: string): boolean => {
    if (states.values === 'any' || states.values.includes(v)) return true;
    const point = pointName(v);
    return point !== null && states.values.some((x) => pointName(x) === point);
  };
  switch (state.kind) {
    case 'absent':
      return states.absent ? regionName('absent', vectorOf(tests.map(absentHolds)) ?? '') : null;
    case 'value': {
      if (states.valued !== 'single' || !allowed(state.value)) return null;
      const vector = vectorOf(tests.map((t) => valueHolds(t, state.value)));
      return vector === null ? null : regionName('present', vector);
    }
    case 'set': {
      if (states.valued !== 'multi' || !state.values.every(allowed)) return null;
      if (state.values.length === 0 && !states.empty) return null;
      if (states.classification === 'D' && states.values !== 'any') {
        const names = (xs: readonly string[]): string => JSON.stringify(uniqueSorted(xs.map((x) => pointName(x) ?? x)));
        if (names(state.values) !== names(states.values)) return null;
      }
      const vector = vectorOf(tests.map((t) => setHolds(t, state.values)));
      return vector === null ? null : regionName(state.values.length === 0 ? 'empty' : 'present', vector);
    }
  }
}

export const covers = (declared: ConditionPointer, at: { readonly policy: number; readonly pointer: string }): boolean => declared.policy === at.policy && (declared.pointer === at.pointer || declared.pointer === '' || at.pointer.startsWith(`${declared.pointer}/`));
const pointerText = (p: { readonly policy: number; readonly pointer: string }): string => `${String(p.policy)}:${p.pointer}`;

function verdict(checks: RegionCheck[], keys: VerifiedKey[] = [], unsplit: string[] = [], unread: UnreadCondition[] = []): RegionVerification {
  const status: HistoryVerificationStatus = checks.some((c) => c.status === 'fail') ? 'FAILED' : checks.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
  const good = status === 'VERIFIED';
  return Object.freeze({ status, verifierVersion: REGION_VERIFIER_VERSION, checks: Object.freeze(checks.map((c) => Object.freeze(c))), keys: Object.freeze(good ? keys : []), unsplit: Object.freeze(good ? unsplit : []), unread: Object.freeze(good ? unread : []) });
}

/** What is wrong with the regions a proof lists for a key; null when they are the rebuilt ones. */
function regionProblem(p: Extract<ConditionKeyProof, { status: 'split' }>, tests: readonly ConditionTest[], states: PossibleStates, expected: ReadonlySet<string>): string | null {
  const listed = new Set<string>();
  for (const [i, r] of p.regions.entries()) {
    if (r.truths.length !== tests.length) return `region ${String(i)} does not give one truth value for each condition`;
    const name = regionName(r.presence, vectorOf(r.truths) ?? '');
    if (listed.has(name)) return `region ${String(i)} is listed twice`;
    if (!expected.has(name)) return `region ${String(i)} holds no possible state`;
    if (regionOfState(tests, states, r.witness) !== name) return `the witness of region ${String(i)} is not in it`;
    listed.add(name);
  }
  return listed.size === expected.size ? null : `${String(expected.size - listed.size)} regions of possible states are not listed`;
}

/** Verifies a proof against the policies, the profile and the possible states of the keys. */
export function verifyConditionRegions(input: RegionVerificationInput): RegionVerification {
  const checks: RegionCheck[] = [];
  const add = (id: string, status: RegionCheck['status'], detail: string): void => {
    checks.push({ id, status, detail: detail.slice(0, 512) });
  };
  const parsed = ConditionRegionProof.safeParse(input.proof);
  if (!parsed.success) {
    add('proof:structure', 'fail', 'the proof does not parse under its contract');
    return verdict(checks);
  }
  const proof = parsed.data;
  add('proof:structure', 'pass', 'the proof parses under its contract');
  add('binding:profile', proof.profile.digest === input.profileDigest ? 'pass' : 'fail', 'the proof is of the semantic profile of the verification');
  const digest = canonicalDigest(input.policies);
  add('binding:policies', digest.ok && digest.value === proof.policiesDigest ? 'pass' : 'fail', 'the digest of the policies is recomputed from the supplied ones');
  if (checks.some((c) => c.status === 'fail')) return verdict(checks);

  // What is read, and what is declared unread.
  const reading: ConditionReading = readConditions(input.policies);
  const everything = [...reading.tests, ...reading.unread];
  const idle = proof.unread.find((d) => !everything.some((c) => covers(d, c)));
  add('unread:named', idle === undefined ? 'pass' : 'fail', idle === undefined ? 'every declared unread construct is one of the policies' : `${pointerText(idle)} is no condition of the policies`);
  const hidden = reading.unread.find((u) => !proof.unread.some((d) => covers(d, u)));
  add('unread:declared', hidden === undefined ? 'pass' : 'fail', hidden === undefined ? 'every construct that cannot be read is declared' : `${pointerText(hidden)} cannot be read (${hidden.why}) and is not declared`);
  const tests = reading.tests.filter((t) => !proof.unread.some((d) => covers(d, t)));

  // The keys, exactly those tested.
  const byKey = new Map<string, ConditionTest[]>();
  for (const t of tests) byKey.set(t.key, [...(byKey.get(t.key) ?? []), t]);
  const wanted = [...byKey.keys()].sort(bySort);
  const named = proof.keys.map((k) => k.key);
  const sameKeys = wanted.length === named.length && wanted.every((k, i) => k === named[i]);
  add('keys', sameKeys ? 'pass' : 'fail', sameKeys ? 'the proof has one entry for each tested key, in order' : 'the keys of the proof are not the tested ones');
  if (!sameKeys) return verdict(checks);

  const verified: VerifiedKey[] = [];
  const unsplit: string[] = [];
  for (const [i, k] of proof.keys.entries()) {
    const own = byKey.get(k.key) ?? [];
    const states = input.states.get(k.key) ?? UNKNOWN_KEY;
    const at = `key:${String(i)}`;
    const same = own.length === k.atoms.length && own.every((t, j) => pointerText(t) === pointerText(k.atoms[j] ?? { policy: -1, pointer: '' }));
    if (!same) {
      add(`${at}:conditions`, 'fail', `${k.key}: the conditions are not those of the policies`);
      continue;
    }
    if (!sameStates(states, k.states)) {
      add(`${at}:states`, 'fail', `${k.key}: the possible states are not those established for the verification`);
      continue;
    }
    if (k.status === 'unsplit') {
      unsplit.push(k.key);
      add(`${at}:regions`, 'pass', `${k.key}: declared unsplit (${k.reason})`);
      continue;
    }
    const expected = expectedRegions(own, states);
    if (!expected.ok) {
      add(`${at}:regions`, 'inconclusive', `${k.key}: the regions cannot be rebuilt (${expected.why})`);
      continue;
    }
    const problem = regionProblem(k, own, states, expected.regions);
    if (problem === null) verified.push({ key: k.key, states, tests: own, regions: k.regions });
    add(`${at}:regions`, problem === null ? 'pass' : 'fail', `${k.key}: ${problem ?? `the ${String(k.regions.length)} regions are those of the possible states`}`);
  }
  const declared = tests.length === reading.tests.length ? [] : reading.tests.filter((t) => !tests.includes(t)).map((t): UnreadCondition => ({ policy: t.policy, statement: t.statement, pointer: t.pointer, key: t.key, why: 'declared unread by the proof' }));
  return verdict(checks, verified, unsplit, [...reading.unread, ...declared]);
}

const L = CONDITION_REGION_PROOF_LIMITS;
const PROOF_JSON: JsonLimits = { maxBytes: L.maxSerializedBytes, maxDepth: 12, maxStringLength: L.maxTextLength, maxMembers: 16, maxElements: L.maxUnread, maxNodes: 2_000_000, maxNumberLength: 16 };

/** Reads a serialized proof under the bounds of its contract and verifies it. */
export function verifyConditionRegionsBytes(proof: Uint8Array, input: Omit<RegionVerificationInput, 'proof'>): RegionVerification {
  const d = decodeJson(proof, PROOF_JSON);
  if (!d.ok) return verdict([{ id: 'proof:read', status: d.error.category === 'out-of-bound' ? 'inconclusive' : 'fail', detail: `the proof cannot be read: ${d.error.message}`.slice(0, 512) }]);
  return verifyConditionRegions({ ...input, proof: d.value });
}

// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the principals of a declared path need, observation by observation
 * (M7b, MC7). Synthetic evidence. In a world where everything was looked at,
 * nothing is missing; without any one observation, something is.
 */
import { describe, expect, it } from 'vitest';
import { LIST_INCOMPLETE, NOT_OBSERVED, decideEvidence, neededEvidence, observedEvidence, relevantEvidence } from '../../src/benchmark/index.js';
import { EVIDENCE_PROFILE_SCHEMA, EvidenceGap, EvidenceProfile, PathSpec, type CandidatePath, type GroupEvidence, type Snapshot } from '../../src/domain/index.js';
import { snapshotOf } from '../evidence/helpers.js';
import { CONFIG, STALE, review, type World as GroupsWorld } from '../evidence/group-world.js';
import { MEMBER, MGMT, OU_ID, ROOT_ID, buildWorld, standardAttachments, standardOrg, standardOrgPolicies, type OrgSpec, type World } from '../validation/world.js';
import { BOB, BOB_ID, groupWorld } from '../verification/group-request-world.js';
import { TARGET, allow, doc, trusts } from '../verification/request-world.js';
import { chain, sessionIn } from './path-world.js';

const APP = `arn:aws:iam::${MEMBER}:role/app`;
const OTHER = `arn:aws:iam::${MEMBER}:role/other`;
const [ATTACHED, BOUNDARY, UNUSED] = ['attached', 'boundary', 'unused'].map((n) => `arn:aws:iam::${MEMBER}:policy/${n}`) as [string, string, string];
const ANY = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] };
const PATH = PathSpec.parse(chain(BOB, [{ id: 's1', from: BOB, to: TARGET }, { id: 's2', from: TARGET, to: APP, session: sessionIn(TARGET, 's1') }])).candidate;

/** A user, two roles of the path and one beside it, in a unit of an organization. */
const whole = (org: Partial<OrgSpec> = {}): World =>
  buildWorld({
    accounts: [{ id: MEMBER, membership: 'member', parent: OU_ID }],
    org: standardOrg({ ous: [{ id: OU_ID, parent: ROOT_ID }], ...org }),
    orgPolicies: standardOrgPolicies(),
    attachments: standardAttachments([OU_ID, MEMBER]),
    managedPolicies: [ATTACHED, BOUNDARY, UNUSED].map((arn) => ({ arn, doc: ANY })),
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, managed: [ATTACHED], boundary: BOUNDARY },
      { arn: TARGET, type: 'role', uniqueId: 'AROATARGETTARGETTAR1', trust: doc(trusts()), inline: { ask: doc(allow()) }, boundary: null },
      { arn: APP, type: 'role', uniqueId: 'AROAAPPAPPAPPAPPAPP1', trust: doc(trusts()), boundary: null },
      { arn: OTHER, type: 'role', uniqueId: 'AROAOTHEROTHEROTHER1', trust: doc(trusts()), boundary: null },
    ],
  });
type Observation = World['observations'][number];
const subjectOf = (o: Observation): string => JSON.stringify(o['subject']);
const without = (w: World, drop: (subject: string) => boolean): Snapshot => snapshotOf(w.observations.filter((o) => !drop(subjectOf(o))), w.files, w.config);
const seen = (s: Snapshot, groups: GroupEvidence | null = null, path: Pick<CandidatePath, 'transitions'> = PATH): string[] => neededEvidence([path], s, groups).map((g) => `${g.kind} ${g.code} ${g.subject}`);
const once = (l: readonly string[]): string[] => [...new Set(l)].sort();
const absent = (kind: string, subject: string): string => `snapshot:${kind} ${NOT_OBSERVED} ${subject}`;
/** Every class of the bound that a scenario without group evidence and without a session cannot have. */
const profile = (observed: readonly string[], deliberate: readonly EvidenceGap[] = []): EvidenceProfile =>
  EvidenceProfile.parse({
    schema: EVIDENCE_PROFILE_SCHEMA,
    scenarioId: 'dummy',
    acquisition: relevantEvidence(PATH).map((kind) => ({ kind, state: observed.includes(kind) ? 'observed' : 'not-observed' })),
    deliberate: deliberate.map((g) => ({ ...g, purpose: 'omission', reasonCode: 'on-purpose' })),
  });

describe('what the principals of a path need', () => {
  it('is all there when everything was looked at', () => {
    const { snapshot } = whole();
    const evidence = observedEvidence(snapshot, null, [PATH]);
    expect([seen(snapshot), evidence.gaps]).toEqual([[], []]);
    // An attachment is seen through its listing.
    for (const c of ['identity-managed-attachment', 'scp-attachment', 'rcp-attachment']) expect(evidence.observed).toContain(`snapshot:${c}`);
    expect(decideEvidence(profile(evidence.observed), relevantEvidence(PATH), evidence)).toMatchObject({ evaluable: true, reasons: [] });
  });

  it('shows the lack of any single observation, under the profile that the whole evidence has', () => {
    const w = whole();
    const frozen = profile(observedEvidence(w.snapshot, null, [PATH]).observed);
    const silent = w.observations.filter((o) => decideEvidence(frozen, relevantEvidence(PATH), observedEvidence(without(w, (s) => s === subjectOf(o)), null, [PATH])).evaluable).map(subjectOf);
    expect(silent.length).toBeGreaterThan(0);
    // Only what nobody of the path has: another role, and a policy that is attached to nobody.
    expect(silent.filter((s) => !s.includes(OTHER) && !s.includes(UNUSED))).toEqual([]);
  });

  it('names what is missing, by its subject', () => {
    const w = whole();
    const cases: readonly (readonly [(s: string) => boolean, readonly string[]])[] = [
      [(s) => s.startsWith('{"kind":"principal"') && s.includes(APP), [absent('principal', APP)]],
      [(s) => s.includes('slot-listing') && s.includes(TARGET), [absent('slot-listing', `${TARGET} identity-inline`), absent('slot-listing', `${TARGET} identity-managed-attachment`)]],
      [(s) => s.includes('permissions-boundary') && s.includes(TARGET), [absent('permissions-boundary', TARGET)]],
      [(s) => s.includes('trust-policy') && s.includes(APP), [absent('trust-policy', APP)]],
      [(s) => s.includes('managed-policy') && s.includes(ATTACHED), [absent('managed-policy', ATTACHED)]],
      [(s) => s.includes('managed-policy') && s.includes(BOUNDARY), [absent('managed-policy', BOUNDARY)]],
      [(s) => s.includes('account-membership'), [absent('account-membership', MEMBER)]],
      [(s) => s.startsWith('{"kind":"account"'), [absent('account', MEMBER)]],
      [(s) => s.startsWith('{"kind":"organizational-unit"'), [absent('organizational-unit', OU_ID)]],
      [(s) => s.includes('slot-listing') && s.includes('scp-attachment') && s.includes(ROOT_ID), [absent('slot-listing', `${ROOT_ID} scp-attachment`)]],
      [(s) => s.includes('slot-listing') && s.includes('rcp-attachment') && s.includes(OU_ID), [absent('slot-listing', `${OU_ID} rcp-attachment`)]],
      [(s) => s.includes('p-FullAWSAccess'), [absent('org-policy', 'p-FullAWSAccess')]],
    ];
    for (const [drop, expected] of cases) expect(once(seen(without(w, drop)))).toEqual(once(expected));
  });

  it('is a gap that the author can declare, and only as it is', () => {
    const w = whole();
    const { observed } = observedEvidence(w.snapshot, null, [PATH]);
    const evidence = observedEvidence(without(w, (s) => s.includes('trust-policy') && s.includes(APP)), null, [PATH]);
    const gap: EvidenceGap = { kind: 'snapshot:trust-policy', code: NOT_OBSERVED, subject: APP };
    expect(evidence.gaps).toEqual([gap]);
    expect(EvidenceGap.safeParse(gap).success).toBe(true);
    const decided = (p: EvidenceProfile): string[] => decideEvidence(p, relevantEvidence(PATH), evidence).reasons.map((r) => `${r.code} ${r.gap?.subject ?? ''}`);
    expect(decided(profile(observed))).toEqual([`unexpected-gap ${APP}`]);
    expect(decided(profile(observed, [gap]))).toEqual([]);
    expect(decided(profile(observed, [{ ...gap, subject: TARGET }]))).toEqual([`unexpected-gap ${APP}`, `omission-not-applied ${TARGET}`]);
  });

  it('needs a policy with its document, and an observation in the scope', () => {
    const w = whole();
    const bare = snapshotOf(w.observations.map((o) => (subjectOf(o).includes('managed-policy') && subjectOf(o).includes(`"${ATTACHED}"`) && o['content'] !== null && !subjectOf(o).includes('slot') ? { ...o, content: { ...(o['content'] as object), documentFile: null } } : o)), w.files, w.config);
    expect(seen(bare)).toEqual([absent('managed-policy', ATTACHED)]);
    const out = { ...w.snapshot, observations: w.snapshot.observations.map((o) => (o.evidenceClass === 'trust-policy' && o.subjectKey.includes(APP) ? { ...o, scope: { state: 'out-of-scope' as const, reasons: ['x'] } } : o)) };
    expect(seen(out)).toEqual([absent('trust-policy', APP)]);
  });

  it('asks for the trust policy of who is assumed, and not of who asks', () => {
    const w = whole();
    const path = PathSpec.parse(chain(TARGET, [{ id: 's1', from: TARGET, to: APP }])).candidate;
    const s = without(w, (x) => x.includes('trust-policy') && x.includes(TARGET));
    expect(seen(s, null, path)).toEqual([]);
    expect(seen(s)).toEqual([absent('trust-policy', TARGET)]);
  });

  it('needs nothing of an organization that has no part in it', () => {
    const attachment = (s: string): boolean => /[sr]cp-attachment/.test(s);
    const scpOnly = whole({ rcp: 'disabled' });
    expect(seen(without(scpOnly, (s) => s.includes('rcp-attachment')))).toEqual([]);
    expect(once(seen(without(scpOnly, attachment)))).toEqual(once([MEMBER, OU_ID, ROOT_ID].map((l) => absent('slot-listing', `${l} scp-attachment`))));
    // Whether the type is on is not known: it may be.
    expect(seen(without(whole({ rcp: 'unknown' }), attachment)).some((g) => g.includes('rcp-attachment'))).toBe(true);
    expect(MGMT).not.toBe(MEMBER);
    expect(seen(without(whole({ management: MEMBER }), attachment))).toEqual([]);
    const alone = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], principals: [{ arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }, { arn: APP, type: 'role', trust: doc(trusts()), boundary: null }] });
    expect(seen(alone.snapshot, null, PathSpec.parse(chain(TARGET, [{ id: 's1', from: TARGET, to: APP }])).candidate)).toEqual([]);
  });

  it('is as large as the largest of two values that contradict each other', () => {
    const attachment = (s: string): boolean => /[sr]cp-attachment/.test(s);
    // The second value of a predicate, beside the one that the world gives.
    const also = (s: Snapshot, predicate: string, value: Snapshot['assertions'][number]['value']): Snapshot => {
      const first = s.assertions.find((a) => a.predicate === predicate);
      if (first === undefined) throw new Error(`no assertion of ${predicate}`);
      return { ...s, assertions: [...s.assertions, { ...first, value }] };
    };
    const managed = without(whole({ management: MEMBER }), attachment);
    expect(seen(also(managed, 'org.managementAccountId', { state: 'present', value: MGMT })).some((g) => g.includes('scp-attachment'))).toBe(true);
    const off = without(whole({ rcp: 'disabled' }), attachment);
    const enabled = whole().snapshot.assertions.find((a) => a.predicate === 'org.policyType.RESOURCE_CONTROL_POLICY');
    if (enabled === undefined) throw new Error('no policy type in the world');
    expect(seen(off).some((g) => g.includes('rcp-attachment'))).toBe(false);
    expect(seen(also(off, enabled.predicate, enabled.value)).some((g) => g.includes('rcp-attachment'))).toBe(true);
  });

  it('does not repeat a policy whose observation failed, which is a gap of the normalizer', () => {
    const { snapshot } = whole();
    const denied = { ...snapshot, observations: snapshot.observations.map((o) => (o.evidenceClass === 'managed-policy' && o.subjectKey.includes(`"${ATTACHED}"`) ? { ...o, status: 'access-denied' as const, documents: [] } : o)) };
    expect(denied.observations).not.toEqual(snapshot.observations);
    expect(seen(denied)).toEqual([]);
  });

  it('ends on units that are each above the other', () => {
    const [a, b] = [OU_ID, 'ou-root-bbbbbbbb'];
    const w = whole({ ous: [{ id: a, parent: b }, { id: b, parent: a }] });
    expect(once(seen(w.snapshot))).toEqual(once([absent('slot-listing', `${b} scp-attachment`), absent('slot-listing', `${b} rcp-attachment`)]));
  });

  it('keeps the unknown content of a slot that is not an attachment, and an attachment that does not apply now', () => {
    const w = whole();
    const inline = observedEvidence(without(w, (s) => s.includes('"name":"ask"')), null, [PATH]);
    expect(inline.gaps.map((g) => [g.kind, g.code])).toEqual([['snapshot:identity-inline', 'slot-unknown']]);
    const gone = observedEvidence(without(w, (s) => s.startsWith('{"kind":"principal"') && s.includes(BOB)), null, [PATH]);
    expect(gone.gaps.some((g) => g.kind === 'snapshot:identity-managed-attachment' && g.code === 'slot-unknown')).toBe(true);
    const failed = { ...w.snapshot, observations: w.snapshot.observations.map((o) => (o.evidenceClass === 'slot-listing' && o.subjectKey.includes('scp-attachment') ? { ...o, status: 'access-denied' as const } : o)) };
    expect(observedEvidence(failed, null, [PATH]).observed).not.toContain('snapshot:scp-attachment');
  });
});

describe('what a user of a path needs of its groups', () => {
  const { snapshot } = whole();
  const of = (drop: (o: GroupsWorld['observations'][number]) => boolean, c: Parameters<typeof groupWorld>[0] = { ops: { ask: doc(allow()) } }): GroupEvidence => {
    const w = groupWorld(c);
    w.observations.splice(0, w.observations.length, ...w.observations.filter((o) => !drop(o)));
    return review(w, CONFIG).evidence;
  };
  const text = (o: object): string => JSON.stringify((o as { readonly subject: unknown }).subject);
  const OPS = `arn:aws:iam::${MEMBER}:group/ops`;
  const BOTH = once(['group-inline-listing', 'group-managed-listing'].map((k) => `groups:${k} ${NOT_OBSERVED} ${OPS}`));

  it('is the complete list of them, and both lists of the policies of each', () => {
    expect(seen(snapshot, of(() => false))).toEqual([]);
    expect(seen(snapshot, of((o) => text(o).includes('user-groups')))).toEqual([`groups:user-groups ${NOT_OBSERVED} ${BOB}`]);
    const about = (o: object): boolean => text(o).includes(`"${OPS}"`);
    expect(once(seen(snapshot, of(about)))).toEqual(BOTH);
    expect(seen(snapshot, of(() => false, { ops: { ask: doc(allow()) }, groupsTruncated: true })).map((g) => g.split(' ').slice(0, 2).join(' '))).toEqual([`groups:user-groups ${LIST_INCOMPLETE}`]);
    // An old list, or one that was denied, is no list either.
    const old = of(() => false, { ops: {}, groupsAt: STALE });
    expect(seen(snapshot, old).map((g) => g.split(' ').slice(0, 2).join(' '))).toEqual([`groups:user-groups ${LIST_INCOMPLETE}`]);
  });

  it('follows a membership that only the group shows', () => {
    const evidence = of((o) => text(o).includes('user-groups') || (text(o).includes(`"${OPS}"`) && !text(o).includes('group-members')));
    expect(once(seen(snapshot, evidence))).toEqual(once([`groups:user-groups ${NOT_OBSERVED} ${BOB}`, ...BOTH]));
  });

  it('shows the lack of any single observation about the groups it is in', () => {
    const c = { ops: { ask: doc(allow()) }, managed: ANY };
    const gapsOf = (groups: GroupEvidence): readonly EvidenceGap[] => observedEvidence(snapshot, groups, [PATH]).gaps;
    expect(gapsOf(of(() => false, c))).toEqual([]);
    const silent = groupWorld(c).observations.map(text).filter((s) => gapsOf(of((o) => text(o) === s, c)).length === 0);
    expect(silent).toEqual([]);
  });

  it('is not asked of a role', () => {
    const path = PathSpec.parse(chain(TARGET, [{ id: 's1', from: TARGET, to: APP }])).candidate;
    expect(seen(snapshot, of(() => true), path)).toEqual([]);
  });
});

// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The state of one position of a supplied history, as a snapshot (M4c).
 *
 * The write sets of an overlay are applied again, in their order, to the
 * slots and listings of the base snapshot; the session of the caller is
 * added when a step opened it. The result is hypothetical and never evidence.
 * What cannot be placed exactly (an owner, a slot key or a value that the
 * snapshot and the supplied operations do not name) gives no state at all.
 * A written document is used only when its M1 content digest is the written
 * value; otherwise the content of the slot is unknown. No write makes a
 * listing complete. Pure.
 */
import { SlotClass, projectedSession, projectedSlot, type M1OverlayAdapterOutput, type PolicySlot, type SlotDocument, type SlotKey, type Snapshot, type StateOverlay } from '../domain/index.js';
import { encodeM1SlotKey, encodeM1Subject, m1ContentValue } from '../evidence/index.js';
import { canonicalize } from '../foundation/index.js';

export interface PositionCaller {
  readonly identityId: string;
  /** The session it acts in, with the step that opened it; null for long-term credentials. */
  readonly session: { readonly stepId: string; readonly sessionName: string } | null;
}
export interface PositionStateInput {
  readonly snapshot: Snapshot;
  readonly m1: M1OverlayAdapterOutput;
  readonly overlay: StateOverlay;
  /** The slot keys the supplied operations name. */
  readonly keys: readonly SlotKey[];
  readonly documents: readonly SlotDocument[];
  readonly caller: PositionCaller;
}
export type PositionState = { readonly ok: true; readonly snapshot: Snapshot; readonly callerArn: string } | { readonly ok: false; readonly reason: string };

const no = (reason: string): PositionState => ({ ok: false, reason });
const keyText = (key: SlotKey): string => {
  const c = canonicalize(key);
  return c.ok ? c.value : '';
};
const nameOf = (key: SlotKey): string => {
  const k = encodeM1SlotKey(key);
  return k.by === 'singleton' ? '' : k.name;
};

/** What a put leaves in a slot: its status and content, or null when the value is not one of the class. */
function written(slotClass: PolicySlot['slotClass'], key: SlotKey, value: unknown, documents: readonly SlotDocument[]): { readonly status: 'present' | 'present-content-unknown'; readonly content: SlotDocument } | null {
  if (typeof value !== 'string') return null;
  switch (slotClass) {
    case 'identity-managed-attachment':
      return key.by === 'policy-arn' && key.policyArn === value ? { status: 'present', content: { state: 'attached-policy', target: { by: 'policy-arn', policyArn: value } } } : null;
    case 'permissions-boundary':
      return { status: 'present', content: { state: 'attached-policy', target: { by: 'policy-arn', policyArn: value } } };
    case 'identity-inline': {
      const document = documents.find((d) => m1ContentValue(d) === value);
      return document === undefined ? { status: 'present-content-unknown', content: { state: 'none', reason: 'the written document is not supplied' } } : { status: 'present', content: document };
    }
    default:
      return null;
  }
}

/** The snapshot of a position, or why there is none. */
export function projectPosition(input: PositionStateInput): PositionState {
  const { snapshot, caller } = input;
  const owners = new Map(snapshot.identities.map((i) => [encodeM1Subject(i.identityId), i]));
  const keys = new Map([...input.m1.slots.map((s) => s.slotKey), ...input.keys, { by: 'singleton' } as const].map((k) => [nameOf(k), k]));
  const slots = new Map<string, PolicySlot>(snapshot.policySlots.map((s) => [`${s.owner}\u0000${s.slotClass}\u0000${keyText(s.slotKey)}`, s]));
  const observed = new Set(slots.keys());
  let listings = snapshot.listings;
  for (const layer of input.overlay.layers) {
    for (const w of layer.writes) {
      const owner = owners.get(w.slot.subject);
      const slotKey = keys.get(w.slot.slotKey.by === 'singleton' ? '' : w.slot.slotKey.name);
      const slotClass = SlotClass.safeParse(w.slot.slotClass);
      if (owner?.existence !== 'current') return no(`write set ${layer.writeSetId} is about an identity that is not current in the snapshot`);
      if (slotKey === undefined || !slotClass.success) return no(`write set ${layer.writeSetId} writes a slot no supplied operation names`);
      const content = w.op === 'put' ? written(slotClass.data, slotKey, w.value, input.documents) : ({ status: 'known-absent', content: { state: 'none', reason: 'removed by a supplied step' } } as const);
      if (content === null) return no(`write set ${layer.writeSetId} writes a value its slot does not take`);
      const place = `${owner.identityId}\u0000${slotClass.data}\u0000${keyText(slotKey)}`;
      slots.set(place, projectedSlot({ id: slots.get(place)?.slotId ?? `slot:${owner.identityId}:${slotClass.data}:${keyText(slotKey)}`, owner: owner.identityId, slotClass: slotClass.data, slotKey, ...content, writeSetId: layer.writeSetId }));
      if (slotKey.by === 'singleton') continue;
      listings = listings.map((l) => {
        if (l.owner !== owner.identityId || l.slotClass !== slotClass.data) return l;
        const items = l.items.filter((k) => keyText(k) !== keyText(slotKey));
        return { ...l, items: w.op === 'put' ? [...items, slotKey] : items };
      });
    }
  }
  const added = [...slots].filter(([place]) => !observed.has(place)).map(([, s]) => s);
  const ordered = (items: readonly SlotKey[]): SlotKey[] => [...items].sort((a, b) => (keyText(a) < keyText(b) ? -1 : 1));
  const next: Snapshot = {
    ...snapshot,
    policySlots: [...snapshot.policySlots.map((s) => slots.get(`${s.owner}\u0000${s.slotClass}\u0000${keyText(s.slotKey)}`) ?? s), ...added.sort((a, b) => (a.slotId < b.slotId ? -1 : 1))],
    listings: listings.map((l, i) => (l === snapshot.listings[i] ? l : { ...l, items: ordered(l.items) })),
  };

  const who = snapshot.identities.find((i) => i.identityId === caller.identityId);
  if (who?.existence !== 'current' || who.arn === null) return no('the caller is not a current identity of the snapshot');
  if (snapshot.aliases.find((a) => a.alias === `${who.partition}:principal:${who.arn ?? ''}`)?.current !== who.identityId) return no('the ARN of the caller names another identity');
  if (caller.session === null) return { ok: true, snapshot: next, callerArn: who.arn };
  const { stepId, sessionName } = caller.session;
  const sessionArn = `arn:${who.partition}:sts::${who.accountId ?? ''}:assumed-role/${who.arn.slice(who.arn.lastIndexOf('/') + 1)}/${sessionName}`;
  const session = projectedSession({ role: who, roleArn: who.arn, sessionArn, sessionName, stepId });
  if (snapshot.aliases.some((a) => a.alias === session.alias.alias)) return no('the evidence already holds a session of this role and name');
  return { ok: true, callerArn: sessionArn, snapshot: { ...next, identities: [...next.identities, session.identity], aliases: [...next.aliases, session.alias], effective: [...next.effective, ...session.effective] } };
}

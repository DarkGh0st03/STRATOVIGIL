// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The state of a position of a supplied history, rebuilt by the verifier
 * (M4c; MC4).
 *
 * The engine applies the write sets one after another. Here nothing is
 * applied: every slot that any layer names is looked up once in the final
 * view of the overlay, and the members of a listing are computed from the
 * slots that result. The two constructions share the overlay views, the
 * content digest of the M1 adapter and the form of a projected slot, which
 * hold no conclusion; their snapshots must have the same digest. Pure.
 */
import { SlotClass, projectedSession, projectedSlot, type EvidenceState, type M1OverlayAdapterOutput, type PolicySlot, type SlotDocument, type SlotKey, type SlotRef, type Snapshot, type StateOverlay } from '../domain/index.js';
import { encodeM1SlotKey, encodeM1Subject, m1ContentValue, viewSlot } from '../evidence/index.js';
import { canonicalize } from '../foundation/index.js';

export interface RebuiltCaller {
  readonly identityId: string;
  readonly session: string | null;
  readonly sessionName: string | null;
}
type Rebuilt<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: string };
const no = (reason: string): { readonly ok: false; readonly reason: string } => ({ ok: false, reason });
const text = (v: unknown): string => {
  const c = canonicalize(v);
  return c.ok ? c.value : '';
};
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
/** The place of a slot as an overlay names it. */
const place = (subject: string, slotClass: string, key: SlotRef['slotKey']): string => text([subject, slotClass, key]);

/** The slots the overlay writes, by place, as its final view gives them. */
function finalSlots(snapshot: Snapshot, m1: M1OverlayAdapterOutput, state: EvidenceState, overlay: StateOverlay, named: readonly SlotKey[], documents: readonly SlotDocument[]): Rebuilt<ReadonlyMap<string, PolicySlot>> {
  const refs = new Map<string, SlotRef>();
  for (const { slot } of overlay.layers.flatMap((l) => l.writes)) refs.set(place(slot.subject, slot.slotClass, slot.slotKey), slot);
  const out = new Map<string, PolicySlot>();
  for (const [at, ref] of refs) {
    const owner = snapshot.identities.find((i) => encodeM1Subject(i.identityId) === ref.subject);
    if (owner === undefined || owner.existence !== 'current') return no('a write is about an identity that is not current');
    const slotClass = SlotClass.options.find((c) => c === ref.slotClass);
    const slotKey = ref.slotKey.by === 'singleton' ? ({ by: 'singleton' } as const) : [...named, ...m1.slots.map((s) => s.slotKey)].find((k) => text(encodeM1SlotKey(k)) === text(ref.slotKey));
    if (slotClass === undefined || slotKey === undefined) return no('a write is about a slot that nothing names');
    const view = viewSlot(overlay, state, ref);
    if (!view.ok || view.value.modelled === null) return no('the view of a written slot cannot be read');
    const { status, value, writeSetId } = view.value.modelled;
    const known = snapshot.policySlots.find((s) => s.owner === owner.identityId && s.slotClass === slotClass && text(s.slotKey) === text(slotKey));
    const common = { id: known?.slotId ?? `slot:${owner.identityId}:${slotClass}:${text(slotKey)}`, owner: owner.identityId, slotClass, slotKey, writeSetId };
    if (status === 'known-absent') {
      out.set(at, projectedSlot({ ...common, status, content: { state: 'none', reason: 'removed by a supplied step' } }));
      continue;
    }
    if (typeof value !== 'string') return no('a written value is no text');
    if (slotClass === 'permissions-boundary' || (slotClass === 'identity-managed-attachment' && text(slotKey) === text({ by: 'policy-arn', policyArn: value }))) {
      out.set(at, projectedSlot({ ...common, status: 'present', content: { state: 'attached-policy', target: { by: 'policy-arn', policyArn: value } } }));
    } else if (slotClass === 'identity-inline') {
      const document = documents.filter((d) => m1ContentValue(d) === value)[0];
      out.set(at, projectedSlot({ ...common, status: document === undefined ? 'present-content-unknown' : 'present', content: document ?? { state: 'none', reason: 'the written document is not supplied' } }));
    } else return no('a written value is not one its slot takes');
  }
  return { ok: true, value: out };
}

/** The snapshot of a position and the ARN of its caller, or why they are not established. */
export function rebuildPosition(input: { readonly snapshot: Snapshot; readonly m1: M1OverlayAdapterOutput; readonly overlay: StateOverlay; readonly keys: readonly SlotKey[]; readonly documents: readonly SlotDocument[]; readonly caller: RebuiltCaller }): Rebuilt<{ readonly snapshot: Snapshot; readonly callerArn: string }> {
  const { snapshot, caller } = input;
  const slots = finalSlots(snapshot, input.m1, input.m1.state, input.overlay, input.keys, input.documents);
  if (!slots.ok) return slots;
  const at = (s: { readonly owner: string; readonly slotClass: string; readonly slotKey: SlotKey }): string => place(encodeM1Subject(s.owner), s.slotClass, encodeM1SlotKey(s.slotKey));
  const before = new Set(snapshot.policySlots.map(at));
  const fresh = [...slots.value].filter(([p]) => !before.has(p)).map(([, s]) => s);
  const projected: Snapshot = {
    ...snapshot,
    policySlots: [...snapshot.policySlots.map((s) => slots.value.get(at(s)) ?? s), ...fresh.sort((a, b) => byText(a.slotId, b.slotId))],
    listings: snapshot.listings.map((l) => {
      const own = [...slots.value.values()].filter((s) => s.owner === l.owner && s.slotClass === l.slotClass && s.slotKey.by !== 'singleton');
      if (own.length === 0) return l;
      const members = new Map(l.items.map((k) => [text(k), k]));
      for (const s of own) {
        if (s.status === 'known-absent') members.delete(text(s.slotKey));
        else members.set(text(s.slotKey), s.slotKey);
      }
      return { ...l, items: [...members].sort(([a], [b]) => byText(a, b)).map(([, k]) => k) };
    }),
  };

  const role = snapshot.identities.find((i) => i.identityId === caller.identityId);
  const arn = role?.arn ?? null;
  if (role === undefined || arn === null || role.existence !== 'current') return no('the caller is not current');
  const alias = snapshot.aliases.find((a) => a.alias === `${role.partition}:principal:${arn}`);
  if (alias?.current !== role.identityId) return no('the caller is not what its ARN names now');
  if (caller.session === null || caller.sessionName === null) return caller.session === caller.sessionName ? { ok: true, value: { snapshot: projected, callerArn: arn } } : no('the session of the caller has no name');
  const callerArn = ['arn', role.partition, 'sts', '', role.accountId ?? '', `assumed-role/${arn.split('/').at(-1) ?? ''}/${caller.sessionName}`].join(':');
  if (snapshot.aliases.some((a) => a.alias === `${role.partition}:session:${callerArn}`)) return no('the session is also one of the evidence');
  const s = projectedSession({ role, roleArn: arn, sessionArn: callerArn, sessionName: caller.sessionName, stepId: caller.session });
  return { ok: true, value: { callerArn, snapshot: { ...projected, identities: [...projected.identities, s.identity], aliases: [...projected.aliases, s.alias], effective: [...projected.effective, ...s.effective] } } };
}

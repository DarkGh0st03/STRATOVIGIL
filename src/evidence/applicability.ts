// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Current applicability of slots and listings (M1-R1.1).
 *
 * The observed status of a slot and the observed completeness of a listing
 * are kept as observed. Whether they apply at the analysis time is a separate
 * judgement: only a resolved owner whose existence is `current`, with fresh
 * evidence, makes them current. The accessors below are the consumer
 * contract: anything that needs current policy applicability or current class
 * completeness must read them, never `status` or `completeness` directly.
 */
import type { CurrentApplicability, Freshness, ListingCoverage, PolicySlot } from '../domain/index.js';

/** Applicability of an observed state from its owner's existence and the evidence freshness. */
export function applicabilityOf(ownerExistence: PolicySlot['ownerExistence'], freshness: Freshness): CurrentApplicability {
  switch (ownerExistence) {
    case 'unresolved':
      return { state: 'unknown', reason: 'owner unresolved' };
    case 'superseded':
    case 'evidenced-absent':
      return { state: 'historical', reason: `owner identity is ${ownerExistence}; the observed state is history` };
    case 'unknown':
      return { state: 'unknown', reason: 'current existence of the owner is unknown' };
    case 'current':
      return freshness === 'fresh' ? { state: 'current', reason: null } : { state: 'unknown', reason: `evidence not fresh (${freshness})` };
  }
}

/** The slot status as it applies at the analysis time: `unknown` unless the slot is currently applicable. */
export function currentSlotStatus(slot: PolicySlot): PolicySlot['status'] {
  return slot.applicability.state === 'current' ? slot.status : 'unknown';
}

/** The listing completeness as it applies at the analysis time: `unknown` unless the listing is currently applicable. */
export function currentListingCompleteness(listing: ListingCoverage): ListingCoverage['completeness'] {
  return listing.applicability.state === 'current' ? listing.completeness : 'unknown';
}

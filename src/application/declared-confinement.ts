// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the process was told about its confinement (M6). It goes into the
 * records as declared and proves nothing: whoever starts the process says it.
 */
import process from 'node:process';
import { fail } from './path-common.js';
import { DeclaredConfinement } from '../domain/index.js';

/** Both names or neither; anything else is refused, so that no record holds half a declaration. */
export function declaredConfinement(environment: Readonly<Record<string, string | undefined>> = process.env): DeclaredConfinement {
  const [profileId, imageId] = [environment['STRATOVIGIL_PROFILE'], environment['STRATOVIGIL_IMAGE']];
  if (profileId === undefined && imageId === undefined) return null;
  const plain = (s: string | undefined): boolean => s !== undefined && /^[A-Za-z0-9][A-Za-z0-9._/@:-]*$/u.test(s);
  const parsed = plain(profileId) && plain(imageId) ? DeclaredConfinement.safeParse({ profileId, imageId }) : null;
  return parsed?.success === true ? parsed.data : fail('input-error', 'environment', { code: 'declared-confinement', message: 'the profile and the image are declared together, by name, or not at all' });
}

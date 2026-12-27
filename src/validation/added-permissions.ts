// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Request elements that need a permission of their own (M4c).
 *
 * `sts:AssumeRole` authorizes three more actions when the call passes
 * something: `sts:TagSession` for session tags, `sts:SetSourceIdentity` for
 * a source identity and `sts:SetContext` for provided contexts (SAR-STS, the
 * operations table). Without that permission the whole call fails, also when
 * every policy allows `sts:AssumeRole`. A session that holds a source
 * identity passes it on when it assumes another role.
 *
 * The evaluation asks about one action. Until these actions are evaluated
 * too, an Allow of a request that carries such an element is not a
 * conclusion. A denial of `sts:AssumeRole` stands: another permission cannot
 * undo it. The elements are recognised by the condition keys they set. A key
 * that the caller says may hold a value counts too, whether or not a policy
 * names it: only a region in which the key is absent or empty is free of it.
 */
import type { ContextEntry } from '../domain/index.js';

/** The assumption of every Allow of a role assumption: what the request does not declare is not there. */
export const UNDECLARED_ELEMENTS_ASSUMPTION = 'model-no-undeclared-session-elements';
export const UNDECLARED_ELEMENTS_SUBJECT = 'session tags, source identity and provided contexts that the request does not declare are neither passed nor inherited';

interface AddedPermission {
  readonly permission: string;
  /** Lower-case keys; one that ends in `/` stands for every key it begins. */
  readonly keys: readonly string[];
}
const ASSUME_ROLE: readonly AddedPermission[] = [
  { permission: 'sts:TagSession', keys: ['aws:tagkeys', 'aws:requesttag/', 'sts:transitivetagkeys'] },
  { permission: 'sts:SetSourceIdentity', keys: ['sts:sourceidentity', 'aws:sourceidentity'] },
  { permission: 'sts:SetContext', keys: ['sts:requestcontextproviders', 'sts:requestcontext/'] },
];

export const isRoleAssumption = (action: string): boolean => action.toLowerCase() === 'sts:assumerole';

/** Whether the action is one of these permissions, asked in a request of its own. AWS asks for it in a policy of the caller and in the trust policy. */
export const isAddedPermission = (action: string): boolean => ASSUME_ROLE.some((r) => r.permission.toLowerCase() === action.toLowerCase());

/** The permission a request that sets this key needs beside `sts:AssumeRole`; null when it needs none. */
export function permissionFor(key: string): string | null {
  const k = key.toLowerCase();
  return ASSUME_ROLE.find((r) => r.keys.some((x) => (x.endsWith('/') ? k.startsWith(x) : k === x)))?.permission ?? null;
}

/**
 * The permissions a request with this context needs beside its own action,
 * with the key that shows it; `open` when the environment decides whether it does.
 */
export function addedPermissions(action: string, entries: readonly ContextEntry[]): { readonly permission: string; readonly key: string; readonly open: boolean }[] {
  if (!isRoleAssumption(action)) return [];
  return entries.flatMap((e) => {
    const { value } = e;
    const carried = e.classification === 'V' || value.state === 'present-unknown-value' || (value.state === 'present' && (typeof value.value === 'string' || value.value.length > 0));
    const permission = carried ? permissionFor(e.key) : null;
    return permission === null ? [] : [{ permission, key: e.key, open: e.classification === 'V' }];
  });
}

// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Explicit success/failure result used by parsers instead of exceptions, so that
 * callers must handle invalid input (NFR05: explicit errors and incomplete results).
 */
export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

export function ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function err<T = never>(error: string): Result<T> {
  return { ok: false, error };
}

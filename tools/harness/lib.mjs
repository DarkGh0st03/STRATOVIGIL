// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/** Small shared helpers of the harness tools. */
import { createHash } from 'node:crypto';

/** @param {string | Uint8Array} data */
export const sha256 = (data) => createHash('sha256').update(data).digest('hex');

/** JSON.parse typed as unknown. @param {string} text @returns {unknown} */
export const parseJson = (text) => JSON.parse(text);

/** @param {unknown} value @returns {value is Record<string, unknown>} */
export const isRecord = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/** @param {unknown} value @returns {Record<string, unknown>} */
export const record = (value) => (isRecord(value) ? value : {});

/** @param {unknown} value @returns {unknown[]} */
export const array = (value) => (Array.isArray(value) ? value : []);

/** JSON with sorted object keys: equal exactly for equal JSON values. @param {unknown} value @returns {string} */
export function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (isRecord(value)) {
    const fields = Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`);
    return `{${fields.join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

/** @param {string} text @returns {string[]} */
export const lines = (text) => text.split('\n').filter((line) => line !== '');

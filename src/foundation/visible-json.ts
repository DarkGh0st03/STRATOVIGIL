// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * JSON text in which every character can be seen (SEC03). `JSON.stringify` and
 * RFC 8785 leave some characters as they are that a terminal acts on, that
 * change the reading direction or that are not shown. Here they are written as
 * JSON escapes: the value is the same, and imported names can neither move nor
 * hide text.
 */

/** Control, format, surrogate, private and unassigned characters, line separators, and every space but the plain one. The line feeds of a layout stay. */
const UNSEEN = /(?!\n)[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/gu;

/** `json` is JSON text: such a character can only be within a string of it. */
export function visibleJson(json: string): string {
  return json.replace(UNSEEN, (c) => Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''));
}

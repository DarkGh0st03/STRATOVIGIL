// SPDX-License-Identifier: AGPL-3.0-or-later
/** Text of a confined process on its way to a terminal (M6). */

/**
 * Writes every character that directs a terminal or hides text (controls but
 * the line feed, format characters such as the bidirectional ones, line and
 * paragraph separators) as an escape. Inside a JSON string the escape has the
 * same meaning as the character, so JSON output keeps its value.
 */
export function visible(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (character) =>
    character === '\n' ? character : character.split('').map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));
}

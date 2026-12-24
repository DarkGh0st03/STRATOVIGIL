// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The text form of a report (M5; FR21, SEC03). Characters that a terminal
 * acts on, that change the reading direction or that cannot be seen are
 * written as `\u{…}`, so that imported data can neither hide nor move text.
 */
import type { Block, ReportDocument } from './document.js';

/** Control, format, surrogate, private and unassigned characters, line separators, and every space but the plain one. */
const UNSEEN = /[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/gu;

/** One line of visible characters. A written escape in the data is told from one made here. */
export function visible(value: string): string {
  const escaped = (c: string): string => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`;
  return value.replace(/\\(?=u\{)/gu, escaped).replace(UNSEEN, escaped);
}

/** A cell of a row that is one line with others. Between quotation marks when it could be read as more than one cell. */
function cell(value: string): string {
  const shown = visible(value);
  return /;|^"/u.test(shown) ? `"${shown.replace(/"/gu, '\\u{22}')}"` : shown;
}

function lines(block: Block): string[] {
  switch (block.kind) {
    case 'text':
      return [visible(block.text)];
    case 'items':
      return block.items.map((i) => `- ${visible(i)}`);
    case 'facts':
      return block.rows.map(([term, value]) => `${visible(term)}: ${visible(value)}`);
    case 'table':
      return block.rows.map((row) => `- ${row.map((value, i) => `${visible(block.head[i] ?? '')}: ${cell(value)}`).join('; ')}`);
  }
}

const underlined = (title: string, with_: string): string[] => [title, with_.repeat(title.length)];

/** The report as text that ends with a line feed. */
export function renderText(d: ReportDocument): string {
  const head = `${d.label}${d.provisional ? ' (provisional)' : ''}`;
  const body = d.sections.flatMap((s) => ['', ...underlined(visible(s.title), '-'), ...s.blocks.flatMap((b) => ['', ...lines(b)])]);
  return `${[...underlined(head, '='), ...body].join('\n')}\n`;
}

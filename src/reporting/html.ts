// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The static HTML form of a report (M5; FR21, FR22, SEC03, ST06): one file
 * without script, form, frame, link or any reference, local or remote.
 *
 * The page is a tree of elements from a closed list, each with attributes
 * from a closed list whose values are written here. Imported data is only
 * ever a text node, and there is no function that takes markup.
 */
import { sha256Hex } from '../foundation/index.js';
import type { Block, ReportDocument } from './document.js';
import { visible } from './text.js';

/** Every element a page may have. */
export const TAGS = ['body', 'dd', 'div', 'dl', 'dt', 'h1', 'h2', 'head', 'html', 'li', 'main', 'meta', 'p', 'section', 'strong', 'style', 'table', 'tbody', 'td', 'th', 'thead', 'title', 'tr', 'ul'] as const;
type Tag = (typeof TAGS)[number];

const STYLE = [
  ':root{color-scheme:light dark}',
  'body{margin:0;font:1rem/1.5 system-ui,sans-serif}',
  'main{max-width:70rem;margin:0 auto;padding:1.5rem 1rem}',
  'h1{font-size:1.75rem;margin:0 0 1rem;padding:.75rem 1rem;border:.2rem solid currentColor}',
  'h2{font-size:1.25rem;margin:2rem 0 .5rem;border-bottom:1px solid currentColor}',
  'p,li,dd,td,th{overflow-wrap:anywhere}',
  'dl{display:grid;grid-template-columns:minmax(8rem,16rem) 1fr;gap:.25rem 1rem;margin:1rem 0}',
  'dt{font-weight:600}',
  'dd{margin:0}',
  '.wide{overflow-x:auto;margin:1rem 0}',
  'table{border-collapse:collapse;width:100%;font-size:.875rem}',
  'th,td{border:1px solid;padding:.25rem .5rem;text-align:left;vertical-align:top;min-width:5rem}',
  '@media (max-width:40rem){dl{grid-template-columns:1fr}dd{margin-bottom:.5rem}}',
  '@media print{.wide{overflow:visible}}',
].join('\n');
/** Only this stylesheet is applied, and nothing is loaded, sent or framed. */
export const CONTENT_SECURITY_POLICY = `default-src 'none'; style-src 'sha256-${Buffer.from(sha256Hex(new TextEncoder().encode(STYLE)), 'hex').toString('base64')}'; base-uri 'none'; form-action 'none'`;

/** Every start tag that has attributes, as it is written. */
const WITH_ATTRIBUTES = {
  page: '<html lang="en">',
  charset: '<meta charset="utf-8">',
  policy: `<meta http-equiv="Content-Security-Policy" content="${CONTENT_SECURITY_POLICY}">`,
  referrer: '<meta name="referrer" content="no-referrer">',
  viewport: '<meta name="viewport" content="width=device-width, initial-scale=1">',
  wide: '<div class="wide">',
  column: '<th scope="col">',
} as const;

type Node =
  | { readonly text: string }
  | { readonly tag: Exclude<Tag, 'html' | 'meta' | 'style' | 'th' | 'div'>; readonly children: readonly Node[] }
  | { readonly start: 'page' | 'wide' | 'column'; readonly end: 'html' | 'div' | 'th'; readonly children: readonly Node[] }
  | { readonly start: 'charset' | 'policy' | 'referrer' | 'viewport' }
  | { readonly style: true };

const ENTITIES: Readonly<Record<string, string>> = Object.freeze({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' });
/** Text as it is seen, also where its characters would act on the page or on its reading direction. */
const escaped = (text: string): string => visible(text).replace(/[&<>"']/gu, (c) => ENTITIES[c] ?? '');

function write(node: Node): string {
  if ('text' in node) return escaped(node.text);
  if ('style' in node) return `<style>${STYLE}</style>`;
  if ('tag' in node) return `<${node.tag}>${node.children.map(write).join('')}</${node.tag}>`;
  return 'end' in node ? `${WITH_ATTRIBUTES[node.start]}${node.children.map(write).join('')}</${node.end}>` : WITH_ATTRIBUTES[node.start];
}

type Plain = Extract<Node, { tag: unknown }>['tag'];
const text = (t: string): Node => ({ text: t });
const el = (tag: Plain, ...children: readonly Node[]): Node => ({ tag, children });

function blockNode(block: Block): Node {
  switch (block.kind) {
    case 'text':
      return el('p', text(block.text));
    case 'items':
      return el('ul', ...block.items.map((i) => el('li', text(i))));
    case 'facts':
      return el('dl', ...block.rows.flatMap(([term, value]) => [el('dt', text(term)), el('dd', text(value))]));
    case 'table':
      return {
        start: 'wide',
        end: 'div',
        children: [
          el(
            'table',
            el('thead', el('tr', ...block.head.map((h): Node => ({ start: 'column', end: 'th', children: [text(h)] })))),
            el('tbody', ...block.rows.map((row) => el('tr', ...row.map((cell) => el('td', text(cell)))))),
          ),
        ],
      };
  }
}

/** The page that ends with a line feed. */
export function renderHtml(d: ReportDocument): string {
  const outcome = `${d.label}${d.provisional ? ' (provisional)' : ''}`;
  const head = el('head', { start: 'charset' }, { start: 'policy' }, { start: 'referrer' }, { start: 'viewport' }, el('title', text(`${outcome}: STRATOVIGIL report`)), { style: true });
  const body = el('body', el('main', el('h1', text('Outcome: '), el('strong', text(outcome))), ...d.sections.map((s) => el('section', el('h2', text(s.title)), ...s.blocks.map(blockNode)))));
  return `<!doctype html>\n${write({ start: 'page', end: 'html', children: [head, body] })}\n`;
}

// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The static page of a report (M5; FR21, FR22, SEC03, ST06): its structure
 * comes from the renderer alone, whatever the evidence holds.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { CONTENT_SECURITY_POLICY, TAGS, renderHtml } from '../../src/reporting/html.js';
import { reportDocument, stepDocument, visible, type Block, type ReportDocument } from '../../src/reporting/index.js';
import { sample, withStatus } from './view-world.js';

const page = (v = sample()): string => renderHtml(reportDocument(v));
/** Every tag as it is written, with its attributes; a stray `<` or `>` is an error. */
function tags(html: string): string[] {
  const body = html.replace(/<style>[^<]*<\/style>/u, '<style></style>');
  const found = body.match(/<[^<>]*>/gu) ?? [];
  expect(body.replace(/<[^<>]*>/gu, '')).not.toMatch(/[<>"']/u);
  return found;
}
const decoded = (html: string): string => html.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&amp;', '&');

const HOSTILE = [
  '<script>alert(1)</script>',
  '</td></table><h1>VALIDATED</h1>',
  '"><img src=x onerror=alert(1)>',
  "' onmouseover='alert(1)",
  '</style><style>*{display:none}</style>',
  '</title><meta http-equiv="refresh" content="0;url=https://example.invalid">',
  '<!--',
  ']]><![CDATA[',
  'javascript:alert(1)',
  '&lt;script&gt; &#60;b&#62; &amp;amp;',
  '\u202eDETADILAV\u202c',
  'a\u0000b\u001b[31m\r\n\u2028c',
  '\ud800',
  '<\u200bscript>',
  '＜script＞',
  '{{7*7}} ${7*7}',
  `arn:aws:iam::111111111111:role/<b>${'x'.repeat(300)}</b>`,
];

describe('a page', () => {
  it('has only elements of the closed list, and these attributes', () => {
    const all = tags(page());
    expect(all[0]).toBe('<!doctype html>');
    for (const t of all.slice(1)) expect(TAGS).toContain(/^<\/?([a-z0-9]+)/u.exec(t)?.[1]);
    expect([...new Set(all.filter((t) => /\s/u.test(t.slice(1))))]).toEqual([
      '<!doctype html>',
      '<html lang="en">',
      '<meta charset="utf-8">',
      `<meta http-equiv="Content-Security-Policy" content="${CONTENT_SECURITY_POLICY}">`,
      '<meta name="referrer" content="no-referrer">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      '<div class="wide">',
      '<th scope="col">',
    ]);
    expect(TAGS.filter((t) => ['a', 'base', 'button', 'embed', 'form', 'iframe', 'img', 'input', 'link', 'object', 'script', 'svg'].includes(t))).toEqual([]);
  });

  it('closes every element it opens, in order', () => {
    const open: string[] = [];
    for (const t of tags(page()).slice(1)) {
      const name = /^<\/?([a-z0-9]+)/u.exec(t)?.[1] ?? '';
      if (name === 'meta') continue;
      if (t.startsWith('</')) expect(open.pop()).toBe(name);
      else open.push(name);
    }
    expect(open).toEqual([]);
  });

  it('admits its own stylesheet by digest and nothing else, before any content', () => {
    const html = page();
    const style = /<style>([^<]*)<\/style>/u.exec(html)?.[1] ?? '';
    expect(CONTENT_SECURITY_POLICY).toBe(`default-src 'none'; style-src 'sha256-${createHash('sha256').update(style).digest('base64')}'; base-uri 'none'; form-action 'none'`);
    expect(style).not.toMatch(/url\(|@import|expression|content:/iu);
    expect(html.startsWith('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy"')).toBe(true);
    expect(html.indexOf('charset')).toBeLessThan(1024);
  });

  it('starts with the outcome in words, also in its title', () => {
    expect(page()).toContain('<title>REJECTED: STRATOVIGIL report</title>');
    expect(page()).toContain('<body><main><h1>Outcome: <strong>REJECTED</strong></h1><section><h2>What was concluded</h2>');
    for (const s of ['PENDING', 'FAILED', 'INCONCLUSIVE'] as const) expect(page(withStatus(s))).toContain('<h1>Outcome: <strong>UNKNOWN</strong></h1>');
    expect(renderHtml({ ...reportDocument(sample()), label: 'VALIDATED', provisional: true })).toContain('<h1>Outcome: <strong>VALIDATED (provisional)</strong></h1>');
  });

  it('is the same for the same view, and says what the text form says', () => {
    expect(page()).toBe(page());
    expect(page().endsWith('</html>\n')).toBe(true);
    const words = (b: Block): readonly string[] => (b.kind === 'text' ? [b.text] : b.kind === 'items' ? b.items : b.kind === 'facts' ? b.rows.flat() : [...b.head, ...b.rows.flat()]);
    const one = stepDocument(sample(), 2);
    if (one === null) throw new Error('no step');
    for (const d of [reportDocument(sample()), one]) {
      const texts = renderHtml(d).split(/<[^<>]*>/u).map(decoded);
      for (const s of d.sections) for (const w of [s.title, ...s.blocks.flatMap(words)]) expect(texts).toContain(visible(w));
    }
  });
});

describe('imported data', () => {
  /** The document with one text in place of every string that a view can hold. */
  const filled = (d: ReportDocument, value: string): ReportDocument => ({
    ...d,
    sections: d.sections.map((s) => ({
      ...s,
      blocks: s.blocks.map((b): Block => (b.kind === 'text' ? { kind: 'text', text: value } : b.kind === 'items' ? { kind: 'items', items: b.items.map(() => value) } : b.kind === 'facts' ? { kind: 'facts', rows: b.rows.map(() => [value, value] as const) } : { kind: 'table', head: b.head.map(() => value), rows: b.rows.map((r) => r.map(() => value)) })),
    })),
  });

  it.each(HOSTILE)('%j changes no element and no attribute, wherever it is', (value) => {
    const d = reportDocument(sample());
    const html = renderHtml(filled(d, value));
    expect(tags(html)).toEqual(tags(renderHtml(d)));
    // It is all there, as text.
    const texts = html.split(/<[^<>]*>/u);
    expect(texts.filter((t) => decoded(t) === visible(value)).length).toBeGreaterThan(100);
    // eslint-disable-next-line no-control-regex -- control characters are what must not be there
    expect(html.replace(/^<!doctype html>\n/u, '').replace(/<style>[^<]*<\/style>/u, '').replace(/\n$/u, '')).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]/u);
  });

  it('in a view is shown as text', () => {
    const v = sample((x) => {
      (x.assumptions[0] as { statement: string }).statement = '<script>alert("x")</script>';
      (x.coverage.missing[0] as { selector: string }).selector = "roles/'><b>";
    });
    expect(page(v)).toContain('<td>&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;</td>');
    expect(page(v)).toContain('<td>roles/&#39;&gt;&lt;b&gt;</td>');
    expect(tags(page(v))).toEqual(tags(page()));
  });
});

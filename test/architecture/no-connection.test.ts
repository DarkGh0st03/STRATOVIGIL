// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * No module of the product can open a connection or use a client of a cloud
 * (SEC01, SEC07). The import rules leave the modules with input and output
 * free to use any built-in; this is narrower. It reads the source, so it finds
 * what is written there and not what someone would hide on purpose, and it does
 * not read the packages. `test/acceptance/alone.test.ts` shows the same of the
 * commands, packages included, while they run.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { collectModuleReferences } from '../../tools/architecture/check-boundaries.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
/** Built-ins that reach a network or start a process, or that run a text as code. */
const NETWORK = new Set(['cluster', 'dgram', 'dns', 'http', 'http2', 'https', 'inspector', 'module', 'quic', 'repl', 'tls', 'vm']);
/** What decides whether a text is an address, and connects to nothing. */
const ADDRESS_FORM = new Set(['isIP', 'isIPv4', 'isIPv6']);
/** Globals, and methods of globals, that do the same without an import. `eval` is also the option of a worker. */
const GLOBALS = new Set(['EventSource', 'Function', 'WebSocket', 'WebSocketStream', 'WebTransport', 'XMLHttpRequest', 'eval', 'fetch', 'getBuiltinModule', 'sendBeacon']);
/** The one module that starts a process: the client of the container engine, for the confined profile. */
const STARTS_PROCESSES = ['src/adapters/docker-runtime.ts'];

/** Objects whose members are the globals and the built-ins. */
const HOLDERS = new Set(['global', 'globalThis', 'process']);

function* nodes(node: ts.Node): Generator<ts.Node> {
  yield node;
  for (const child of node.getChildren()) yield* nodes(child);
}
/** The names a file takes from `net` by a named import; any other form of using it is `*`. */
function fromNet(source: ts.SourceFile): string[] {
  const out: string[] = [];
  let named = 0;
  for (const s of source.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !/^(?:node:)?net$/u.test(s.moduleSpecifier.text)) continue;
    const bindings = s.importClause?.namedBindings;
    if (s.importClause?.name !== undefined || bindings === undefined || !ts.isNamedImports(bindings)) continue;
    named += 1;
    out.push(...bindings.elements.map((e) => (e.propertyName ?? e.name).text));
  }
  const all = collectModuleReferences(source.fileName, source.text).filter((r) => /^(?:node:)?net$/u.test(r.specifier ?? '')).length;
  return all === named ? out : [...out, '*'];
}
function found(file: string, text: string): string[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const out: string[] = [];
  for (const { specifier } of collectModuleReferences(file, text)) {
    const name = specifier?.replace(/^node:/u, '').split('/')[0] ?? '';
    if (specifier === null) out.push('a module named while running');
    if (/^(?:data|https?|blob):/u.test(specifier ?? '')) out.push('a module that is no file');
    if (NETWORK.has(name)) out.push(name);
    if (name === 'child_process' && !STARTS_PROCESSES.includes(file)) out.push(name);
  }
  out.push(...fromNet(source).filter((n) => !ADDRESS_FORM.has(n)).map((n) => `net.${n}`));
  for (const n of nodes(source)) {
    if (ts.isIdentifier(n) && GLOBALS.has(n.text)) out.push(n.text);
    if (ts.isPropertyAccessExpression(n) && n.name.text === 'binding' && n.expression.getText(source) === 'process') out.push('process.binding');
    if (ts.isElementAccessExpression(n) && HOLDERS.has(n.expression.getText(source))) out.push(`${n.expression.getText(source)}[]`);
    if (ts.isStringLiteralLike(n) && ts.isPropertyAssignment(n.parent) && n.parent.name === n && GLOBALS.has(n.text)) out.push(n.text);
  }
  return out;
}

describe('a connection', () => {
  it('is opened by no module of the product', () => {
    const files = readdirSync(path.join(ROOT, 'src'), { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts')).map((f) => `src/${f.replaceAll('\\', '/')}`);
    expect(files.length).toBeGreaterThan(200);
    for (const f of files) expect([f, found(f, readFileSync(path.join(ROOT, f), 'utf8'))]).toEqual([f, []]);
  });
  it.each([
    ["import http from 'node:http';", 'http'],
    ["import { request } from 'https';", 'https'],
    ["const d = await import('node:dns/promises');", 'dns'],
    ["import { createRequire } from 'node:module';", 'module'],
    ["import { connect } from 'node:net';", 'net.connect'],
    ["import { Socket as isIPv4 } from 'node:net';", 'net.Socket'],
    ["import * as net from 'node:net';", 'net.*'],
    ["import { isIPv4 } from 'node:net'; const n = await import('node:net');", 'net.*'],
    ["import { spawn } from 'node:child_process';", 'child_process'],
    ["await fetch('x');", 'fetch'],
    ["await globalThis.fetch('x');", 'fetch'],
    ["process.getBuiltinModule('net');", 'getBuiltinModule'],
    ["process.binding('tcp_wrap');", 'process.binding'],
    ["globalThis['fetch']('x');", 'globalThis[]'],
    ["process['getBuiltinModule']('net');", 'process[]'],
    ["process['bind' + 'ing']('tcp_wrap');", 'process[]'],
    ["new WebTransport('x');", 'WebTransport'],
    ["import cluster from 'node:cluster';", 'cluster'],
    ["import vm from 'node:vm';", 'vm'],
    ["eval('1');", 'eval'],
    ["new Function('return 1');", 'Function'],
    ["new Worker('1', { eval: true });", 'eval'],
    ["new Worker('1', { 'eval': true });", 'eval'],
    ["const n = 'net'; await import('node:' + n);", 'a module named while running'],
    ["await import('data:text/javascript,1');", 'a module that is no file'],
  ])('would be found: %s', (text, name) => {
    expect(found('src/adapters/x.ts', text)).toEqual([name]);
  });
  it('is not found where a text is only compared with the form of an address', () => {
    expect(found('src/adapters/x.ts', "import { isIPv4, isIPv6 } from 'node:net'; // fetch")).toEqual([]);
  });
});

it('the packages that are delivered hold no client of a cloud and nothing of another path finder', () => {
  const lock = JSON.parse(readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8')) as { packages: Record<string, { dev?: boolean }> };
  const delivered = Object.entries(lock.packages).filter(([name, p]) => name !== '' && p.dev !== true).map(([name]) => name.replace(/^.*node_modules\//u, ''));
  // A closed list: a new package is read before it is added here.
  expect(delivered.sort()).toEqual(['@actsecurity/iam-data', '@actsecurity/iam-policy', '@actsecurity/iam-simulate', '@actsecurity/iam-utils', 'zod']);
});

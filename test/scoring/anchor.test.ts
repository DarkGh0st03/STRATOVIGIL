// SPDX-License-Identifier: AGPL-3.0-or-later
/** The anchor of a benchmark (M7b), on real git repositories and with every object and entry altered. No label here is about a real scenario. */
import { createHash } from 'node:crypto';
import fc from 'fast-check';
import { afterAll, describe, expect, it } from 'vitest';
import { ANCHOR_LIMITS, AnchorProof } from '../../src/domain/index.js';
import { gitObjectId, verifyAnchor, type AnchoredDigests } from '../../src/scoring/index.js';
import { exportAnchor } from '../../tools/ledger/export-anchor.mjs';
import { Scratch } from '../application/m3-world.js';
import { Ledger, POST, PRE, anchored, digest, documents, hex, postEntry, preEntry, type Changes } from './score-world.js';

const SCRATCH = new Scratch('anchor');
afterAll(() => { SCRATCH.dispose(); });

const D = documents();
const DIGESTS: AnchoredDigests = { protocol: digest(D.protocol), scenarioSet: D.protocol.scenarioSetDigest, labelSet: digest(D.labels), sealedRun: digest(D.sealed), gateRecord: digest(D.gate) };
const code = (proof: AnchorProof, digests = DIGESTS): string => {
  const r = verifyAnchor(AnchorProof.parse(proof), digests);
  return r.ok ? 'ok' : r.code;
};
const GOOD = anchored(SCRATCH.fresh('good'), D);
type Objects = AnchorProof['objects'];
type Stored = Objects[number];
const bytesOf = (o: Stored): Buffer => Buffer.from(o.base64, 'base64');
const idOf = (o: Stored): string => gitObjectId({ type: o.type, bytes: bytesOf(o) });
const object = (type: Stored['type'], bytes: Buffer): Stored => ({ type, base64: bytes.toString('base64') });
const withObjects = (change: (o: Objects) => Objects, over: Partial<AnchorProof> = {}): AnchorProof => ({ ...GOOD.proof, objects: change([...GOOD.proof.objects]), ...over });
const text = (v: unknown): string => JSON.stringify(v);

/** A small writer of git objects, so that a proof can be made that no git would make. */
class Forge {
  readonly objects: Stored[] = [];
  add(type: Stored['type'], bytes: Buffer): string {
    const o = object(type, bytes);
    if (!this.objects.some((x) => idOf(x) === idOf(o))) this.objects.push(o);
    return idOf(o);
  }
  tree(entries: readonly (readonly [mode: string, name: string, id: string])[]): string {
    return this.add('tree', Buffer.concat(entries.flatMap(([mode, name, id]) => [Buffer.from(`${mode} ${name}\0`), Buffer.from(id, 'hex')])));
  }
  commit(files: readonly (readonly [mode: string, name: string, value: string])[], parents: readonly string[], directoryMode = '40000'): string {
    const directory = this.tree(files.map(([mode, name, value]) => [mode, name, this.add('blob', Buffer.from(value))]));
    const root = this.tree([[directoryMode, 'first', directory]]);
    return this.add('commit', Buffer.from(`tree ${root}\n${parents.map((p) => `parent ${p}\n`).join('')}author x <x> 0 +0000\n\nm\n`));
  }
  proof(pre: string, post: string, tip = post): AnchorProof {
    return { ...GOOD.proof, preRunCommit: pre, postRunCommit: post, remoteTip: tip, objects: this.objects };
  }
}
const F = '100644';
const PRE_TEXT = text(preEntry(D));

describe('an anchor made with git', () => {
  it('holds, and names its commits', () => {
    expect(verifyAnchor(GOOD.proof, DIGESTS)).toEqual({ ok: true, preRunCommit: GOOD.pre, postRunCommit: GOOD.post, remoteTip: GOOD.post, others: ['README.md'] });
    expect(GOOD.ledger.git('rev-parse', 'origin/main')).toBe(GOOD.post);
  });

  it('computes the same ids as git', () => {
    const ids = GOOD.proof.objects.map(idOf);
    expect(ids).toContain(GOOD.pre);
    for (const [i, id] of ids.entries()) expect(GOOD.ledger.git('cat-file', '-t', id)).toBe(GOOD.proof.objects[i]?.type);
  });

  it('holds when the tip is later, also with a merge between', () => {
    const { ledger, pre, post } = anchored(SCRATCH.fresh('later'), D);
    ledger.git('checkout', '-q', '-b', 'side', pre);
    ledger.commit({ 'other/note.txt': 'x' });
    ledger.git('checkout', '-q', 'main');
    ledger.git('merge', '-q', '--no-ff', '-m', 'merge', 'side');
    const tip = ledger.commit({ 'second/pre-run.json': '{}' });
    ledger.push();
    const proof = ledger.proof(pre, post);
    expect([proof.remoteTip, code(proof)]).toEqual([tip, 'ok']);
    // Without one commit of the way there is no chain.
    const parent = ledger.git('rev-parse', `${tip}^`);
    expect(code({ ...proof, objects: proof.objects.filter((o) => idOf(o) !== parent) })).toBe('not-on-remote');
  });

  it('holds when the commit after the run is a merge that has the one before it as second parent', () => {
    const ledger = new Ledger(SCRATCH.fresh('merge'));
    ledger.git('checkout', '-q', '-b', 'side');
    const pre = ledger.commit({ [PRE]: PRE_TEXT });
    ledger.git('checkout', '-q', 'main');
    ledger.commit({ 'x.txt': 'x' });
    ledger.git('merge', '-q', '--no-ff', '-m', 'merge', 'side');
    const post = ledger.commit({ [POST]: text(postEntry(D, pre)) });
    ledger.push();
    expect(code(ledger.proof(pre, post))).toBe('ok');
  });
});

describe('the order of the commits', () => {
  const made = (name: string, work: (l: Ledger) => readonly [string, string]): string => {
    const ledger = new Ledger(SCRATCH.fresh(name));
    const [pre, post] = work(ledger);
    ledger.push();
    return code(ledger.proof(pre, post));
  };

  it('is refused when both entries are in one commit, or the entry after the run was there before it', () => {
    expect(made('one', (l) => { const c = l.commit({ [PRE]: PRE_TEXT, [POST]: text(postEntry(D, 'a'.repeat(40))) }); return [c, c]; })).toBe('post-run-too-early');
    expect(made('early', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT, [POST]: '{}' }); return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })]; })).toBe('post-run-too-early');
  });

  it('is refused when one commit is given for both', () => {
    expect(code({ ...GOOD.proof, postRunCommit: GOOD.pre })).toBe('ledger-file-missing');
    expect(code({ ...GOOD.proof, preRunCommit: GOOD.post })).toBe('post-run-too-early');
  });

  it('is refused when they are swapped, siblings, or when the entry names another commit', () => {
    expect(code({ ...GOOD.proof, preRunCommit: GOOD.post, postRunCommit: GOOD.pre })).toBe('post-run-too-early');
    const forge = new Forge();
    const pre = forge.commit([[F, 'pre-run.json', PRE_TEXT]], []);
    const both = (named: string): readonly (readonly [string, string, string])[] => [[F, 'post-run.json', text(postEntry(D, named))], [F, 'pre-run.json', PRE_TEXT]];
    const sibling = forge.commit(both(pre), []);
    expect(code(forge.proof(pre, sibling))).toBe('wrong-order');
    const otherNamed = forge.commit(both('c'.repeat(40)), [pre]);
    expect(code(forge.proof(pre, otherNamed))).toBe('wrong-order');
    expect(code(forge.proof(pre, forge.commit(both(pre), [pre])))).toBe('ok');
    // The parent of the commit is named, but it is not that of the proof.
    expect(code(forge.proof(pre, forge.commit(both(pre), ['d'.repeat(40)])))).toBe('wrong-order');
  });

  it('is refused when the remote does not have the commit after the run', () => {
    const { ledger, pre, post } = anchored(SCRATCH.fresh('unpushed'), D);
    ledger.git('push', '-q', '--force', 'origin', `${pre}:main`);
    const proof = ledger.proof(pre, post);
    expect([proof.remoteTip, code(proof)]).toEqual([pre, 'not-on-remote']);
  });

  it('is refused when the entry before the run replaces another, whenever and on whatever branch', () => {
    const other = text(preEntry(documents({ labels: { nonce: hex('c') } })));
    // The labels were changed after a run, and the entry with them.
    expect(made('replaced', (l) => { l.commit({ [PRE]: other }); const pre = l.commit({ [PRE]: PRE_TEXT }); return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })]; })).toBe('used-before');
    // A whole run was recorded and taken away, with ordinary commits.
    expect(made('taken-away', (l) => { const first = l.commit({ [PRE]: other }); l.commit({ [POST]: text(postEntry(D, first)) }); l.commit({ [PRE]: null, [POST]: null }); const pre = l.commit({ [PRE]: PRE_TEXT }); return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })]; })).toBe('used-before');
    // The same entry a second time: which of the two came before the run is not known.
    expect(made('again', (l) => { l.commit({ [PRE]: PRE_TEXT }); l.commit({ [PRE]: null }); const pre = l.commit({ [PRE]: PRE_TEXT }); return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })]; })).toBe('used-before');
    // The first entry is on a branch that was merged without its content.
    expect(made('beside', (l) => {
      l.git('checkout', '-q', '-b', 'side');
      l.commit({ [PRE]: other });
      l.git('checkout', '-q', 'main');
      const pre = l.commit({ [PRE]: PRE_TEXT });
      l.git('merge', '-q', '-s', 'ours', '-m', 'merge', 'side');
      return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })];
    })).toBe('used-before');
  });

  it('is refused when the entry after the run replaces another, or when an entry was changed or away for a while', () => {
    expect(made('post-replaced', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); l.commit({ [POST]: '{}' }); return [pre, l.commit({ [POST]: text(postEntry(D, pre)) })]; })).toBe('used-before');
    expect(made('for-a-while', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); const post = l.commit({ [POST]: text(postEntry(D, pre)) }); l.commit({ [POST]: '{}' }); l.commit({ [POST]: text(postEntry(D, pre)) }); return [pre, post]; })).toBe('entry-changed');
    expect(made('left-out', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); const post = l.commit({ [PRE]: null, [POST]: text(postEntry(D, pre)) }); l.commit({ [PRE]: PRE_TEXT }); return [pre, post]; })).toBe('entry-changed');
    expect(made('between', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); l.commit({ [PRE]: '{}' }); return [pre, l.commit({ [PRE]: PRE_TEXT, [POST]: text(postEntry(D, pre)) })]; })).toBe('entry-changed');
  });

  it('needs every commit down to the first, and names what else was ever in the ledger', () => {
    const ledger = new Ledger(SCRATCH.fresh('others'));
    ledger.commit({ 'earlier/pre-run.json': '{}' });
    ledger.commit({ 'earlier/pre-run.json': null });
    const pre = ledger.commit({ [PRE]: PRE_TEXT });
    const post = ledger.commit({ [POST]: text(postEntry(D, pre)) });
    ledger.push();
    const proof = ledger.proof(pre, post);
    expect(verifyAnchor(proof, DIGESTS)).toMatchObject({ ok: true, others: ['README.md', 'earlier'] });
    for (const commit of ledger.git('rev-list', `${pre}^`).split('\n')) for (const id of [commit, ledger.git('rev-parse', `${commit}^{tree}`)]) expect(code({ ...proof, objects: proof.objects.filter((o) => idOf(o) !== id) })).toBe('object-missing');
  });

  it('names what else was ever beside the two entries, also when it is gone', () => {
    const ledger = new Ledger(SCRATCH.fresh('beside'));
    const at = PRE.slice(0, PRE.lastIndexOf('/'));
    ledger.commit({ [`${at}/pre-run-1.json`]: '{}', [`${at}/old/pre-run.json`]: '{}' });
    ledger.commit({ [`${at}/pre-run-1.json`]: null, [`${at}/old/pre-run.json`]: null });
    const pre = ledger.commit({ [PRE]: PRE_TEXT });
    const post = ledger.commit({ [POST]: text(postEntry(D, pre)) });
    ledger.push();
    expect(verifyAnchor(ledger.proof(pre, post), DIGESTS)).toMatchObject({ ok: true, others: ['README.md', `${at}/old`, `${at}/pre-run-1.json`] });
  });

  it('is refused when an entry was changed or removed since', () => {
    const later = (name: string, files: Readonly<Record<string, string | null>>): string => {
      const { ledger, pre, post } = anchored(SCRATCH.fresh(name), D);
      ledger.commit(files);
      ledger.push();
      return code(ledger.proof(pre, post));
    };
    const other = text(preEntry(documents({ labels: { nonce: hex('c') } })));
    expect(later('changed-pre', { [PRE]: other })).toBe('entry-changed');
    expect(later('changed-post', { [POST]: '{}' })).toBe('entry-changed');
    expect(later('removed-post', { [POST]: null })).toBe('entry-changed');
    expect(made('with-post', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); return [pre, l.commit({ [PRE]: other, [POST]: text(postEntry(D, pre)) })]; })).toBe('entry-changed');
    // Changed with the entry after the run and put back since: the tip alone shows nothing.
    expect(made('put-back', (l) => { const pre = l.commit({ [PRE]: PRE_TEXT }); const post = l.commit({ [PRE]: other, [POST]: text(postEntry(D, pre)) }); l.commit({ [PRE]: PRE_TEXT }); return [pre, post]; })).toBe('entry-changed');
  });
});

describe('the ledger entries', () => {
  it('have to be there, under their names and in their directory', () => {
    const { ledger, pre, post } = GOOD;
    expect(code(ledger.proof(pre, post, 'second'))).toBe('ledger-file-missing');
    expect(code(ledger.proof(ledger.git('rev-parse', `${pre}^`), post))).toBe('ledger-file-missing');
  });

  it('have to be regular files with their contract', () => {
    const forge = (preFile: readonly [string, string, string], directoryMode?: string): string => {
      const f = new Forge();
      const pre = f.commit([preFile], [], directoryMode);
      return code(f.proof(pre, f.commit([[F, 'post-run.json', text(postEntry(D, pre))], preFile], [pre])));
    };
    expect(forge([F, 'pre-run.json', PRE_TEXT])).toBe('ok');
    expect(forge(['120000', 'pre-run.json', PRE_TEXT])).toBe('ledger-file-malformed');
    expect(forge(['100755', 'pre-run.json', PRE_TEXT])).toBe('ledger-file-malformed');
    expect(forge([F, 'pre-run.json', PRE_TEXT], F)).toBe('ledger-file-malformed');
    for (const wrong of ['', '{', '[]', text({ ...preEntry(D), more: 1 }), text({ ...preEntry(D), labelSetDigest: 'x' }), PRE_TEXT.replace('{', '{"schema":"x",')]) expect([wrong, forge([F, 'pre-run.json', wrong])]).toEqual([wrong, 'ledger-file-malformed']);
  });

  it('have to name each document that is presented', () => {
    const others: readonly (readonly [keyof AnchoredDigests, string])[] = [['protocol', 'other-protocol'], ['scenarioSet', 'other-scenario-set'], ['labelSet', 'other-label-set'], ['sealedRun', 'other-sealed-run'], ['gateRecord', 'other-gate-record']];
    for (const [field, expected] of others) expect(code(GOOD.proof, { ...DIGESTS, [field]: hex('f') })).toBe(expected);
  });
});

describe('the objects of a proof', () => {
  it('are each needed, with their type', () => {
    for (const [i, o] of GOOD.proof.objects.entries()) {
      const label = `${o.type} ${idOf(o)}`;
      expect([label, code(withObjects((all) => all.filter((_, j) => j !== i)))]).not.toEqual([label, 'ok']);
      for (const type of (['commit', 'tree', 'blob'] as const).filter((t) => t !== o.type)) expect([label, type, code(withObjects((all) => all.map((x, j) => (i === j ? { ...x, type } : x))))]).not.toEqual([label, type, 'ok']);
    }
    // An object under its right id, but of another type than the place asks for.
    const f = new Forge();
    const pre = f.commit([[F, 'pre-run.json', PRE_TEXT]], []);
    expect(code(f.proof(pre, f.add('blob', Buffer.from('x'))))).toBe('object-missing');
  });

  it('do not hold when any byte is another', () => {
    const at = fc.nat({ max: GOOD.proof.objects.length - 1 }).chain((i) => fc.record({ i: fc.constant(i), byte: fc.nat({ max: Math.max(0, bytesOf(GOOD.proof.objects[i] as Stored).length - 1) }), by: fc.integer({ min: 1, max: 255 }) }));
    fc.assert(
      fc.property(at, ({ i, byte, by }) => {
        const bytes = bytesOf(GOOD.proof.objects[i] as Stored);
        bytes[byte] = (bytes[byte] ?? 0) ^ by;
        return code(withObjects((all) => all.map((o, j) => (i === j ? object(o.type, bytes) : o)))) !== 'ok';
      }),
      { numRuns: 300 },
    );
  });

  it('are each there once, and are bounded', () => {
    expect(code(withObjects((all) => [...all, ...all.slice(0, 1)]))).toBe('object-twice');
    const [first] = GOOD.proof.objects;
    const many = (n: number): boolean => AnchorProof.safeParse(withObjects(() => Array.from({ length: n }, () => first as Stored))).success;
    expect([many(ANCHOR_LIMITS.maxObjects), many(ANCHOR_LIMITS.maxObjects + 1), many(0)]).toEqual([true, false, false]);
    const sized = (n: number): boolean => AnchorProof.safeParse(withObjects((all) => [...all, object('blob', Buffer.alloc(n))])).success;
    expect([sized(ANCHOR_LIMITS.maxObjectBytes), sized(ANCHOR_LIMITS.maxObjectBytes + 3)]).toEqual([true, false]);
    expect(AnchorProof.safeParse({ ...GOOD.proof, objects: GOOD.proof.objects.map((o) => ({ ...o, id: idOf(o) })) }).success).toBe(false);
  });

  it('have the form that git gives them', () => {
    const commits = ['', 'parent x\n', `tree ${'a'.repeat(39)}\n`, `tree ${'A'.repeat(40)}\n`];
    for (const c of commits) {
      const f = new Forge();
      expect([c, code(f.proof(f.add('commit', Buffer.from(c)), f.add('commit', Buffer.from('y'))))]).toEqual([c, 'object-malformed']);
    }
    const withTree = (bytes: Buffer): string => {
      const f = new Forge();
      const pre = f.add('commit', Buffer.from(`tree ${f.add('tree', bytes)}\n\nm`));
      return code(f.proof(pre, pre));
    };
    const id = Buffer.alloc(20, 1);
    expect(withTree(Buffer.concat([Buffer.from('40000 first\0'), id.subarray(1)]))).toBe('object-malformed');
    expect(withTree(Buffer.from('40000 first'))).toBe('object-malformed');
    expect(withTree(Buffer.concat([Buffer.from('4x000 first\0'), id]))).toBe('object-malformed');
    expect(withTree(Buffer.concat([Buffer.from('40000\0'), id]))).toBe('object-malformed');
    // A parent that is only in the message is none.
    const f = new Forge();
    const pre = f.commit([[F, 'pre-run.json', PRE_TEXT]], []);
    const good = f.commit([[F, 'post-run.json', text(postEntry(D, pre))], [F, 'pre-run.json', PRE_TEXT]], [pre]);
    const told = bytesOf(f.objects.find((o) => idOf(o) === good) as Stored).toString().replace(`parent ${pre}\n`, '');
    expect(code(f.proof(pre, f.add('commit', Buffer.from(`${told}parent ${pre}\n`))))).toBe('wrong-order');
  });

  it('do not hold with a tree that names two entries equally', () => {
    const f = new Forge();
    const pre = f.commit([[F, 'pre-run.json', PRE_TEXT]], []);
    const post = f.commit([[F, 'post-run.json', text(postEntry(D, pre))], [F, 'pre-run.json', PRE_TEXT], [F, 'pre-run.json', '{}']], [pre]);
    expect(code(f.proof(pre, post))).toBe('tree-ambiguous');
  });
});

describe('the export', () => {
  it('refuses names and ids that git would read as something else, and a branch that is not there', () => {
    const { ledger, pre, post } = GOOD;
    const from = (over: Changes): (() => unknown) => () => exportAnchor({ repository: ledger.directory, remote: 'origin', branch: 'main', ledger: 'first', preRun: pre, postRun: post, ...over });
    for (const over of [{ remote: '--upload-pack=x' }, { remote: 'ext::sh -c x' }, { branch: '-x' }, { ledger: '../x' }]) expect(from(over)).toThrow('not a plain name');
    for (const over of [{ preRun: 'HEAD' }, { postRun: post.slice(0, 12) }]) expect(from(over)).toThrow('not the full id');
    expect(from({ branch: 'other' })).toThrow();
  });

  it('hashes as git does', () => {
    expect(gitObjectId({ type: 'blob', bytes: Buffer.from('') })).toBe('e69de29bb2d1d6434b8b29ae775ad8c2e48c5391');
    expect(gitObjectId({ type: 'blob', bytes: Buffer.from('') })).toBe(createHash('sha1').update('blob 0\0').digest('hex'));
  });
});

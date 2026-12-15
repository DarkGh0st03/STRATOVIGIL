// SPDX-License-Identifier: AGPL-3.0-or-later
/** Read-only in-memory artefact store over the documents of a synthetic world (tests only). */
import { classifyDocument } from '../../src/evidence/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import type { ArtifactRef, CanonicalRef, RawRef } from '../../src/domain/index.js';
import type { ArtifactStore, StoreResult } from '../../src/ports/index.js';

export class MemoryStore implements ArtifactStore {
  private readonly blobs = new Map<string, Uint8Array>();

  /** Adds raw text; returns its raw reference and, when it decodes, its canonical reference. */
  add(text: string): { raw: RawRef; canonical: CanonicalRef | null } {
    const bytes = new TextEncoder().encode(text);
    const raw: RawRef = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength };
    this.blobs.set(raw.sha256, bytes);
    const c = classifyDocument(bytes);
    if (c.state !== 'accepted') return { raw, canonical: null };
    const canonical: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(c.canonical), size: c.canonical.byteLength };
    this.blobs.set(canonical.sha256, c.canonical);
    return { raw, canonical };
  }

  static of(files: Readonly<Record<string, string>>): MemoryStore {
    const store = new MemoryStore();
    for (const text of Object.values(files)) store.add(text);
    return store;
  }

  read(ref: ArtifactRef): Promise<StoreResult<Uint8Array>> {
    const bytes = this.blobs.get(ref.sha256);
    return Promise.resolve(bytes === undefined ? { ok: false, error: { code: 'missing', message: 'not in the memory store' } } : { ok: true, value: bytes });
  }

  verify(ref: ArtifactRef): Promise<StoreResult<true>> {
    return Promise.resolve(this.blobs.has(ref.sha256) ? { ok: true, value: true } : { ok: false, error: { code: 'missing', message: 'not in the memory store' } });
  }

  putRaw(): never {
    throw new Error('read-only test store');
  }
  putCanonical(): never {
    throw new Error('read-only test store');
  }
  publishRun(): never {
    throw new Error('read-only test store');
  }
  readRun(): never {
    throw new Error('read-only test store');
  }
  listRuns(): never {
    throw new Error('read-only test store');
  }
  dispose(): Promise<void> {
    return Promise.resolve();
  }
}

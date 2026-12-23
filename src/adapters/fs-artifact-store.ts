// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Filesystem ArtifactStore (M1b; architecture 5.2 store layout).
 *
 * Layout under the workspace root:
 *   objects/raw/sha256/<2 hex>/<64 hex>        raw input bytes
 *   objects/canonical/sha256/<2 hex>/<64 hex>  RFC 8785 canonical bytes
 *   runs/<64 hex>.json                          published run manifests
 *   tmp/                                        temporary files
 *
 * Publication is create-only: bytes are written to an exclusively created
 * temporary file, flushed, then hard-linked to the digest-derived name. A link
 * never replaces an existing name, so a published object is never overwritten.
 * If the name already exists, the existing bytes must verify; otherwise the
 * write fails as an integrity error. The run manifest is published the same
 * way, last, and only after every object it references has been verified.
 * A run whose manifest was never published is not listed and cannot be read.
 *
 * A store may rest on others that are only read (`openLayered`). It looks in
 * its own directory first and then in theirs, in the given order, and writes
 * only in its own. See docs/phase-08/m6/STORE_LAYERS.md.
 */
import { randomBytes } from 'node:crypto';
import { link, mkdir, open, readdir, realpath, stat, unlink } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import {
  canonicalBytes,
  decodeJson,
  isSha256Hex,
  sha256Hex,
  type JsonLimits,
} from '../foundation/index.js';
import {
  CanonicalRef,
  MAX_STORED_OBJECT_BYTES,
  RawRef,
  AnyRunManifest,
  type ArtifactRef,
} from '../domain/index.js';
import type { ArtifactStore, PublishedRun, StoreError, StoreResult } from '../ports/index.js';
import { boundedRead, confine, describeError, errorCode, isInside, realPlace, withRetry } from './fs-common.js';

const MANIFEST_LIMITS: JsonLimits = Object.freeze({
  maxBytes: 4 * 1024 * 1024,
  maxDepth: 16,
  maxStringLength: 65_536,
  maxMembers: 256,
  maxElements: 100_000,
  maxNodes: 1_000_000,
  maxNumberLength: 32,
});

/** Re-decoding bounds for canonical objects written by STRATOVIGIL itself. */
const CANONICAL_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: MAX_STORED_OBJECT_BYTES,
  maxDepth: 64,
  maxStringLength: MAX_STORED_OBJECT_BYTES,
  maxMembers: 100_000,
  maxElements: 10_000_000,
  maxNodes: 50_000_000,
  maxNumberLength: 64,
});

function failed<T>(code: StoreError['code'], message: string): StoreResult<T> {
  return { ok: false, error: { code, message } };
}

function succeeded<T>(value: T): StoreResult<T> {
  return { ok: true, value };
}

export interface FsArtifactStoreOptions {
  readonly maxObjectBytes?: number;
  /** New files that one instance writes, over objects and manifests. */
  readonly maxWrittenFiles?: number;
  readonly maxWrittenBytes?: number;
}
/** What one instance, and so one command, may write. Past it nothing is published. */
export const WRITE_BOUNDS = Object.freeze({ maxWrittenFiles: 100_000, maxWrittenBytes: 2 * 1024 * 1024 * 1024 });

export interface StoreLayers {
  /** Existing stores that are only read, in the order in which they are searched. */
  readonly bases: readonly string[];
  /** Where new files go. Null: nothing can be written. */
  readonly output: string | null;
}

export class FsArtifactStore implements ArtifactStore {
  private readonly root: string;
  private readonly maxObjectBytes: number;
  private readonly ownedTemps = new Set<string>();

  private readonly writable: boolean;
  private readonly bases: readonly FsArtifactStore[];
  private readonly bounds: { readonly maxWrittenFiles: number; readonly maxWrittenBytes: number };
  private readonly written = { files: 0, bytes: 0 };

  private constructor(root: string, options: FsArtifactStoreOptions, writable: boolean, bases: readonly FsArtifactStore[] = []) {
    this.root = root;
    this.maxObjectBytes = options.maxObjectBytes ?? MAX_STORED_OBJECT_BYTES;
    this.bounds = { maxWrittenFiles: options.maxWrittenFiles ?? WRITE_BOUNDS.maxWrittenFiles, maxWrittenBytes: options.maxWrittenBytes ?? WRITE_BOUNDS.maxWrittenBytes };
    this.writable = writable;
    this.bases = bases;
  }

  /** Opens (creating if needed) a store rooted at `workspace`. */
  static open(workspace: string, options: FsArtifactStoreOptions = {}): Promise<FsArtifactStore> {
    return FsArtifactStore.create(workspace, options, []);
  }

  private static async create(workspace: string, options: FsArtifactStoreOptions, bases: readonly FsArtifactStore[]): Promise<FsArtifactStore> {
    await mkdir(workspace, { recursive: true });
    const root = await realpath(workspace);
    for (const dir of [['objects', 'raw', 'sha256'], ['objects', 'canonical', 'sha256'], ['runs'], ['tmp']]) {
      const checked = await confine(root, dir, false);
      if (!checked.ok) {
        throw new Error(`store layout refused: ${checked.message}`);
      }
      await mkdir(path.join(root, ...dir), { recursive: true });
    }
    return new FsArtifactStore(root, options, true, bases);
  }

  /** Opens an existing store for reading: nothing is created, and every write is refused. */
  static async openReadOnly(workspace: string, options: FsArtifactStoreOptions = {}): Promise<FsArtifactStore> {
    const root = await realpath(workspace);
    for (const dir of [['objects'], ['runs']]) {
      const checked = await confine(root, dir, false);
      if (!checked.ok) throw new Error(`store layout refused: ${checked.message}`);
      if (!(await stat(checked.path).then((i) => i.isDirectory(), () => false))) throw new Error(`not a workspace: no directory ${dir.join('/')}`);
    }
    return new FsArtifactStore(root, options, false);
  }

  /**
   * Opens existing stores for reading and one more for writing. The output and
   * a base may not hold one another: a base is never changed.
   */
  static async openLayered(layers: StoreLayers, options: FsArtifactStoreOptions = {}): Promise<FsArtifactStore> {
    const bases: FsArtifactStore[] = [];
    for (const base of layers.bases) bases.push(await FsArtifactStore.openReadOnly(base, options));
    const [first, ...others] = bases;
    if (first === undefined) throw new Error('no base is named');
    if (layers.output === null) return new FsArtifactStore(first.root, options, false, others);
    const place = await realPlace(layers.output);
    if (bases.some((b) => isInside(b.root, place) || isInside(place, b.root))) throw new Error('the output and a base hold one another');
    return FsArtifactStore.create(layers.output, options, bases);
  }

  get rootPath(): string {
    return this.root;
  }

  private objectSegments(ref: ArtifactRef): readonly string[] {
    return ['objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256];
  }

  private async writeOnce(segments: readonly string[], bytes: Uint8Array, digest: string): Promise<StoreResult<true>> {
    if (!this.writable) return failed('io', 'the store is open for reading only');
    for (const base of this.bases) {
      // What a base has is not written again; it has to be intact to count.
      const held = await base.readOwn(segments, bytes.byteLength, digest);
      if (held.ok) return succeeded(true);
      if (held.error.code !== 'missing') return failed(held.error.code, `object of a base is not intact: ${held.error.message}`);
    }
    if (this.written.files >= this.bounds.maxWrittenFiles || this.written.bytes + bytes.byteLength > this.bounds.maxWrittenBytes) return failed('output-bound', 'the command has written as much as one command may');
    const parent = await confine(this.root, segments.slice(0, -1), false);
    if (!parent.ok) return failed('path-escape', parent.message);
    try {
      await mkdir(parent.path, { recursive: true });
    } catch (error) {
      return failed('io', `creating ${segments.slice(0, -1).join('/')}: ${describeError(error)}`);
    }
    const target = await confine(this.root, segments, false);
    if (!target.ok) return failed('path-escape', target.message);

    const temp = path.join(this.root, 'tmp', `${String(process.pid)}-${randomBytes(12).toString('hex')}.tmp`);
    this.ownedTemps.add(temp);
    try {
      const handle = await open(temp, 'wx');
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        await withRetry(() => link(temp, target.path));
        this.written.files += 1;
        this.written.bytes += bytes.byteLength;
      } catch (error) {
        if (errorCode(error) !== 'EEXIST') {
          return failed('io', `publishing ${segments.join('/')}: ${describeError(error)}`);
        }
        // Already published (repeated or concurrent write): it must be intact.
        const existing = await this.readOwn(segments, bytes.byteLength, digest);
        if (!existing.ok) {
          return failed(existing.error.code, `existing object is not intact and was not overwritten: ${existing.error.message}`);
        }
      }
      return succeeded(true);
    } catch (error) {
      return failed('io', `writing ${segments.join('/')}: ${describeError(error)}`);
    } finally {
      await this.removeTemp(temp);
    }
  }

  private async removeTemp(temp: string): Promise<void> {
    try {
      await withRetry(() => unlink(temp));
    } catch (error) {
      if (errorCode(error) !== 'ENOENT') {
        return; // left for dispose(); never touches files this instance did not create
      }
    }
    this.ownedTemps.delete(temp);
  }

  /** From the first layer that has the name. One that has it damaged ends the search. */
  private async readVerified(segments: readonly string[], size: number, digest: string): Promise<StoreResult<Uint8Array>> {
    for (const layer of [this, ...this.bases]) {
      const found = await layer.readOwn(segments, size, digest);
      if (found.ok || found.error.code !== 'missing') return found;
    }
    return failed('missing', 'no such file');
  }

  private async readOwn(segments: readonly string[], size: number, digest: string): Promise<StoreResult<Uint8Array>> {
    if (size > this.maxObjectBytes) {
      return failed('too-large', `object of ${String(size)} bytes exceeds the read bound`);
    }
    const located = await confine(this.root, segments, true);
    if (!located.ok) {
      return failed(located.reason === 'missing' ? 'missing' : located.reason, located.message);
    }
    let read;
    try {
      read = await boundedRead(located.path, this.maxObjectBytes);
    } catch (error) {
      return failed('io', describeError(error));
    }
    if (read.state === 'over-bound') return failed('too-large', `stored object has ${String(read.size)} bytes`);
    if (read.state === 'not-regular-file') return failed('not-regular-file', 'stored object is not a regular file');
    if (read.state === 'changed') return failed('io', read.message);
    if (read.bytes.byteLength !== size) {
      return failed('size-mismatch', `expected ${String(size)} bytes, found ${String(read.bytes.byteLength)}`);
    }
    if (sha256Hex(read.bytes) !== digest) {
      return failed('integrity-mismatch', 'stored bytes do not match their digest');
    }
    return succeeded(read.bytes);
  }

  async putRaw(bytes: Uint8Array): Promise<StoreResult<RawRef>> {
    if (bytes.byteLength > this.maxObjectBytes) {
      return failed('too-large', `raw object of ${String(bytes.byteLength)} bytes exceeds the store bound`);
    }
    const ref: RawRef = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength };
    const written = await this.writeOnce(this.objectSegments(ref), bytes, ref.sha256);
    return written.ok ? succeeded(ref) : written;
  }

  async putCanonical(value: unknown): Promise<StoreResult<CanonicalRef>> {
    const bytes = canonicalBytes(value);
    if (!bytes.ok) return failed('not-canonical', bytes.error);
    if (bytes.value.byteLength > this.maxObjectBytes) {
      return failed('too-large', 'canonical object exceeds the store bound');
    }
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
    const written = await this.writeOnce(this.objectSegments(ref), bytes.value, ref.sha256);
    return written.ok ? succeeded(ref) : written;
  }

  async read(ref: ArtifactRef): Promise<StoreResult<Uint8Array>> {
    const parsed = ref.kind === 'raw' ? RawRef.safeParse(ref) : CanonicalRef.safeParse(ref);
    if (!parsed.success) return failed('invalid-ref', 'malformed artefact reference');
    const bytes = await this.readVerified(this.objectSegments(ref), ref.size, ref.sha256);
    if (!bytes.ok || ref.kind === 'raw') return bytes;
    // A canonical object must still be in canonical form.
    const decoded = decodeJson(bytes.value, { ...CANONICAL_READ_LIMITS, maxBytes: this.maxObjectBytes });
    if (!decoded.ok) return failed('not-canonical', `canonical object does not decode: ${decoded.error.code}`);
    const again = canonicalBytes(decoded.value);
    if (!again.ok || sha256Hex(again.value) !== ref.sha256) {
      return failed('not-canonical', 'stored object is not in RFC 8785 canonical form');
    }
    return bytes;
  }

  async verify(ref: ArtifactRef): Promise<StoreResult<true>> {
    const bytes = await this.read(ref);
    return bytes.ok ? succeeded(true) : bytes;
  }

  private async checkManifest(manifest: AnyRunManifest): Promise<StoreResult<string>> {
    const parsed = AnyRunManifest.safeParse(manifest);
    if (!parsed.success) return failed('invalid-manifest', 'run manifest does not match its schema');
    const semantic = canonicalBytes(manifest.semantic);
    if (!semantic.ok || sha256Hex(semantic.value) !== manifest.semanticDigest) {
      return failed('invalid-manifest', 'semantic digest does not match the semantic section');
    }
    const refs: ArtifactRef[] = [
      ...manifest.semantic.inputs.map((input) => input.ref),
      manifest.semantic.configuration,
      ...manifest.semantic.outputs.map((output) => output.ref),
    ];
    for (const ref of refs) {
      const checked = await this.verify(ref);
      if (!checked.ok) {
        return failed(checked.error.code, `referenced ${ref.kind} object ${ref.sha256}: ${checked.error.message}`);
      }
    }
    const bytes = canonicalBytes(manifest);
    if (!bytes.ok) return failed('invalid-manifest', bytes.error);
    return succeeded(sha256Hex(bytes.value));
  }

  async publishRun(manifest: AnyRunManifest): Promise<StoreResult<PublishedRun>> {
    const checked = await this.checkManifest(manifest);
    if (!checked.ok) return checked;
    const runId = checked.value;
    const bytes = canonicalBytes(manifest);
    if (!bytes.ok) return failed('invalid-manifest', bytes.error);
    const written = await this.writeOnce(['runs', `${runId}.json`], bytes.value, runId);
    return written.ok ? succeeded({ runId, manifest }) : written;
  }

  private async readOwnManifest(runId: string): Promise<StoreResult<Uint8Array>> {
    const located = await confine(this.root, ['runs', `${runId}.json`], true);
    if (!located.ok) return failed(located.reason === 'missing' ? 'missing' : located.reason, located.message);
    let read;
    try {
      read = await boundedRead(located.path, MANIFEST_LIMITS.maxBytes);
    } catch (error) {
      return failed('io', describeError(error));
    }
    if (read.state !== 'read') return failed('io', `run manifest unreadable (${read.state})`);
    if (sha256Hex(read.bytes) !== runId) return failed('integrity-mismatch', 'run manifest bytes do not match the run id');
    return succeeded(read.bytes);
  }

  async readRun(runId: string): Promise<StoreResult<PublishedRun>> {
    if (!isSha256Hex(runId)) return failed('invalid-ref', 'malformed run id');
    // Every layer is asked: a run that one has intact and another damaged is an error.
    let bytes: Uint8Array | null = null;
    for (const layer of [this, ...this.bases]) {
      const found = await layer.readOwnManifest(runId);
      if (found.ok) bytes ??= found.value;
      else if (found.error.code !== 'missing') return found;
    }
    if (bytes === null) return failed('missing', 'no such file');
    const decoded = decodeJson(bytes, MANIFEST_LIMITS);
    if (!decoded.ok) return failed('invalid-manifest', `run manifest does not decode: ${decoded.error.code}`);
    const parsed = AnyRunManifest.safeParse(decoded.value);
    if (!parsed.success) return failed('invalid-manifest', 'run manifest does not match its schema');
    const checked = await this.checkManifest(parsed.data);
    if (!checked.ok) return checked;
    if (checked.value !== runId) return failed('not-canonical', 'run manifest is not stored in canonical form');
    return succeeded({ runId, manifest: parsed.data });
  }

  async listRuns(): Promise<StoreResult<readonly string[]>> {
    const all = new Set<string>();
    for (const layer of [this, ...this.bases]) {
      const own = await layer.listOwnRuns();
      if (!own.ok) return own;
      for (const id of own.value) all.add(id);
    }
    return succeeded([...all].sort());
  }

  private async listOwnRuns(): Promise<StoreResult<readonly string[]>> {
    const located = await confine(this.root, ['runs'], false);
    if (!located.ok) return failed('path-escape', located.message);
    try {
      const names = await readdir(located.path);
      return succeeded(
        names
          .filter((name) => /^[0-9a-f]{64}\.json$/.test(name))
          .map((name) => name.slice(0, 64)),
      );
    } catch (error) {
      return failed('io', describeError(error));
    }
  }

  async dispose(): Promise<void> {
    for (const temp of [...this.ownedTemps]) {
      await this.removeTemp(temp);
    }
  }
}

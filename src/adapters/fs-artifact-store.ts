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
import { boundedRead, confine, describeError, errorCode, withRetry } from './fs-common.js';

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
}

export class FsArtifactStore implements ArtifactStore {
  private readonly root: string;
  private readonly maxObjectBytes: number;
  private readonly ownedTemps = new Set<string>();

  private readonly writable: boolean;

  private constructor(root: string, maxObjectBytes: number, writable: boolean) {
    this.root = root;
    this.maxObjectBytes = maxObjectBytes;
    this.writable = writable;
  }

  /** Opens (creating if needed) a store rooted at `workspace`. */
  static async open(workspace: string, options: FsArtifactStoreOptions = {}): Promise<FsArtifactStore> {
    await mkdir(workspace, { recursive: true });
    const root = await realpath(workspace);
    for (const dir of [['objects', 'raw', 'sha256'], ['objects', 'canonical', 'sha256'], ['runs'], ['tmp']]) {
      const checked = await confine(root, dir, false);
      if (!checked.ok) {
        throw new Error(`store layout refused: ${checked.message}`);
      }
      await mkdir(path.join(root, ...dir), { recursive: true });
    }
    return new FsArtifactStore(root, options.maxObjectBytes ?? MAX_STORED_OBJECT_BYTES, true);
  }

  /** Opens an existing store for reading: nothing is created, and every write is refused. */
  static async openReadOnly(workspace: string, options: FsArtifactStoreOptions = {}): Promise<FsArtifactStore> {
    const root = await realpath(workspace);
    for (const dir of [['objects'], ['runs']]) {
      const checked = await confine(root, dir, false);
      if (!checked.ok) throw new Error(`store layout refused: ${checked.message}`);
      if (!(await stat(checked.path).then((i) => i.isDirectory(), () => false))) throw new Error(`not a workspace: no directory ${dir.join('/')}`);
    }
    return new FsArtifactStore(root, options.maxObjectBytes ?? MAX_STORED_OBJECT_BYTES, false);
  }

  get rootPath(): string {
    return this.root;
  }

  private objectSegments(ref: ArtifactRef): readonly string[] {
    return ['objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256];
  }

  private async writeOnce(segments: readonly string[], bytes: Uint8Array, digest: string): Promise<StoreResult<true>> {
    if (!this.writable) return failed('io', 'the store is open for reading only');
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
      } catch (error) {
        if (errorCode(error) !== 'EEXIST') {
          return failed('io', `publishing ${segments.join('/')}: ${describeError(error)}`);
        }
        // Already published (repeated or concurrent write): it must be intact.
        const existing = await this.readVerified(segments, bytes.byteLength, digest);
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

  private async readVerified(segments: readonly string[], size: number, digest: string): Promise<StoreResult<Uint8Array>> {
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

  async readRun(runId: string): Promise<StoreResult<PublishedRun>> {
    if (!isSha256Hex(runId)) return failed('invalid-ref', 'malformed run id');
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
    const decoded = decodeJson(read.bytes, MANIFEST_LIMITS);
    if (!decoded.ok) return failed('invalid-manifest', `run manifest does not decode: ${decoded.error.code}`);
    const parsed = AnyRunManifest.safeParse(decoded.value);
    if (!parsed.success) return failed('invalid-manifest', 'run manifest does not match its schema');
    const checked = await this.checkManifest(parsed.data);
    if (!checked.ok) return checked;
    if (checked.value !== runId) return failed('not-canonical', 'run manifest is not stored in canonical form');
    return succeeded({ runId, manifest: parsed.data });
  }

  async listRuns(): Promise<StoreResult<readonly string[]>> {
    const located = await confine(this.root, ['runs'], false);
    if (!located.ok) return failed('path-escape', located.message);
    try {
      const names = await readdir(located.path);
      return succeeded(
        names
          .filter((name) => /^[0-9a-f]{64}\.json$/.test(name))
          .map((name) => name.slice(0, 64))
          .sort(),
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

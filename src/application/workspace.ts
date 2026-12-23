// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Where a command finds its runs and where it publishes (M1d, M3, M6): one
 * workspace, or workspaces that are only read with one output. Nothing is
 * written in the tracked source tree.
 */
import { realpath } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { FsArtifactStore, isInside, realPlace, type StoreLayers } from '../adapters/index.js';

/** One directory for both, or existing ones to read with one to write. */
export type WorkspaceLocation = string | StoreLayers;

/** Package root: two levels above this module in both src/ and dist/. */
export function packageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
}

function inside(parent: string, child: string): boolean {
  const norm = (p: string): string => (process.platform === 'win32' ? p.toLowerCase() : p);
  return isInside(norm(parent), norm(child));
}

/** The directory a command writes in; null when it has none. */
export const outputOf = (location: WorkspaceLocation): string | null => (typeof location === 'string' ? location : location.output);

/** Every directory of the location. */
export const directoriesOf = (location: WorkspaceLocation): readonly string[] => (typeof location === 'string' ? [location] : [...location.bases, ...(location.output === null ? [] : [location.output])]);

/** Null when what is written lies outside the tracked source tree (or under `.stratovigil/`) and outside what is only read; otherwise the problem. */
export async function workspaceProblem(location: WorkspaceLocation): Promise<{ code: string; message: string } | null> {
  const output = outputOf(location);
  if (output === null) return null;
  const root = await realpath(packageRoot());
  const place = await realPlace(output);
  if (inside(root, place) && !inside(path.join(root, '.stratovigil'), place)) {
    return { code: 'workspace-in-source', message: 'the workspace must be outside the source tree (or under .stratovigil/)' };
  }
  // Before anything is written there, a record of the operation included.
  for (const base of typeof location === 'string' ? [] : location.bases) {
    const read = await realPlace(base);
    if (inside(read, place) || inside(place, read)) return { code: 'output-in-base', message: 'the directory to write in and one that is only read hold one another' };
  }
  return null;
}

export type OpenedWorkspace = { readonly ok: true; readonly store: FsArtifactStore } | { readonly ok: false; readonly outcome: { readonly kind: 'store-error'; readonly stage: 'workspace'; readonly issues: readonly [{ readonly code: string; readonly message: string }] } };

/**
 * Opens the store of a command. `read` creates nothing and refuses every
 * write; `write` needs a place for new files, and says so before any work.
 */
export async function openWorkspace(location: WorkspaceLocation, mode: 'read' | 'write'): Promise<OpenedWorkspace> {
  const refused = (code: string, message: string): OpenedWorkspace => ({ ok: false, outcome: { kind: 'store-error', stage: 'workspace', issues: [{ code, message }] } });
  if (mode === 'write' && outputOf(location) === null) return refused('no-output', 'the command publishes a run, and no directory to write in is named');
  try {
    if (typeof location === 'string') return { ok: true, store: await (mode === 'write' ? FsArtifactStore.open(location) : FsArtifactStore.openReadOnly(location)) };
    return { ok: true, store: await FsArtifactStore.openLayered(mode === 'write' ? location : { ...location, output: null }) };
  } catch {
    return refused('not-a-workspace', mode === 'write' ? 'a workspace to read or the directory to write in cannot be opened' : 'the workspace cannot be opened for reading');
  }
}

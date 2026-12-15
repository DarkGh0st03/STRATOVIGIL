// SPDX-License-Identifier: AGPL-3.0-or-later
/** Workspace placement rule shared by the commands that write a workspace (M1d, M3). */
import { realpath } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

/** Package root: two levels above this module in both src/ and dist/. */
export function packageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
}

function inside(parent: string, child: string): boolean {
  const norm = (p: string): string => (process.platform === 'win32' ? p.toLowerCase() : p);
  const relative = path.relative(norm(parent), norm(child));
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

/** Null when the workspace lies outside the tracked source tree (or under `.stratovigil/`); otherwise the problem. */
export async function workspaceProblem(workspace: string): Promise<{ code: string; message: string } | null> {
  const root = await realpath(packageRoot());
  const resolved = path.resolve(workspace);
  let probe = resolved;
  let suffix = '';
  for (;;) {
    try {
      probe = path.join(await realpath(probe), suffix);
      break;
    } catch {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      suffix = path.join(path.basename(probe), suffix);
      probe = parent;
    }
  }
  if (inside(root, probe) && !inside(path.join(root, '.stratovigil'), probe)) {
    return { code: 'workspace-in-source', message: 'the workspace must be outside the source tree (or under .stratovigil/)' };
  }
  return null;
}

// SPDX-License-Identifier: AGPL-3.0-or-later
/** `--flag value` pairs: exactly these flags, each once. */
export function flagsOf(args: readonly string[], names: readonly string[]): ((name: string) => string) | null {
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const [flag = '', value = ''] = args.slice(i, i + 2);
    if (!names.includes(flag) || values.has(flag) || value === '' || value.startsWith('--')) return null;
    values.set(flag, value);
  }
  return values.size === names.length ? (name) => values.get(name) ?? '' : null;
}

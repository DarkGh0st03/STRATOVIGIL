// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Builds the image of the confined profile.
 *
 *   node tools/confined/build-image.mjs pull          downloads the pinned base image
 *   node tools/confined/build-image.mjs build <out>   compiles, builds and checks the image
 *
 * `build` downloads the production packages the lockfile names (npm checks
 * their digests) and nothing else. <out> must not exist; it receives
 *   image.json     id of the image, digests, versions
 *   content.json   path and digest of every file below /app, read back from the image
 *   sbom.cdx.json  the packages of the image; the base image is named by digest only
 * Only the content is compared: two builds of the same commit can give images
 * with different ids.
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const dockerfile = path.join(here, 'Dockerfile');
/** What the image holds besides the production packages. */
const COPIED = ['dist', 'package.json', 'package-lock.json', 'LICENSE', 'NOTICE'];

/** @param {string} text @returns {unknown} */
const parseJson = (text) => JSON.parse(text);

/** @param {string} command @param {string[]} args @param {string} [cwd] */
function run(command, args, cwd = root) {
  const { status, stdout, stderr, error } = spawnSync(command, args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  if (status !== 0) throw new Error(`${path.basename(command)} ${args.slice(0, 3).join(' ')} failed: ${error?.message ?? stderr}`);
  return stdout;
}

/** npm of the running Node.js, without a shell. @param {string[]} args @param {string} cwd */
function npm(args, cwd) {
  const prefix = path.dirname(process.execPath);
  const cli = [path.join(prefix, 'node_modules'), path.join(prefix, '..', 'lib', 'node_modules')].map((d) => path.join(d, 'npm', 'bin', 'npm-cli.js')).find((f) => existsSync(f));
  if (cli === undefined) throw new Error('npm of this Node.js installation was not found');
  return run(process.execPath, [cli, ...args], cwd);
}

/** @param {unknown} value @returns {value is string} */
const isId = (value) => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);

/** The base image, as the Dockerfile pins it. @param {string} text */
export function baseImage(text) {
  const names = [...text.matchAll(/^FROM (\S+)/gm)].map((m) => m[1] ?? '');
  const [name] = names;
  if (names.length !== 1 || name === undefined || !/@sha256:[0-9a-f]{64}$/.test(name)) throw new Error('the Dockerfile must have one base image, pinned by digest');
  return name;
}

/**
 * Builds the image of a context. It is named by the id that the engine uses: an
 * engine with the containerd image store names an image by the digest of its
 * manifest, one with the older store by that of its configuration. The metadata
 * of the build have this id as `containerimage.digest`, while the file of
 * `--iidfile` can have the other digest. When the engine does not answer with
 * exactly this image, the image is removed and nothing is returned.
 * @param {(args: string[]) => string} docker @param {string} context @param {string} metadata a new file @param {string} label
 */
export function makeImage(docker, context, metadata, label) {
  docker(['build', '--quiet', '--network', 'none', '--pull=false', '--provenance=false', '--metadata-file', metadata, '--label', label, '--file', dockerfile, context]);
  const { 'containerimage.digest': image, 'containerimage.config.digest': configuration } = /** @type {Record<string, unknown>} */ (parseJson(readFileSync(metadata, 'utf8')));
  try {
    if (!isId(image)) throw new Error('the build did not say which image it made');
    const [seen] = /** @type {{ Id: string, Size: number }[]} */ (parseJson(docker(['image', 'inspect', image])));
    if (seen?.Id !== image) throw new Error('the engine knows the image by another id');
    return { image, bytes: seen.Size };
  } catch (error) {
    // Either digest is of this build. An earlier build of the same content may have it too, and is then made again.
    for (const id of [image, configuration].filter(isId)) {
      try { docker(['image', 'rm', id]); } catch { /* the engine does not know it by this one */ }
    }
    throw error;
  }
}

/** Path and digest of every file below a directory. @param {string} directory @returns {Record<string, string>} */
export function contentOf(directory) {
  const files = readdirSync(directory, { recursive: true, withFileTypes: true }).filter((e) => !e.isDirectory()).map((e) => {
    const file = path.join(e.parentPath, e.name);
    if (!e.isFile()) throw new Error(`${file} is a link or a special file`);
    return /** @type {const} */ ([path.relative(directory, file).split(path.sep).join('/'), createHash('sha256').update(readFileSync(file)).digest('hex')]);
  });
  return Object.fromEntries(files.sort(([a], [b]) => (a < b ? -1 : 1)));
}

/** A module of the confined profile, from the build. @param {string} name @returns {Promise<unknown>} */
const compiled = (name) => import(pathToFileURL(path.join(root, 'dist', 'application', 'confinement', name)).href);

/** Fills the build context. @param {string} context */
function fill(context) {
  mkdirSync(context);
  for (const name of ['package.json', 'package-lock.json', '.npmrc']) cpSync(path.join(root, name), path.join(context, name));
  npm(['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], context);
  const sbom = npm(['sbom', '--package-lock-only', '--omit=dev', '--sbom-format', 'cyclonedx', '--sbom-type', 'application'], context);
  rmSync(path.join(context, '.npmrc'));
  rmSync(path.join(context, 'node_modules', '.bin'), { recursive: true, force: true }); // links to commands no run uses
  for (const name of COPIED) cpSync(path.join(root, name), path.join(context, name), { recursive: true });
  // The modes of the image do not depend on the umask of this computer.
  for (const entry of readdirSync(context, { recursive: true, withFileTypes: true })) chmodSync(path.join(entry.parentPath, entry.name), entry.isDirectory() ? 0o755 : 0o644);
  chmodSync(context, 0o755);
  return sbom;
}

/** @param {string} out */
async function build(out) {
  if (existsSync(out)) throw new Error(`${out} exists`);
  const base = baseImage(readFileSync(dockerfile, 'utf8'));
  // Compiled again, because the compiler leaves files of deleted sources behind.
  rmSync(path.join(root, 'dist'), { recursive: true, force: true });
  npm(['run', 'build'], root);
  const staging = /** @type {typeof import('../../src/application/confinement/staging.js')} */ (await compiled('staging.js'));
  const profile = /** @type {typeof import('../../src/application/confinement/profile.js')} */ (await compiled('profile.js'));
  const distribution = await staging.distributionDigest(root);

  const scratch = mkdtempSync(path.join(tmpdir(), 'stratovigil-image-'));
  let image = '';
  try {
    const context = path.join(scratch, 'context');
    const sbom = fill(context);
    const made = makeImage((args) => run('docker', args), context, path.join(scratch, 'metadata.json'), `${profile.DISTRIBUTION_LABEL}=${distribution}`);
    image = made.image;

    // What the image really holds, not what was sent to the build.
    const container = run('docker', ['create', '--pull', 'never', '--network', 'none', image]).trim();
    const readBack = path.join(scratch, 'app');
    try {
      run('docker', ['cp', `${container}:/app`, readBack]);
    } finally {
      run('docker', ['rm', container]);
    }
    const content = contentOf(readBack);
    if (JSON.stringify(content) !== JSON.stringify(contentOf(context))) throw new Error('the image does not hold the files it was built from');
    if ((await staging.distributionDigest(readBack)) !== distribution) throw new Error('the image does not hold this build');

    mkdirSync(out, { recursive: true });
    const contentText = `${JSON.stringify(content, null, 1)}\n`;
    writeFileSync(path.join(out, 'content.json'), contentText);
    writeFileSync(path.join(out, 'sbom.cdx.json'), sbom);
    const description = {
      image, base, distribution,
      contentSha256: createHash('sha256').update(contentText).digest('hex'),
      files: Object.keys(content).length,
      node: run('docker', ['run', '--rm', '--pull', 'never', '--network', 'none', image, '--version']).trim(),
      bytes: made.bytes,
    };
    writeFileSync(path.join(out, 'image.json'), `${JSON.stringify(description, null, 2)}\n`);
    return description;
  } catch (error) {
    if (image !== '') spawnSync('docker', ['image', 'rm', image]);
    throw error;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [command, out] = process.argv.slice(2);
  try {
    if (command === 'pull') run('docker', ['pull', '--quiet', baseImage(readFileSync(dockerfile, 'utf8'))]);
    else if (command === 'build' && out !== undefined) process.stdout.write(`${JSON.stringify(await build(path.resolve(out)), null, 2)}\n`);
    else {
      process.stderr.write('usage: node tools/confined/build-image.mjs pull | build <out>\n');
      process.exitCode = 2;
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}

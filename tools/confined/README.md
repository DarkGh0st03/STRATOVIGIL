# Confined profile: image and proof

Builds the image in which the product's commands run without network,
credentials or write access to their inputs, and shows on this computer that
the profile holds. What the profile guarantees, and what it does not, is in
[CONFINED_PROFILE.md](../../docs/phase-08/m6/CONFINED_PROFILE.md).

## Requirements

Docker Engine 28 or later, or Docker Desktop with Linux containers, the Node.js
version of this repository, 1 GiB of free memory and 1 GiB of disk. `npm ci
--ignore-scripts` must have run in this repository.

## Use

```sh
node tools/confined/build-image.mjs pull                # downloads the pinned base image
node tools/confined/build-image.mjs build /tmp/image    # compiles, builds, reads the image back
node tools/confined/prove.mjs run /tmp/image/image.json /tmp/report.json
```

`build` also downloads the production packages of the lockfile. The first step
that starts a container, and every one after it, uses no network. The proof
takes about a minute and exits with 0 only when every check passed.

`node tools/confined/prove.mjs all <directory>` does the three steps at once and
leaves `image/` and `report.json` in the directory.

One command under the profile:

```sh
node dist/application/confinement/main.js --image "$(node -p 'require("/tmp/image/image.json").image')" \
  --records /tmp/records --new-workspace /tmp/workspace-1 \
  ingest --fixture test/fixtures/m3/t1b --config test/fixtures/m3/t1b/ingest-config.json
```

`--help` lists the commands and the exit codes.

## Files

| File | Role |
| --- | --- |
| `Dockerfile` | the image: pinned base, compiled product, production packages |
| `build-image.mjs` | fills the build context, builds, compares the image with it, writes the description, the content list and the package list |
| `prove.mjs` | refusals, isolation, bounds, equality with native runs, cost |
| `probe.mjs` | what runs inside the container during the proof |

A wrapper that is killed leaves its container behind. The next run names it.
Remove it with `docker rm -f <id>`; `docker ps -a --filter label=stratovigil.confined`
lists all of them.

# Confined profile

Status: first part, for the commands `ingest`, `validate`, `verify`, `inspect`
and `access-review`. It is a separate entry point,
`node dist/application/confinement/main.js`; the native commands are unchanged
and stay limited to controlled synthetic input. Verified on Linux with Docker
Engine 29. **Docker Desktop has not been tried.**

## What runs

A wrapper on the host starts one container for one command and waits for its
end. The sequence is fixed:

1. Every input is copied into a directory made for the run. Links, special
   files, repositories, label files, a home directory and the source tree are
   refused. So is `.git`, every name with a word that begins with `holdout`
   (the directory of the holdout is named `holdout`), and everything below a
   directory with such a name, wherever a link to it is. A workspace is accepted
   only when each file has the content its name says. Records and results may
   not go into an input.
2. The container is created with every setting written out, from the local image
   that the image build described in `image.json` after it had read the files
   back. It is named by its id, so an image made from it is another image. The
   image must be of the product build that runs the wrapper.
3. The engine is asked what it will apply. The answer is compared with the
   profile, setting by setting. Every setting the profile does not name must be
   empty. **Any difference, also in a setting this build does not know, ends the
   run before it starts.** Names, times and places of the engine's own files are
   not settings; the comparison has a closed list of them.
4. The container runs. The wrapper stops it at the time limit, when the
   workspace or an output stream passes its bound, or when it is interrupted.
5. The engine is asked again. The settings must be the same, the end must be an
   ordinary exit, and the client that carried the output must have ended with
   the exit code of the container.
6. What the command wrote is read after the container has ended. Each file must
   belong to a workspace and have the content its name says, or be the record of
   the command that ran ([STORE_LAYERS.md](STORE_LAYERS.md)); no given file may be
   missing, and the one published run must be complete. Only then does the new
   workspace appear.
7. The record is written on the host, in a directory no container sees.

No option skips a step. Without an engine nothing runs, and no native run takes
its place.

## Settings

| Setting | Value |
| --- | --- |
| network | none; only the loopback interface |
| root file system | read-only |
| user | the caller, or 10001 where the caller is root or the host has no user ids; never root |
| capabilities, privileges | none; `no-new-privileges`; the engine's built-in seccomp filter |
| namespaces | own processes, own cgroup view, no shared memory |
| `/tmp` | 64 MB in memory, no program can be started from it |
| memory, swap | 1 GB, none |
| CPUs, processes | 2, 128 |
| time | 300 s, by the wrapper; 600 s of CPU time for each process, by the kernel |
| standard output and error | 16 MB each |
| added to the workspace | 512 MB and 50 000 files, by the wrapper; 512 MB for each single file, by the kernel |
| environment | `PATH` and `NODE_VERSION` of the image, `HOME=/tmp`, `STRATOVIGIL_PROFILE` and `STRATOVIGIL_IMAGE` with the names of the profile and the image; what a process says from them is a statement, not evidence |
| mounts | the copied inputs at `/in`, read-only; the new workspace at `/workspace` |

## Results

| Exit code | Meaning |
| --- | --- |
| that of the command | the command ended by itself |
| 64 | wrong arguments |
| 65 | an input cannot be given to a run (or the command rejected it) |
| 69 | the profile could not be applied; nothing was started |
| 74 | the results could not be written (or the command reported a store error) |
| 75 | stopped by a bound, or ended abnormally |
| 76 | a verification was completed and its status is `FAILED`; its run is in the new workspace |

None of them is a verdict. A stopped run leaves no workspace and prints none of
the output of the command, so it cannot be mistaken for a rejection. The record
of such a run names the ending: `timeout`, `out-of-memory`, `output-limit`,
`interrupted`, `killed`, `output-lost`, `unusable-output`, or `lost` when the
engine stopped answering after the start. A `lost` run has no settings in its
record.

Characters that direct a terminal or hide text are printed as `\u` escapes. In
JSON the value stays the same.

The record (`stratovigil.confinement-record/v0.1`) holds the profile and its
digest, the image with the digest of its files as the image build read them,
the settings the engine reported and their digest, the
engine, the digests of the inputs, the published run, the ending and the time. A
refusal has a schema of its own and lists the differences. The file name is the
digest of its content.

Confinement is not part of a semantic digest. A confined and a native run of the
same input give the same one; the proof checks this for the four T1 scenarios.

## Image

One Dockerfile with one base image, pinned by digest. The build context is
filled by a script with the compiled product, the production packages that the
lockfile names, and the licence files. No test, fixture, history or development
package is in it. The build itself runs no command and has no network.
Afterwards the files are read back from the image and compared with the context.

Two builds of the same commit have the same content list and different image ids.
The package list covers the npm packages. The packages of the base image are
identified by its digest only; their licences and vulnerabilities have not been
reviewed.

## Proof

`tools/confined/prove.mjs` runs on a real engine; it is not part of `npm test`,
which covers the comparison, the endings and the handling of files with an
engine that starts nothing.

| Part | What is shown |
| --- | --- |
| refusals | 34 changed settings, one at a time, a missing image, an image of another build and an image made from ours: nothing starts |
| isolation | no name, no outside address, no metadata service and no listener on the host is reached, while the host reaches that listener; inputs, root and application cannot be written; a label file next to the mounted directories is not found; no variable of the caller arrives |
| bounds | memory, time, CPU time, processes, workspace size also through deleted files, number of files, output, `/tmp`, interruption |
| failure of the wrapper | the container of a killed wrapper is named by the next run and not used |
| equality | same digests and same exposed result as native runs |

## Hostile and large inputs

`tools/confined/campaign.mjs` gives the commands synthetic inputs that are
hostile, forged or large, natively and confined. `inputs.mjs` says how each must
end. A case for a command that this build does not have is named as not run.

| Part | What is shown |
| --- | --- |
| hostile inputs | 38 cases (members given twice, bytes that are not UTF-8, deep nesting, sizes past a bound, slow patterns, markup and control characters): each ends as expected, in the same way natively and confined, and the output does not repeat the hostile text, except a statement id, which comes back with its control characters escaped |
| forged results | 6 cases: the verifier fails each result of `validate` that was changed together with every digest that names it, and accepts the one that was not changed |
| stopped runs | `validate` and `verify` with 21 bounds of time, memory, files and size: each leaves its whole result or none |
| large inputs | same digests and same answer natively and confined |

One run on Linux with 4 CPUs and Docker Engine 29.10.1, three measurements each,
median of the wall time of the whole command, highest peak of resident memory:

| Roles added to T1a | Input | Command | Native | Confined | Peak, confined |
| --- | --- | --- | --- | --- | --- |
| 0 | 18 kB | `ingest` / `validate` / `verify` | 0.5 / 0.8 / 0.8 s | 1.5 / 1.8 / 1.7 s | 146 MB |
| 100 | 0.3 MB | `ingest` / `validate` / `verify` | 1.7 / 1.4 / 1.5 s | 3.3 / 3.3 / 3.3 s | 165 MB |
| 750 | 2.1 MB | `ingest` / `validate` / `verify` | 10 / 6.6 / 6.5 s | 15 / 12 / 12 s | 286 MB |
| 1200 | 3.3 MB | `ingest` | 15 s | 22 s | 243 MB |

In this build a snapshot of 850 added roles is ingested and then refused by
`validate`, and 5000 added roles are refused by `ingest`; both end with 74. So
does a command that cannot write a file; it leaves no result.

## Limits

- **`validate` and `verify` get a private copy of the workspace, writable for
  them.** The original is never mounted, and a missing or altered file makes the
  run unusable, but inside the container the input is not read-only. That needs a
  store that reads one directory and writes another, which does not exist yet.
- The record is not signed. Whoever can write to the host can forge it.
- An administrator of the host, a compromised engine and an escape through the
  kernel are outside the guarantee.
- The bound on the workspace is measured five times a second. A process can pass
  it for a moment, and a bind mount has no quota. A file that is deleted while
  open has no name to be counted by, so the wrapper also watches the free space
  of the disk and adds up what it loses from one measure to the next: a run is
  stopped at 256 MB more than the bound. Until then such a file is not noticed.
  It is not noticed either while another program frees space as fast as the file
  grows, and a run can be stopped because another program fills the disk.
- The wrapper trusts `image.json`. Whoever can change that file can name another
  image with the right label.
- When the wrapper is killed, only the CPU time stays bounded. A container that
  waits stays until someone removes it.
- The heap bound of the evaluator worker is not exact. With one pattern of
  allocation Node.js 26.14.0 did not stop a worker at its bound; the memory limit
  of the container did. Without the profile only the deadline of the evaluator is
  left in such a case.
- Inputs of more than 1200 added roles were not measured under the profile. The
  peak memory of a run is in the manifest it publishes, as the process reports it,
  not in the record.
- On an engine that adds variables to every container, for example through a proxy
  setting of the client, the run is refused.

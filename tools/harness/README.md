# Experiment harness

Runs the unmodified Prowler App on an isolated Docker network, answers its AWS
calls from a stored fixture, and decides whether the run may be used. The rules
and their limits are in
[HARNESS_VALIDITY.md](../../docs/phase-08/m7a/HARNESS_VALIDITY.md).

No AWS account and no real credential is involved. The harness is a development
tool: the product does not import it.

## Requirements

Linux with Docker Engine 28 or later and Compose 2.24 or later, the Node.js
version of this repository, about 6 GiB of free memory and 12 GiB of disk.
A run takes 5 to 8 minutes on 4 CPUs.

## Use

```sh
node tools/harness/run.mjs pull                     # the only step that uses the network
node tools/harness/run.mjs replay /tmp/run-1        # one replay
node tools/harness/gate.mjs /tmp/run-1              # VALID or INVALID, with reasons
node tools/harness/run.mjs replay /tmp/run-2
node tools/harness/compare.mjs /tmp/run-1 /tmp/run-2  # same UTC day only
```

The output directory must not exist. `gate.mjs` and `compare.mjs` exit with 0
only for VALID and IDENTICAL; only VALID runs are compared. A run that was killed leaves its containers
behind, and the next one refuses to start; remove them with
`docker compose -p stratovigil-harness down -v`.

`run.mjs record <out> <fixture>` runs the same stack against the Moto emulator
and writes a new fixture. A new fixture is a new input: it needs new digests in
the protocol (`run.mjs files` prints them) and a review of the expected values.

## Files

| File | Role |
| --- | --- |
| `run.mjs` | starts the stack, shows isolation, scans, collects the raw results |
| `gate.mjs` | validity of a run and evidence of a scenario |
| `compare.mjs` | comparison of two runs from the raw answers |
| `fixture.mjs` | fixture format: check, build, remove one operation |
| `protocol.v0.1.json` | pinned images, versions and files, declared failure and probe targets |
| `expected.v0.1.json` | expected calls and sizes of the results |
| `compose.yml` | the isolated stack |
| `container/` | what runs inside the containers: hook, driver, seed, probe |
| `fixture/` | stored answers, with provenance and digest for each |

## Tests

`npm test` covers the gate, the comparison, the fixture format, the refusals of
the runner and the part of the hook that needs only Python. The rest of the hook
is tested against the botocore and aiobotocore of the pinned image:

```sh
docker run --rm --network none --pull never \
  -v "$PWD/tools/harness/container:/sv/container:ro" -v "$PWD/test/harness:/sv/test:ro" \
  --entrypoint sh "$(node -p "require('./tools/harness/protocol.v0.1.json').images.api")" \
  -c '../.venv/bin/python -B /sv/test/hook_botocore_test.py'
```

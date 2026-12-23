# Validity of the experiment harness (M7a)

`tools/harness/` runs the unmodified Prowler App against stored AWS answers. This
page says when such a run may be used, and what a valid run does not show.
[tools/harness/README.md](../../../tools/harness/README.md) has the commands.

## Why a gate

Prowler reports a scan as completed when AWS answers are missing, and its API
does not expose the synchronisations that failed. A run with a hole in its
evidence looks like a complete one. The gate therefore reads what the run left
behind: the call log, the database, and the settings Docker reports.

## Two verdicts, neither about a permission

| Verdict | About | Meaning |
| --- | --- | --- |
| `VALID` / `INVALID` | one run | the run happened as the protocol declares, or not |
| `EVALUABLE` / `NOT-EVALUABLE` | one scenario in a valid run | the evidence it depends on was collected as its profile declares, or not |

None of them is `UNKNOWN`, `VALIDATED` or `REFUTED`. An invalid run has no
result at all.

## What makes a run INVALID

| Code | When |
| --- | --- |
| `incomplete` | an output is missing, changed or added after the end; the digest list, which is written last, is absent |
| `protocol` | an image, version, mounted file or the query set differs from its pin |
| `plugin` | the APOC plugin differs before the run, after it, or as loaded by the database |
| `isolation` | the probe reached something outside, or did not reach what it must reach |
| `container` | a published port, another network, a writable project file, a host mount, a credential variable, a restart |
| `fixture` | the fixture has a problem, or is not the one the run used |
| `call-log` | the log is missing, empty, cut or unreadable; an answer is not in the fixture |
| `hook-error` | the hook failed or could not be installed |
| `unmapped` | one call, in any task, had no stored answer |
| `call-count` | a task called an operation more or fewer times than declared |
| `task`, `scan` | a task or scan is missing, repeated or not successful |
| `sync` | the failed synchronisations are not exactly the declared ones, for the declared cause |
| `results` | the findings, the query results, their parameters or the inventory do not have the expected size |

The pins are in `protocol.v0.1.json`, the expected calls and results in
`expected.v0.1.json`. They were taken from an earlier experiment, before the
first run of this harness, and are not changed to match a result.

## Expected results

Prowler can also return empty or partial results without an error. The gate
therefore requires:

- the expected number of findings for each check and status, 2944 in all;
- for each of the 20 queries with a result, the expected number of nodes and
  relationships, and HTTP 404, which here means "no result", for the other 82;
- the expected number of nodes of each of the 11 inventory kinds;
- a graph that says it is not truncated and holds as many nodes as it declares;
- the declared query parameters. The address is computed from the fixture: the
  first public address, in order, among the stored instances.

These are sizes. The gate does not compare the properties of a node or the
resource of a finding with an expected value; the comparison of two runs does
compare them with each other.

One synchronisation is declared as failed, `ecr:image_layers`: it needs an
operation the emulator lacks. The gate checks the exception, the error code, the
operation and the provenance of the stored answer. The name alone would accept
another failure of the same step.

## Isolation

- The containers share a Docker network that is internal and whose gateway is
  isolated. An internal network alone leaves the host reachable.
- In every run, before the scan and after it, a probe in the worker tries to
  resolve an AWS name, call AWS STS, open connections to public addresses and
  to the instance metadata address, and reach a listener opened for the purpose
  on the host. It must also reach the database, and the host must reach its own
  listener. Without these a broken probe would look like isolation.
- No scan starts when the first probe fails.
- Images are pinned by digest and never downloaded by a run.
- The AWS keys Prowler receives are the fixed strings used with emulators.

## The hook

A `sitecustomize.py`, mounted read-only and loaded through `PYTHONPATH`, answers
every botocore and aiobotocore call before a request is sent. No Prowler or
Cartography file changes. It fails closed: a wrong mode or an unreadable fixture
ends the process, and a call without a stored answer gets an error that the gate
finds in the log.

Its tests in the pinned image compare, for each AWS protocol and for synchronous
and asynchronous clients, the answer of the hook with the answer botocore gives
for the same HTTP response from a local server.

## Provenance of the stored answers

| Provenance | Origin | Acquisition state |
| --- | --- | --- |
| `recorded` | the emulator | `ok`, `access-denied`, `not-found` or `error`, from the answer |
| `emulator-gap` | the emulator does not implement the operation | always `error` |
| `override` | written, for every request of one operation | from the answer |
| `hand-authored` | written for one request, with its reason | from the answer |

A gap is transported as `AccessDenied`, because that makes the caller degrade in
a repeatable way. It is not an AWS decision, and it never counts as a denied
collection. The fixture has one override: `ec2:DescribeRegions` answers with
`us-east-1` only. One answer is hand-authored, the list of RDS engine versions: it is
the recorded list without one entry, and the account has no database instance.
It keeps the HTTP headers of the original, so its `content-length` is that of the
longer list.

## Evidence of a scenario

A profile lists the operations a scenario depends on. For each it names the task
that must have asked, because the scan and the graph collect separately, and the
acquisition states that must occur: all of them, and no other. A deliberate
omission is declared by its state. The scenario is `EVALUABLE` only in a `VALID`
run. The report gives the states and the provenance of each piece of evidence,
because a hand-authored answer is `ok` too.

## Comparing two runs

`compare.mjs` works on the raw answers of the API. It sets aside the identifiers
the graph database assigns, the tenant and provider part of two internal labels,
and five fields of the finding rows (`first_seen_at`, `id`, `inserted_at`,
`scan_id`, `updated_at`). Everything else counts, including the direction and
the number of relationships.

Some checks print an age in days, so results change with the date although the
inputs do not. Two runs of different UTC days are `NOT-COMPARABLE`.

So are two runs of which one is `INVALID`: two empty or equally broken runs are
equal, and say nothing. The gate holds both to one protocol and one fixture.

The inventory lists at most 200 nodes of each kind. Only the findings exceed it in
the graph; all of them are compared from the database, by check, status and
resource.

## Observed runs

23 December 2026, Linux, 4 CPUs, Docker 29.10.1. The raw results are not in this
repository; anyone with Docker can repeat the runs with the committed fixture.

| Run | Gate | Observed |
| --- | --- | --- |
| two replays of the committed fixture | `VALID` twice | 1826 calls each, none unmapped; 13 tasks successful; the one declared failure; comparison `IDENTICAL` over 102 queries, 11 inventory lists and the findings |
| replay without the answers of `ec2:DescribeInstances` | `INVALID`: `unmapped`, `call-count`, `sync`, and `protocol` for the changed fixture | Prowler reported the scan as completed, at 100%, with the graph ready |
| replay on a network whose gateway is not isolated | no scan | the probe reached the host, the runner stopped before the scan |
| an image missing on the computer | no scan | nothing downloaded, nothing created |

## Limits

- The stored answers come from an emulator. They show nothing about how AWS
  answers, and an emulator error that looks like an AWS answer is stored as
  `recorded`.
- Record order decides between several answers to one request; the last one
  repeats.
- The probe tries a fixed list of targets. It supports the network settings,
  which are checked too, and is not a proof about every address. IPv6 is not
  probed; the gate requires a network without it.
- The gate trusts the computer it runs on. The digest list finds an incomplete
  or changed result, not one that was forged as a whole.
- The declared failed synchronisation leaves the image layers out of the graph.
  A scenario that depends on them is `NOT-EVALUABLE`.
- Not covered: whether the evidence that matters to a scenario is complete,
  scenario profiles, expected outcomes, and any comparison with Prowler's
  results. A valid run is a precondition of an experiment, not a result.

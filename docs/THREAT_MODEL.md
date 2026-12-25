# Threat model

What STRATOVIGIL protects, against whom, with which control, and what is left.
It is a model written by the developers. It is not an audit, a penetration test
or a certification.

The worst failure of this product is a wrong answer that looks sure: a
`REJECTED` that reassures without reason, or a `VALIDATED` that the evidence
does not support. Input that is incomplete by accident can cause it as well as
an attacker can.

## What is protected

| Asset | Why it matters |
| --- | --- |
| correctness of an outcome | a reader acts on it |
| evidence, results and reports | they hold account ids, ARNs and policies |
| link between a result and its inputs | without it a result can be moved to other evidence |
| host of the user | input files may be hostile |
| labels and protocol of a benchmark | a benchmark that saw its answers shows nothing |
| source, dependencies and build | everything above rests on them |

## Who is considered

**Considered:** someone who can influence the input, with names, tags, policy
text, malformed or very large files; someone who hands over an altered result;
a dependency that behaves badly; and evidence that is incomplete, old or
contradictory without anyone meaning it.

**Not considered:** an administrator of the host, a compromised kernel or
container engine, and a user who falsifies their own environment. Against them
nothing here holds.

The principal in a candidate path is part of the model. It is not an attacker of
the product, and no credential exists for it.

## Trust boundaries

| Boundary | What crosses it | Rule |
| --- | --- | --- |
| input to `ingest` | bundle, configuration, candidates | not trusted: bounded, strict, refused when ambiguous |
| product to evaluator | one simulated request | runs apart with bounds; its answer is checked and never completed |
| engine to verifier | a claim | not trusted: obtained again or not exposed |
| store to reader | objects, runs, records | the digest is checked at every read; who wrote it is not known |
| result to browser | imported names and texts | text only, no script, no remote reference |
| host to container | copies of the inputs | read-only, no network, no credentials |
| benchmark run to score | results, then labels | only the score reads labels, and only with an anchor |
| registry to build | packages | exact versions, integrity digests, no install scripts |

## Threats and controls

### A wrong outcome

| Threat | Control | What is left |
| --- | --- | --- |
| evidence missing, old or contradictory is taken as absence | coverage and freshness for each class; a relevant gap gives `UNKNOWN` | a bundle that calls itself complete and is not gives a false outcome |
| a request declares facts that cannot be true, or that contradict each other | engine and verifier each compare what is declared with the evidence, with what AWS documents that a key can hold, with the keys known to be about one thing, and, in a path, with the times and the session of the steps before; what cannot be true gives `UNKNOWN` | every other value is an assumption, shown with the result; the list of what a key can hold is written by hand, and a contradiction that it does not name is not found |
| not every state of the context is considered | regions are complete or the outcome is `UNKNOWN`; the verifier builds them again | keys that depend on each other in a way the product does not know vary each on its own, so a state that cannot occur may count |
| a request from a subnet is taken to use, or not to use, a VPC endpoint | engine and verifier each derive it from the evidence; what may lead elsewhere, such as an interface endpoint, a DNS override or a more specific route, gives `UNKNOWN` | the subnet is what the request declares, and that a list is complete is what the evidence says; whether security groups or network ACLs let the request pass is not evaluated |
| a bound is reached and taken as a refutation | reaching a bound gives `UNKNOWN` or an error | – |
| engine and verifier share an error | separate reasoning, conformance vectors that cite AWS documentation | the shared parts, and a wrong reading of the documentation in both |
| the evaluator differs from IAM | constructs known to be compared otherwise are refused ([EVALUATOR_CONDITION_LIMITS.md](phase-08/m2b/EVALUATOR_CONDITION_LIMITS.md)) | differences not yet known; nothing was compared with a real account |

### An altered result

| Threat | Control | What is left |
| --- | --- | --- |
| a claim or certificate is changed, with every digest that names it | `verify` obtains the claim again from the evidence | the altered evidence itself, when it is altered consistently |
| a verification is reused for another run or build | a record names run, inputs, configuration and build; otherwise it does not count | whoever can write the workspace can write a record. Verify a result that you were given yourself |
| a file replaces another through a link or a path | paths are confined, links refused, objects only created | a program that changes directories at the same moment |

Digests show that nothing changed since they were made. Nothing is signed.

### Hostile input

| Threat | Control | What is left |
| --- | --- | --- |
| ambiguous or malformed JSON | own decoder with bounds; repeated members and invalid text are refused | – |
| input made to use up time or memory | bounds on size, depth, count and combinations; evaluator with a deadline | natively the bounds of the worker are not a sandbox; use the confined profile |
| code in the evaluator or a dependency tries to reach files or the network | confined profile: no network, no credentials, read-only system | natively it has the rights of the user |
| imported exposure is written to pass for a conclusion of the product | it reaches no command that gives an outcome; its section says first that nothing was validated, its tool cannot carry the name of the product, and what the source says of itself is in quotation marks | the claims themselves may be false, and they are shown |
| script or markup in a name | reports escape every text, hold no script and forbid any by policy; printed control characters are escaped | deceptive but ordinary text stays readable |

### Disclosure

| Threat | Control | What is left |
| --- | --- | --- |
| a report shows more than needed | no policy documents, condition values or context values | it shows ARNs, account ids and policy names, and parts of a network, such as ids, address blocks or DNS names, when they are why the outcome is `UNKNOWN`; the digest of a domain with few values does not hide them: treat it as confidential |
| a secret enters the repository | the whole history is scanned in continuous integration; only synthetic data | what the scanner does not recognise |
| the product contacts a cloud | no AWS client and no collector exist; tests look for a connection in the source of every module and in the commands while they run | the client of the container engine talks to that engine; in a native run the delivered packages could open a connection, and the tests saw only that they did not in the runs tried |

### A benchmark that shows nothing

| Threat | Control | What is left |
| --- | --- | --- |
| the product sees the labels | only one module reads them; the confined profile refuses them for every other command | labels are recognised by the names of their files and of their directory, so others pass; and people: whoever wrote the rules may know the cases |
| a run is repeated until it looks good | digests anchored in a repository before and after the run | the anchor does not show runs that nobody recorded |
| the baseline is asked less than the product, so that the product looks better | the baseline asks the same requests, each step alone; the evidence that a path needs is asked for one by one before a run counts | both share the classifier, the verifier and the rules for one step, and an error there does not show in the comparison |
| incomplete runs count as results | a gate decides validity before any label is opened | – |

No benchmark was run, so these controls were tried on invented data only.

### Supply chain

Versions are exact, the lockfile has integrity digests, install scripts never
run, and continuous integration checks licences, known vulnerabilities, registry
signatures and secrets. Its actions are pinned by commit. Left over: a malicious
release that nobody has reported, and the packages of the container base image,
which are fixed by digest and whose licences and vulnerabilities were not
reviewed for distribution.

## What the user has to do

- Use synthetic data. Use the confined profile for input that you do not trust.
- Run `verify` yourself on a result that you were given.
- Read the assumptions and the coverage next to an outcome.
- Treat a workspace and a report as confidential when the data is.
- Report a weakness as [SECURITY.md](../SECURITY.md) says.

## Where the controls are tested

| Control | Tests |
| --- | --- |
| decoding, digests, paths | `test/foundation/`, `test/adapters/` |
| coverage, freshness, contradictions | `test/evidence/` |
| altered claims and certificates | `test/verification/` |
| evaluator against documented behaviour | `test/conformance/`, `test/normative/` |
| way of a request from a subnet | `test/verification/network-derivation.test.ts`, `test/verification/derived-endpoint.test.ts` |
| reports | `test/reporting/` |
| confined profile | `test/confinement/`; on a real engine `tools/confined/acceptance.mjs` |
| benchmark without labels, anchor | `test/benchmark/`, `test/scoring/` |
| import rules, licences | `test/architecture/`, `test/supply-chain/` |

The developers wrote these tests. They show that a control does what was meant
in the cases that were tried.

# Getting started

Everything here runs on your computer with synthetic data. Nothing contacts
AWS, and no credentials are needed. Only `git clone` and `npm ci`
use the network.

## Install

Node.js 26.14.0 and npm 11.21.3, as `.nvmrc` and `package.json` name them. With
another Node.js, `npm ci` stops with `EBADENGINE`.

```sh
git clone https://github.com/DarkGh0st03/STRATOVIGIL.git
cd STRATOVIGIL
npm ci --ignore-scripts
npm run demo:report
```

The last command builds the program and prints a new directory below
`.stratovigil/`, with a workspace and seven reports. Open the `.html` files in
a browser: they have no script and load nothing.

## What the demonstration does

The environment has one user, `analyst`, whose group lets it assume the role
`deploy`. That role may assume every role except `vault`
([its files](../test/fixtures/m5/README.md)). The questions are already
written down. STRATOVIGIL looks for none.

| report | question | outcome | why |
| --- | --- | --- | --- |
| `deploy-to-reader` | may `deploy` assume `reader`? | `VALIDATED` | its policy allows it and `reader` trusts it |
| `deploy-to-vault` | may it assume `vault`? | `REJECTED` | one statement denies it |
| `deploy-to-office` | may it assume `office`? | `CONDITIONAL` | it depends on `aws:SourceIp` |
| `analyst-to-deploy-without-groups` | may `analyst` assume `deploy`, without the evidence about its groups? | `UNKNOWN` | what is missing could allow it |
| `analyst-to-deploy` | the same, with that evidence | `VALIDATED` | the policy of the group allows it |
| `path-analyst-to-reader` | does the declared path `analyst`, `deploy`, `reader` hold? | `VALIDATED` | both steps are granted |
| `path-analyst-to-vault` | and the one that ends at `vault`? | `REJECTED` | its second step is denied |

Every outcome was computed by the engine and obtained again by the independent
verifier. It is about the model and this evidence, never about a real account.
[READING_REPORTS.md](phase-08/m5/READING_REPORTS.md) goes through a report line
by line.

## The same by hand

In the same directory, after `npm run demo:report` or `npm run build`. The lines
are for a shell such as `bash` or `zsh`.

```sh
F=test/fixtures/m5
W=.stratovigil/by-hand
node dist/application/main.js ingest --fixture $F/snapshot --config $F/snapshot/ingest-config.json --workspace $W
node dist/application/main.js classify-path --workspace $W --run <ingest-run-id> --path $F/paths/analyst-to-reader.json --group-fixture $F/groups --group-config $F/groups/group-config.json
node dist/application/main.js verify --workspace $W --run <classify-run-id>
node dist/application/main.js explain --workspace $W --run <classify-run-id> --verification <verify-run-id>
```

Each command prints the `runId` that takes the place of `<...>` in the next
one. `explain` prints the report. For a page, use `report` with the same options
and `--format html --output <new file>`: the file must not exist, and it cannot
be in the workspace.

For one request, `classify` takes the place of `classify-path`:

```sh
node dist/application/main.js classify --workspace $W --run <ingest-run-id> --request $F/requests/deploy-to-reader.json --output run
```

A request or a path that begins with a user also needs the two options for the
groups, as above. Without them its outcome may be `UNKNOWN`, because what is
missing could decide it.

To ask something else, copy a file of `requests/` or `paths/` and change it:
[CLASSIFICATION_COMMANDS.md](phase-08/m4c/CLASSIFICATION_COMMANDS.md) and
[PATH_COMMAND.md](phase-08/m5/PATH_COMMAND.md) describe the fields. When the
outcome depends on a context key that the request does not mention, it is
`UNKNOWN`, and `uncertainty` says why. `requests/deploy-to-office.json` shows how
to declare a key that can vary. For another
environment write a bundle in the same format
([INFORMATION_MODEL.md](phase-08/m1/INFORMATION_MODEL.md)). There is no import
from an AWS account.

## When it does not go as expected

| exit code | meaning |
| --- | --- |
| 0 | the command completed; `UNKNOWN` and `REJECTED` are results, not errors |
| 64 | wrong arguments |
| 65 | an input was refused; standard error or the JSON says which |
| 70 | internal failure |
| 74 | the workspace cannot be read or written, or has no such run |
| 76 | `verify` or `verify-classification` completed, and the claim did not pass |

The program for the confined profile adds 69 and 75, for a run that did not start
or was stopped ([CONFINED_PROFILE.md](phase-08/m6/CONFINED_PROFILE.md)).

`(provisional)` or `PENDING` in a report means that no verification was named,
or that it was made by another build: run `verify` again.

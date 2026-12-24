# Demonstration environment (synthetic)

One account with one user and four roles, made for `npm run demo:report` and
for [GETTING_STARTED.md](../../../docs/GETTING_STARTED.md).

| directory | content |
| --- | --- |
| `snapshot/` | the evidence bundle, its ingest configuration and the policy documents |
| `groups/` | the evidence about the one group of the user |
| `requests/` | four requests, each written out in full |
| `paths/` | two declared paths of two steps |

- `analyst` is a user. Only its group `operators` lets it assume `deploy`.
- `deploy` may assume every role of the account except `vault`, which one of
  its statements denies.
- `reader`, `vault` and `office` trust `deploy`; `office` does so only from
  `203.0.113.0/24`.

Regression data written by the developers, neither labels nor a benchmark. No
real account, organisation, address, credential or secret.

# Module `reporting`

**Status (M5):** implemented: `document.ts` (the content of a report as plain blocks, from a view), `words.ts` (every fixed sentence), `json.ts` (canonical JSON), `text.ts` (text with every character that acts or cannot be seen written out). `html.ts` writes one static page from a closed list of elements, where imported data is only ever text. See `docs/phase-08/m5/REPORT_FORMATS.md`. `score.ts` (M7b) writes the score of a benchmark as text; see `docs/phase-08/m7b/BENCHMARK_SCORE.md`.

**Responsibility:** JSON and static HTML report rendering from results and verification records; never recomputes labels (MC8a, ST06).

**Planned in:** M5.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.

# The forms of a report

**Status:** implemented (`src/reporting/`, `src/application/report.ts`,
`src/adapters/fs-report-writer.ts`).

A report shows one stored run. It is made from the
[view](RESULT_VIEW_MODEL.md) of that run and from nothing else, so no form can
say more than another. `reporting` cannot reach the store, the engine or the
verifier. It derives no label.

## Commands

```
stratovigil report  --workspace <dir> --run <id> [--verification <id>] [--exposure <id>] --format json|html --output <new file>
stratovigil explain --workspace <dir> --run <id> [--verification <id>] [--exposure <id>] [--step <n>]
```

Both open the workspace for reading only. Neither evaluates or verifies. A
verification counts when its record is named, is about this result and was
made by this build. Without one the outcome is `UNKNOWN` or provisional, and
the report says why.

`--exposure` names a run of `import-exposure`. The report then repeats, in a
section of its own, what another tool reported about internet exposure
([IMPORTED_EXPOSURE_MODEL.md](../network/IMPORTED_EXPOSURE_MODEL.md)).

`report` creates its file and never replaces one. It does not follow a link at
the end of the path, and refuses a place in the workspace, also when the way
there goes through a link. The file can be read by its owner only. A program
that changes the directories at the same moment is outside these checks.

The exit code is 0 when the report was written or printed, whatever the
outcome is, also for a `FAILED` verification.

## JSON

`report/v0.1` holds the view, its RFC 8785 digest and the version of the
renderer, in canonical form. One thing differs from that form: characters that
a terminal acts on, that change the reading direction or that cannot be seen
are written as JSON escapes (`\u009b`), and the value is the same. Equal inputs
give equal bytes: there is no time of creation in it. The digest finds an accidental change. It does not show who
wrote the file.

## Text

One section for each question: what was concluded, what it is about, step by
step, what the conclusion rests on, what is assumed, what is missing or not
known, how it was computed, where it comes from. The outcome is the first
line. `--step` gives the whole conclusion, what belongs to that step and what is
not known of the whole history.

Imported data can hold characters that a terminal acts on, that change the
reading direction or that cannot be seen. They are written as `\u{…}`, and so
is every line break, so imported data cannot start a line of its own. A
written `\u{` in the data becomes `\u{5c}u{`. A row of a table is one line,
with `;` between its cells: a cell that holds a `;` is written between quotation
marks, and a quotation mark in it as `\u{22}`. Letters that look alike are not
marked.

## HTML

One static file with the same sections. It has no script, form, frame, link or
image, and no reference to anything outside it, local or remote. ARNs and the
addresses of the documentation are text.

- The page is a tree of elements from a closed list. The few elements with
  attributes are written whole in the source. No function takes markup.
- Imported data is only ever a text node: never an attribute, a style or an
  address. It is written as in the text form, with `&`, `<`, `>`, `"` and `'`
  as entities.
- A `Content-Security-Policy` comes before any content. It denies everything
  and admits the stylesheet of the page by its digest. It is a second barrier:
  a browser applies the policy of a file only as far as it supports one there.
- The outcome is the first line and is in the title, in words. No colour
  carries a meaning.

Equal inputs give equal bytes here too. The page has no time of creation.

## Words

The fixed sentences are in `src/reporting/words.ts`. They speak of a decision
of the model. None says that something is allowed, possible, exploitable or
safe, and "verified" is always followed by whose verification it is. A test
holds every sentence against that list. The names of the outcomes and of the
statuses are not changed.

The words of a declared assumption are those of whoever declared it. They are
shown as data and are not held against the list.

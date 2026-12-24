// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `report` and `explain` commands (M5; FR21, FR22, FR38, MC8a): one view of a
 * stored run, written to a new file or printed as text. The store is opened
 * for reading only. Neither command evaluates or verifies anything: a
 * verification counts when its record is named and bound.
 */
import { writeNewFile } from '../adapters/index.js';
import type { BuildIdentity, ResultView } from '../domain/index.js';
import { sha256Hex } from '../foundation/index.js';
import { renderHtml, renderJson, renderText, reportDocument, stepDocument } from '../reporting/index.js';
import { CommandFailure, fail } from './path-common.js';
import { resultView } from './result-view.js';
import type { CommandOutcome } from './validate.js';
import { directoriesOf, openWorkspace, type WorkspaceLocation } from './workspace.js';

export interface ViewedRunOptions {
  readonly workspace: WorkspaceLocation;
  readonly run: string;
  readonly verification: string | null;
  /** The run that imported internet exposure; null or absent when none is named. */
  readonly exposure?: string | null;
  /** Test seam: the running build. */
  readonly build?: BuildIdentity;
}
export const REPORT_FORMATS = ['json', 'html'] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];
export interface ReportOptions extends ViewedRunOptions {
  readonly format: ReportFormat;
  /** A file that does not exist yet, outside the workspace. */
  readonly output: string;
}
export interface ExplainOptions extends ViewedRunOptions {
  /** One step of the run, from 1; null for the whole report. */
  readonly step: number | null;
}
export type ExplainOutcome = { readonly kind: 'text'; readonly text: string } | Exclude<CommandOutcome, { readonly kind: 'published' }>;

async function withView<T>(options: ViewedRunOptions, work: (view: ResultView) => Promise<T> | T): Promise<T | Exclude<CommandOutcome, { readonly kind: 'published' }>> {
  try {
    const opened = await openWorkspace(options.workspace, 'read');
    if (!opened.ok) return opened.outcome;
    const { store } = opened;
    try {
      return await work(await resultView({ store, run: options.run, verification: options.verification, exposure: options.exposure ?? null, ...(options.build === undefined ? {} : { build: options.build }) }));
    } finally {
      await store.dispose();
    }
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  }
}

const RENDERERS: Readonly<Record<ReportFormat, (view: ResultView) => Uint8Array>> = Object.freeze({ json: renderJson, html: (view) => new TextEncoder().encode(renderHtml(reportDocument(view))) });

export function report(options: ReportOptions): Promise<CommandOutcome> {
  return withView<CommandOutcome>(options, async (view) => {
    const bytes = RENDERERS[options.format](view);
    const written = await writeNewFile(options.output, bytes, directoriesOf(options.workspace));
    if (!written.ok) return fail(written.code === 'io' ? 'store-error' : 'input-error', 'output', { code: written.code, message: written.message });
    const { outcome } = view;
    return {
      kind: 'published',
      summary: { result: 'report-written', format: options.format, bytes: bytes.byteLength, sha256: sha256Hex(bytes), exposed: outcome.exposed, verificationStatus: outcome.verificationStatus, notBound: outcome.notBound, authorization: view.scope.authorization },
    };
  });
}

export function explain(options: ExplainOptions): Promise<ExplainOutcome> {
  return withView<ExplainOutcome>(options, (view) => {
    const document = options.step === null ? reportDocument(view) : stepDocument(view, options.step);
    return document === null ? fail('input-error', 'step', { code: 'no-such-step', message: `the run has ${String(view.transitions.length)} steps` }) : { kind: 'text', text: renderText(document) };
  });
}

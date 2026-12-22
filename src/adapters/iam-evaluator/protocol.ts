// SPDX-License-Identifier: AGPL-3.0-or-later
/** Messages between the evaluator adapter and its worker (JSON text both ways; bounded and validated by the adapter). */
export interface WorkerRequest {
  readonly id: number;
  /** Serialised EvaluatorCall. */
  readonly call: string;
}

export type WorkerReply = { readonly id: number; readonly ok: true; readonly response: string } | { readonly id: number; readonly ok: false; readonly message: string };

export const ADAPTER_NAME = 'stratovigil-iam-adapter';
export const ADAPTER_VERSION = '0.3.0';
/** The pinned evaluator; checked against the installed package by the supply-chain tests. */
export const EVALUATOR_NAME = '@actsecurity/iam-simulate';
export const EVALUATOR_VERSION = '0.1.214';

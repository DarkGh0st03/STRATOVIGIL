// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A declared path of several steps as a caller writes it in one file (M4d,
 * M5): the candidate, the steps of the history it is about and one request
 * for each step. Principals are named by ARN. The candidate and the steps say
 * the same path twice on purpose: neither is made from the other, and a
 * difference between them leaves the path unknown. See
 * docs/phase-08/m5/PATH_COMMAND.md.
 */
import { z } from 'zod';
import { CandidatePath } from './candidate.js';
import { PositionRequest } from './history-classification.js';
import { Arn, LocalId } from './primitives.js';
import { AssumeRoleStep, InitialSession, LaunchInstanceStep, ReadObjectStep } from './transition-history.js';

export const PATH_SPEC_SCHEMA = 'stratovigil.path-spec/v0.1';
export const PATH_SPEC_LIMITS = Object.freeze({ maxSteps: 16, maxRequests: 48 });

const { sessionName, sourceIdentity, sessionTags, transitiveTagKeys, sessionPolicy } = AssumeRoleStep.shape;
const { instanceProfile, resources } = LaunchInstanceStep.shape;
const { objectArn, encryption } = ReadObjectStep.shape;

export const PathSpecStep = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('assume-role'), stepId: LocalId, roleArn: Arn, sessionName, sourceIdentity, sessionTags, transitiveTagKeys, sessionPolicy }),
  /** The launch of an instance with a role: every resource by its ARN, and the profile with the assumption that it holds the role. */
  z.strictObject({ kind: z.literal('launch-instance'), stepId: LocalId, roleArn: Arn, instanceProfile, resources }),
  /** The reading of one object, with the assumption of whether a key of AWS KMS encrypts it, and which one. */
  z.strictObject({ kind: z.literal('read-object'), stepId: LocalId, objectArn, encryption }),
  /** One documented call on a role or a user, with the parameters that identify what it changes, and the text of the policy that it writes. */
  z.strictObject({ kind: z.literal('operation'), stepId: LocalId, operation: z.string().regex(/^iam:[A-Za-z]{1,64}$/u), targetArn: Arn, parameters: z.record(z.string().min(1).max(64), z.string().min(1).max(4096)) }),
]);

export const PathSpec = z.strictObject({
  schema: z.literal(PATH_SPEC_SCHEMA),
  historyId: LocalId,
  candidate: CandidatePath,
  /** Who acts first: a user, with its long-term credentials, or a role, in the session that `startSession` says. */
  start: Arn,
  startSession: InitialSession.optional(),
  steps: z
    .array(PathSpecStep)
    .min(1)
    .max(PATH_SPEC_LIMITS.maxSteps)
    .refine((s) => new Set(s.map((x) => x.stepId)).size === s.length, 'every step has an id of its own'),
  /** Checked against the steps later: a missing request is an unknown step, and not a file that cannot be read. */
  requests: z.array(PositionRequest).max(PATH_SPEC_LIMITS.maxRequests),
});
export type PathSpec = z.infer<typeof PathSpec>;
export type PathSpecStep = z.infer<typeof PathSpecStep>;

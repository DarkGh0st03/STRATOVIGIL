// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The condition keys that say from where, and through which VPC endpoint, a
 * request comes, and what a reader is told of each of them at a step. No value
 * of a key is part of it.
 */
import { z } from 'zod';

/** AWS global condition context keys, "Properties of the network". */
export const NETWORK_CONDITION_KEYS = ['aws:SourceIp', 'aws:SourceVpc', 'aws:SourceVpcArn', 'aws:SourceVpce', 'aws:VpcSourceIp', 'aws:VpceAccount', 'aws:VpceOrgID', 'aws:VpceOrgPaths'] as const;

/**
 * `absent` and `present`: the request has one known state of the key.
 * `derived`: the evidence about the network gives that state, for a request
 * that declares the subnet it comes from. `declared`: its states are those that the caller declared. `unknown`: a
 * policy may compare it, and nothing that was verified says what it is.
 * `not-referenced`: all the policies that may apply were read, and none
 * compares it.
 */
export const NetworkKeyStatus = z.enum(['absent', 'present', 'derived', 'declared', 'unknown', 'not-referenced']);
export type NetworkKeyStatus = z.infer<typeof NetworkKeyStatus>;

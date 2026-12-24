// SPDX-License-Identifier: AGPL-3.0-or-later
/** A synthetic VPC with one subnet, for the requests whose way to Amazon S3 the evidence gives. */
import type { RequestSpec } from '../../src/domain/index.js';
import { MEMBER, type ResourceSpec } from '../validation/world.js';

export const REGION = 'eu-west-1';
export const EC2 = `arn:aws:ec2:${REGION}:${MEMBER}:`;
export const SUBNET = `${EC2}subnet/subnet-1`;
export const BUCKET = 'arn:aws:s3:::data-1';
export const OBJECT = `${BUCKET}/reports/a.txt`;
export const GATEWAY = 'vpce-1';
export const LIST = 'pl-1';
export const SERVICE = `com.amazonaws.${REGION}.s3`;

export type Facts = Readonly<Record<string, string | boolean | null>>;
/** Changes to the attributes of one resource; `undefined` takes one away. */
export type Change = Readonly<Record<string, string | boolean | null | undefined>>;

export const VPC: Facts = {
  'main-route-table': 'rtb-main',
  'dns-support': true,
  'dns-hostnames': true,
  'amazon-dns': true,
  's3-prefix-list': LIST,
  'dynamodb-prefix-list': 'pl-2',
  's3-endpoints': 'complete',
  [`s3-endpoint:${GATEWAY}`]: true,
  'dns-overrides': 'complete',
};
export const ENDPOINT: Facts = { vpc: 'vpc-1', service: SERVICE, type: 'Gateway', state: 'available', 'dns-record-ip-type': 'ipv4' };
export const INTERFACE: Facts = { vpc: 'vpc-1', service: SERVICE, type: 'Interface', state: 'available', 'private-dns': false };
export const TABLE: Facts = { vpc: 'vpc-1', routes: 'complete', 'route:10.0.0.0/16': 'local', 'route-state:10.0.0.0/16': 'active' };
const route = (to: string, target: string): Facts => ({ [`route:${to}`]: target, [`route-state:${to}`]: 'active' });
export const TO_GATEWAY = route(LIST, GATEWAY);
export const TO_INTERNET = route('0.0.0.0/0', 'igw-1');

export const attributes = (facts: Change): NonNullable<ResourceSpec['attributes']> => Object.entries(facts).flatMap(([name, value]) => (value === undefined ? [] : [{ name: `network.${name}`, value }]));
const TYPES = { subnet: 'subnet', vpc: 'vpc', 'route-table': 'route-table', 'vpc-endpoint': 'vpc-endpoint' } as const;
export const resource = (kind: keyof typeof TYPES, id: string, facts: Change, extra: Partial<ResourceSpec> = {}): ResourceSpec => ({ arn: `${EC2}${kind}/${id}`, type: TYPES[kind], account: MEMBER, attributes: attributes(facts), ...extra });

export interface Network {
  readonly subnet?: Change;
  readonly vpc?: Change;
  readonly table?: Change;
  readonly endpoint?: Change;
  /** The policy of the gateway endpoint. */
  readonly policy?: object | null | 'unknown';
  readonly more?: readonly ResourceSpec[];
  /** Identifiers of the resources that the evidence does not have. */
  readonly without?: readonly string[];
}
/** By default a subnet of the main route table, with a route to a gateway endpoint and one to an internet gateway. */
export const network = (n: Network = {}): ResourceSpec[] =>
  [
    resource('subnet', 'subnet-1', { vpc: 'vpc-1', 'route-table': null, 'zone-type': 'availability-zone', outpost: null, ...n.subnet }),
    resource('vpc', 'vpc-1', { ...VPC, ...n.vpc }),
    resource('route-table', 'rtb-main', { ...TABLE, ...TO_INTERNET, ...TO_GATEWAY, ...n.table }),
    resource('vpc-endpoint', GATEWAY, { ...ENDPOINT, ...n.endpoint }, n.policy === undefined ? {} : { policy: n.policy }),
    ...(n.more ?? []),
  ].filter((r) => n.without?.some((id) => r.arn.endsWith(`/${id}`)) !== true);
/** Without a route to the endpoint: the request leaves by the internet gateway. */
export const NO_ROUTE: Change = { [`route:${LIST}`]: undefined, [`route-state:${LIST}`]: undefined };
export const FROM_SUBNET: Extract<RequestSpec['network'], { state: 'from-vpc-subnet' }> = { state: 'from-vpc-subnet', assumptionId: 'own-address', subnetArn: SUBNET };

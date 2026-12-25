// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Which values a key can have in a request, by what AWS documents of the key,
 * of the caller and of the action. Written for the verifier alone, from the
 * same pages as the rules of the engine and without them: a rule that one of
 * the two forgets is still asked by the other. Keys are folded.
 */
import type { RequestSpec } from '../domain/index.js';
import { foldKey, holdsList, readBlock, readInstant, readNumber, type ConditionTest, type Span } from './condition-reading.js';

/** Hours that credentials can be used after their issue. For a role that is a choice of the project where a service gave them. */
export const HOURS = Object.freeze({ ofRole: 12, ofRoleAskedByRole: 1, ofUser: 36 });

/** What the request says for certain of a key, without values when it is absent; undefined when nothing. */
export function saidFor(key: string, spec: RequestSpec): readonly string[] | undefined {
  const d = spec.declaredContext.find((x) => foldKey(x.key) === key);
  if (d === undefined || d.justification.kind === 'environment') return undefined;
  return d.value.state === 'known-absent' ? [] : typeof d.value.value === 'string' ? [d.value.value] : d.value.value;
}

/** The second that a text about the time names; NaN when none. */
export function secondIn(text: string): number {
  if (/^\d+$/u.test(text)) return Number(text);
  const at = readInstant(text);
  return at === null ? Number.NaN : Math.floor(Number(at) / 1000);
}

/** Who gave the credentials of a session, by the keys that only those have. Two of them give no session. */
const GIVERS: readonly (readonly [RegExp, string])[] = [
  [/^ec2:(?:sourceinstancearn|roledelivery)$|^aws:ec2instancesource/u, 'ec2'],
  [/^lambda:sourcefunctionarn$/u, 'lambda'],
  [/^ssm:sourceinstancearn$/u, 'ssm'],
  [/^codebuild:(?:build|project)arn$/u, 'codebuild'],
  [/^glue:(?:roleassumedby|credentialissuingservice)$/u, 'glue'],
  [/^aws:chatbotsourcearn$/u, 'chatbot'],
  [/^saml:/u, 'saml'],
  // The prefix of a web identity is the host of its provider.
  [/^[^:/]*\.[^:]*:|^aws:(?:federatedprovider|crosspartitionsourceregion)$/u, 'web'],
];
const giverOf = (key: string): string | undefined => GIVERS.find(([form]) => form.test(key))?.[1];
const NEVER_OF_A_USER = /^aws:(?:sourceidentity$|identitystorearn$|identitycenterinstancearn$|originidentity\/)|^identitystore:(?:userid|identitystorearn)$/u;

const IN_EVERY_REQUEST = /^aws:(?:currenttime|epochtime|requestedregion|securetransport|viaawsservice|useragent)$/u;
const TRUE_OR_FALSE = /^aws:(?:securetransport|viaawsservice|multifactorauthpresent|principalisawsservice|assumedroot)$/u;
const A_TAG = /^(?:aws:(?:principaltag|resourcetag|requesttag)|iam:resourcetag)\//u;

/** Addresses that are not on the internet, first and last; for IPv6 everything outside 2000::/3. */
const PRIVATE: readonly Span[] = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/3', '4000::/2', '8000::/1'].flatMap((b) => readBlock(b) ?? []);
const onTheInternet = (b: Span): boolean => !PRIVATE.some((p) => p.line === b.line && p.from <= b.from && b.to <= p.to);

const length = (text: string): number => Array.from(text).length;
const ofLength = (text: string, least: number, most: number, others: string): boolean => text.length >= least && text.length <= most && Array.from(text).every((c) => /[A-Za-z0-9_+=,.@-]/u.test(c) || others.includes(c));

const ONE = 10n ** 30n;
/** Seconds, whole, and not more than credentials with a second factor last. */
const isAge = (n: bigint | null): boolean => n !== null && n >= 0n && n % ONE === 0n && n <= BigInt(HOURS.ofUser * 3600) * ONE;

/** Whether AWS can write this text as a value of the key. */
function wellFormed(key: string, text: string): boolean {
  if (TRUE_OR_FALSE.test(key)) return text === 'true' || text === 'false';
  if (A_TAG.test(key)) {
    const name = length(key.slice(key.indexOf('/') + 1));
    return name > 0 && name < 129 && length(text) < 257;
  }
  if (key === 'aws:requestedregion') {
    const [partition = '', ...rest] = text.split('-');
    const number = rest.pop() ?? '';
    return /^[a-z]{2,4}$/u.test(partition) && rest.length > 0 && rest.every((x) => /^[a-z]+$/u.test(x)) && /^\d\d?$/u.test(number);
  }
  if (key === 'sts:rolesessionname') return ofLength(text, 2, 64, '');
  if (key === 'sts:externalid') return ofLength(text, 2, 1224, ':/');
  if (key === 'aws:multifactorauthage') return isAge(readNumber(text));
  if (key === 'ec2:roledelivery') return ['1', '2'].some((v) => readNumber(text) === readNumber(v));
  if (key !== 'aws:sourceip') return true;
  const block = readBlock(text);
  // One address: a block is for a policy.
  return block !== null && !text.includes('/') && onTheInternet(block);
}

const OF_ONE_TIME = /^aws:(?:currenttime|epochtime|tokenissuetime)$/u;
/** Whether the key has a single value, so that no request gives it a list. A web identity has keys of both kinds and AWS lists them elsewhere: they are left out. */
export const isSingle = (key: string): boolean => /^(?:aws|sts|iam|ec2|lambda|ssm|codebuild|glue|identitystore|saml|kms|s3):/u.test(key) && !holdsList(key);

/** AWS STS, IAM and AWS KMS answer only over TLS. Who checks the passing of a role is the service that gets it. */
const isAlwaysTls = (spec: RequestSpec): boolean => ['sts', 'iam', 'kms'].includes(spec.action.split(':')[0]?.toLowerCase() ?? '') && foldKey(spec.action) !== 'iam:passrole';
const isAlways = (key: string, spec: RequestSpec): boolean => IN_EVERY_REQUEST.test(key) || (key === 'sts:rolesessionname' && foldKey(spec.action) === 'sts:assumerole');

/** Whether credentials issued then can make a request now. */
function inUse(issued: string, now: string, user: boolean): boolean {
  const age = secondIn(now) - secondIn(issued);
  return age >= 0 && age <= 3600 * (user ? HOURS.ofUser : HOURS.ofRole);
}

/** Whether the key is one of a pair of which the request declares the other, with nothing against the values. */
function fitsTheOthers(key: string, values: readonly string[], user: boolean, spec: RequestSpec): boolean {
  const [now, issued] = [[...(saidFor('aws:currenttime', spec) ?? []), ...(saidFor('aws:epochtime', spec) ?? [])], saidFor('aws:tokenissuetime', spec)];
  if (key === 'aws:tokenissuetime') {
    if (!values.every((v) => now.every((at) => inUse(v, at, user)))) return false;
    if (user && values.length === 0 && (saidFor('aws:multifactorauthpresent', spec) ?? []).includes('false')) return false;
  }
  if ((key === 'aws:currenttime' || key === 'aws:epochtime') && !values.every((v) => (issued ?? []).every((from) => inUse(from, v, user)))) return false;
  // Without temporary credentials the key is there only for a second factor that the call itself brings.
  if (user && key === 'aws:multifactorauthpresent' && issued?.length === 0 && values.includes('false')) return false;
  const giver = giverOf(key);
  if (giver === undefined) return true;
  if (values.length > 0 && spec.declaredContext.some((d) => ![undefined, giver].includes(giverOf(foldKey(d.key))) && (saidFor(foldKey(d.key), spec) ?? []).length > 0)) return false;
  const twin = key === 'ec2:roledelivery' ? 'ec2:sourceinstancearn' : key === 'ec2:sourceinstancearn' ? 'ec2:roledelivery' : null;
  const other = twin === null ? undefined : saidFor(twin, spec);
  return other === undefined || (other.length === 0) === (values.length === 0);
}

/** Whether a request of this caller can have the key with these values, or without the key when there are none. */
export function canHave(key: string, values: readonly string[], user: boolean, spec: RequestSpec): boolean {
  if (values.length === 0 && isAlways(key, spec)) return false;
  if (values.length > 0 && user && (giverOf(key) !== undefined || NEVER_OF_A_USER.test(key))) return false;
  if (key === 'aws:securetransport' && isAlwaysTls(spec) && values.some((v) => v !== 'true')) return false;
  if (OF_ONE_TIME.test(key) && values.some((v) => Number.isNaN(secondIn(v)))) return false;
  return values.every((v) => wellFormed(key, v)) && fitsTheOthers(key, values, user, spec);
}

/** What a test compares the key with, where that is one text or a set of points; empty for a pattern. */
const textsOf = (t: ConditionTest): string[] => t.patterns.flatMap((p) => (p.some((u) => u.unit !== 'char') ? [] : [p.map((u) => (u.unit === 'char' ? u.char : '')).join('')]));

/**
 * Whether some state that the tests give to a key that varies occurs in no
 * request: because of the caller, the action or another key, or because a
 * test compares it with what it never holds.
 */
export function takesTooMuch(key: string, tests: readonly ConditionTest[], user: boolean, spec: RequestSpec): boolean {
  if (user && (giverOf(key) !== undefined || NEVER_OF_A_USER.test(key))) return true;
  if (key === 'aws:securetransport' && isAlwaysTls(spec)) return true;
  const some = (...keys: string[]): boolean => keys.some((k) => saidFor(k, spec) !== undefined && saidFor(k, spec)?.length !== 0);
  if (key === 'aws:tokenissuetime' && some('aws:currenttime', 'aws:epochtime')) return true;
  if ((key === 'aws:currenttime' || key === 'aws:epochtime') && some('aws:tokenissuetime')) return true;
  if (user && key === 'aws:multifactorauthpresent' && saidFor('aws:tokenissuetime', spec)?.length === 0) return true;
  const giver = giverOf(key);
  if (giver !== undefined && spec.declaredContext.some((d) => ![undefined, giver].includes(giverOf(foldKey(d.key))) && some(foldKey(d.key)))) return true;
  if (key === 'ec2:sourceinstancearn' && saidFor('ec2:roledelivery', spec)?.length === 0) return true;
  if (key === 'ec2:roledelivery' && saidFor('ec2:sourceinstancearn', spec)?.length === 0) return true;
  const own = tests.filter((t) => t.key === key && t.type !== 'presence');
  if (own.some((t) => textsOf(t).some((text) => !wellFormed(key, text)))) return true;
  const spans = own.flatMap((t) => t.spans);
  if (key === 'aws:sourceip') return !spans.every(onTheInternet);
  if (key === 'aws:multifactorauthage') return spans.some((s) => !isAge(s.from));
  // With both versions compared, "neither of them" would be a state too.
  return key === 'ec2:roledelivery' && (spans.some((s) => s.from !== ONE && s.from !== 2n * ONE) || new Set(spans.map((s) => s.from)).size > 1);
}

/** Whether what one key says rules out values of the other, so that their pairs are not all requests. */
export function bound(a: string, b: string, user: boolean): boolean {
  const both = (x: RegExp, y: RegExp): boolean => (x.test(a) && y.test(b)) || (x.test(b) && y.test(a));
  if (both(/^aws:tokenissuetime$/u, /^aws:(?:currenttime|epochtime)$/u) || both(/^ec2:roledelivery$/u, /^ec2:sourceinstancearn$/u)) return true;
  if (user && both(/^aws:tokenissuetime$/u, /^aws:multifactorauthpresent$/u)) return true;
  const givers = new Set([giverOf(a), giverOf(b)]);
  return givers.size === 2 && !givers.has(undefined);
}

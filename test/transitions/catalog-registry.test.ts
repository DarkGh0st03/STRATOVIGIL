// SPDX-License-Identifier: AGPL-3.0-or-later
/** M2b.1: the catalog and registry seeds are cited, versioned and never assume a default. */
import { describe, expect, it } from 'vitest';
import {
  ATTACKER_CHOICE_RULES,
  CATALOG,
  CATALOG_VERSION,
  CROSS_SERVICE_KEYS,
  DOC_SOURCES,
  LAUNCH_RESOURCES,
  KEY_APPLICABILITY_VERSION,
  REGISTRY,
  REGISTRY_VERSION,
  SERVICE_KEY_RULES,
  attackerChoiceRule,
  inChoiceDomain,
  keyApplicability,
  rcpSupportsService,
  registryContextFor,
  registryEntryFor,
} from '../../src/transitions/index.js';

const facts = (service: string, action: string, type: string): Parameters<typeof registryEntryFor>[0] => ({
  service,
  action: `${service}:${action}`,
  resource: { arn: 'arn:aws:x:::y', accountId: '111111111111', service, type },
});

describe('AC/DC registry seed (MC1)', () => {
  it('is versioned and every entry and class cites documentation that exists in the source list', () => {
    expect(REGISTRY_VERSION).toBe('0.9.0');
    for (const entry of REGISTRY) {
      expect(entry.citations.length, entry.entryId).toBeGreaterThan(0);
      for (const c of [...entry.citations, ...entry.classes.flatMap((k) => k.citations), ...entry.unmodelled.flatMap((u) => u.citations), ...entry.limitations.flatMap((l) => l.citations)]) {
        expect(Object.keys(DOC_SOURCES), `${entry.entryId}: ${c.source}`).toContain(c.source);
      }
    }
  });

  it('declares SCPs, RCPs, boundaries, session and endpoint policies as never granting', () => {
    for (const entry of REGISTRY) {
      for (const k of entry.classes) {
        if (['scp', 'rcp', 'permissions-boundary', 'session', 'vpc-endpoint'].includes(k.policyClass)) {
          expect(k.capability, `${entry.entryId}/${k.policyClass}`).toEqual({ grant: false, deny: true, filter: true });
        }
      }
      expect(entry.classes.filter((k) => k.capability.grant).map((k) => k.policyClass).sort()).toEqual(
        entry.entryId.startsWith('sts-') ? ['identity', 'identity-group', 'trust'] : /^(?:iam|ec2)-/u.test(entry.entryId) ? ['identity', 'identity-group'] : ['identity', 'identity-group', 'resource'],
      );
    }
  });

  it('selects entries by service, action and resource type, and has no default', () => {
    expect(registryEntryFor(facts('sts', 'AssumeRole', 'role'))?.entryId).toBe('sts-assume-role');
    expect(registryEntryFor(facts('sts', 'assumerole', 'role'))?.entryId).toBe('sts-assume-role');
    expect(registryEntryFor(facts('sts', 'AssumeRoleWithSAML', 'role'))).toBeNull();
    expect(['SetSourceIdentity', 'TagSession', 'SetContext'].map((a) => registryEntryFor(facts('sts', a, 'role'))?.entryId)).toEqual(['sts-set-source-identity', 'sts-tag-session', undefined]);
    expect(registryEntryFor(facts('sts', 'TagSession', 'user'))).toBeNull();
    expect(registryEntryFor(facts('sqs', 'SendMessage', 'queue'))?.entryId).toBe('sqs-queue');
    expect(registryEntryFor(facts('kms', 'Decrypt', 'key'))?.entryId).toBe('kms-key');
    expect(registryEntryFor(facts('s3', 'GetObject', 'object'))?.entryId).toBe('s3');
    expect(LAUNCH_RESOURCES.map((type) => registryEntryFor(facts('ec2', 'RunInstances', type))?.entryId)).toEqual(LAUNCH_RESOURCES.map((type) => `ec2-launch-${type}`));
    for (const [action, type] of [['RunInstances', 'elastic-gpu'], ['RunInstances', ''], ['StartInstances', 'instance'], ['CreateTags', 'instance']] as const) expect(registryContextFor(facts('ec2', action, type)), action).toBeNull();
    expect(registryEntryFor(facts('iam', 'PassRole', 'role'))?.entryId).toBe('iam-pass-role');
    expect(registryContextFor(facts('iam', 'PassRole', 'user'))).toBeNull();
    for (const kind of ['Role', 'User']) {
      for (const action of [`Put${kind}Policy`, `Delete${kind}Policy`, `Attach${kind}Policy`, `Detach${kind}Policy`, `Put${kind}PermissionsBoundary`, `Delete${kind}PermissionsBoundary`]) {
        expect(registryEntryFor(facts('iam', action, kind.toLowerCase()))?.entryId, action).toBe(`iam-${kind.toLowerCase()}-write`);
        expect(registryEntryFor(facts('iam', action, kind === 'Role' ? 'user' : 'role')), action).toBeNull();
      }
      expect(registryContextFor(facts('iam', `Get${kind}`, kind.toLowerCase()))).toBeNull();
    }
  });

  it('M2b-R4: supports exact actions only; another action of the service is recognised but not supported', () => {
    for (const entry of REGISTRY) {
      expect(Array.isArray(entry.actions), entry.entryId).toBe(true);
      expect(entry.actions.length, entry.entryId).toBeGreaterThan(0);
      expect(entry.limitations.length, entry.entryId).toBeGreaterThan(0);
    }
    expect(registryEntryFor(facts('sqs', 'DeleteQueue', 'queue'))).toBeNull();
    expect(registryContextFor(facts('sqs', 'DeleteQueue', 'queue'))).toMatchObject({ entry: { entryId: 'sqs-queue' }, actionSupported: false });
    expect(registryEntryFor(facts('kms', 'Encrypt', 'key'))).toBeNull();
    expect(registryEntryFor(facts('s3', 'PutObject', 'object'))).toBeNull();
    expect(registryContextFor(facts('s3', 'ListBucket', 'bucket'))).toBeNull();
  });

  it('M2b-R1: declares group-inherited policies as allow- and deny-capable for every entry', () => {
    for (const entry of REGISTRY) {
      expect(entry.classes.find((k) => k.policyClass === 'identity-group'), entry.entryId).toMatchObject({ capability: { grant: true, deny: true, filter: false }, applicability: 'identity-group' });
    }
  });

  it('keeps unmodelled grant and deny sources visible (KMS grants, S3 ACLs and Block Public Access)', () => {
    const unmodelled = (id: string): string[] => REGISTRY.find((e) => e.entryId === id)?.unmodelled.map((u) => u.name) ?? [];
    expect(unmodelled('kms-key')).toEqual(['kms-grants']);
    expect(unmodelled('s3')).toEqual(['s3-acl', 's3-block-public-access']);
    expect(unmodelled('sqs-queue')).toEqual([]);
  });

  it('lists the documented RCP services and nothing by default', () => {
    for (const s of ['sts', 'sqs', 's3', 'kms', 'secretsmanager']) expect(rcpSupportsService(s), s).toBe(true);
    for (const s of ['iam', 'ec2', 'lambda', 'organizations']) expect(rcpSupportsService(s), s).toBe(false);
  });
});

describe('transition catalog seed (FR37)', () => {
  it('declares the six FR37 families, AssumeRole first, and what a step of each changes', () => {
    expect(CATALOG_VERSION).toBe('0.8.0');
    expect(CATALOG.map((f) => f.familyId)).toEqual([
      'assume-role',
      'pass-role-run-instances',
      'instance-credentials',
      's3-get-object',
      'iam-policy-modification',
      'boundary-removal',
    ]);
    expect(CATALOG.map((f) => f.effects.state)).toEqual(['in-a-history', 'in-a-history', 'none', 'none', 'in-a-history', 'in-a-history']);
    // Session tags and a source identity are permissions of their own, and no longer out of the model.
    expect(CATALOG[0]?.unsupported.join()).not.toMatch(/tagsession|session tags|sourceidentity/iu);
    for (const f of CATALOG) {
      expect(f.citations.length, f.familyId).toBeGreaterThan(0);
      expect(f.requiredEvidence.length, f.familyId).toBeGreaterThan(0);
    }
  });

  it('gives request contexts only to supported families, each pointing at an existing registry entry', () => {
    for (const f of CATALOG) {
      if (f.status === 'unsupported') {
        expect(f.requestContexts, f.familyId).toEqual([]);
        expect(f.unsupported.length, f.familyId).toBeGreaterThan(0);
      } else {
        expect(f.requestContexts.length, f.familyId).toBeGreaterThan(0);
        for (const rc of f.requestContexts) expect(REGISTRY.map((e) => e.entryId), f.familyId).toContain(rc.registryEntry);
      }
    }
    const assume = CATALOG[0];
    expect(assume?.requestContexts).toEqual([{ registryEntry: 'sts-assume-role', action: 'sts:AssumeRole', resource: 'target role ARN' }]);
    expect(assume?.requiredEvidence).toContain('trust-policy');
  });
});

describe('M2b-R2: condition-key applicability rules', () => {
  it('is versioned and cited', () => {
    expect(KEY_APPLICABILITY_VERSION).toBe('0.4.0');
    for (const r of SERVICE_KEY_RULES) for (const c of r.citations) expect(Object.keys(DOC_SOURCES)).toContain(c.source);
  });

  it('never infers absence from a prefix alone', () => {
    expect(keyApplicability('s3:prefix', 'sqs-queue', 'sqs:SendMessage').kind).toBe('not-established');
    expect(keyApplicability('kms:ViaService', 'sqs-queue', 'sqs:SendMessage').kind).toBe('not-established');
    for (const key of ['ec2:SourceInstanceArn', 'ec2:RoleDelivery', 'lambda:SourceFunctionArn']) {
      expect(CROSS_SERVICE_KEYS.has(key.toLowerCase()), key).toBe(true);
      for (const [entry, action] of [['sqs-queue', 'sqs:SendMessage'], ['kms-key', 'kms:Decrypt'], ['s3', 's3:GetObject'], ['sts-assume-role', 'sts:AssumeRole']] as const) {
        expect(keyApplicability(key, entry, action).kind, `${key} ${action}`).toBe('may-be-present');
      }
    }
  });

  it('uses documented service-specific absence only where the SAR supports it', () => {
    expect(keyApplicability('sqs:ExampleUndefinedKey', 'sqs-queue', 'sqs:SendMessage').kind).toBe('absent');
    expect(keyApplicability('sqs:ExampleUndefinedKey', 'sqs-queue', 'sqs:ReceiveMessage').kind).toBe('not-established');
    expect(keyApplicability('sts:RoleSessionName', 'sts-assume-role', 'sts:AssumeRole').kind).toBe('may-be-present');
    expect(keyApplicability('sts:DurationSeconds', 'sts-assume-role', 'sts:AssumeRole').kind).toBe('not-established');
    expect(keyApplicability('kms:EncryptionContextKeys', 'kms-key', 'kms:Decrypt').kind).toBe('not-established');
    expect(keyApplicability('aws:SourceIp', 'sqs-queue', 'sqs:SendMessage').kind).toBe('global');
    const iam = (key: string, action: string, kind = 'role'): string => keyApplicability(key, `iam-${kind}-write`, `iam:${action}`).kind;
    expect([iam('iam:PolicyARN', 'AttachRolePolicy'), iam('iam:PolicyARN', 'DetachUserPolicy', 'user'), iam('iam:PolicyARN', 'PutRolePolicy')]).toEqual(['may-be-present', 'may-be-present', 'not-established']);
    expect([iam('iam:PermissionsBoundary', 'DeleteRolePermissionsBoundary'), iam('iam:ResourceTag/team', 'DeleteRolePolicy'), iam('iam:PassedToService', 'PutRolePolicy')]).toEqual(['may-be-present', 'may-be-present', 'not-established']);
    expect([iam('iam:RoleTemplateARN', 'PutRolePolicy'), iam('iam:RoleTemplateARN', 'DetachRolePolicy'), iam('iam:RoleTemplateARN', 'PutUserPolicy', 'user')]).toEqual(['may-be-present', 'not-established', 'not-established']);
    const pass = (key: string): string => keyApplicability(key, 'iam-pass-role', 'iam:PassRole').kind;
    expect([pass('iam:PassedToService'), pass('iam:AssociatedResourceArn'), pass('iam:PolicyARN'), pass('iam:ResourceTag/team')]).toEqual(['may-be-present', 'may-be-present', 'not-established', 'not-established']);
    const launch = (type: string, key: string): string => keyApplicability(key, `ec2-launch-${type}`, 'ec2:RunInstances').kind;
    expect([launch('instance', 'ec2:InstanceType'), launch('subnet', 'ec2:InstanceType'), launch('subnet', 'ec2:Vpc'), launch('image', 'ec2:ResourceTag/team'), launch('instance', 'ec2:ResourceTag/team'), launch('volume', 'ec2:Region')]).toEqual(['may-be-present', 'not-established', 'may-be-present', 'may-be-present', 'not-established', 'may-be-present']);
  });
});

describe('M2b-R3: attacker-choice rules', () => {
  it('admits only catalogued keys for their request context, within the documented domain', () => {
    expect(ATTACKER_CHOICE_RULES.map((r) => r.ruleId)).toEqual(['assume-role/role-session-name']);
    const rule = attackerChoiceRule('sts:rolesessionname', 'sts-assume-role', 'sts:AssumeRole');
    expect(rule?.familyId).toBe('assume-role');
    expect(attackerChoiceRule('sts:RoleSessionName', 'sqs-queue', 'sqs:SendMessage')).toBeNull();
    expect(attackerChoiceRule('aws:SourceIp', 'sqs-queue', 'sqs:SendMessage')).toBeNull();
    if (rule === null) throw new Error('unreachable');
    expect(inChoiceDomain(rule, 'ops-1')).toBe(true);
    expect(inChoiceDomain(rule, 'a.b@c=d,e+f_g-h')).toBe(true);
    expect(inChoiceDomain(rule, 'x')).toBe(false);
    expect(inChoiceDomain(rule, 'x'.repeat(65))).toBe(false);
    expect(inChoiceDomain(rule, 'has space')).toBe(false);
    expect(inChoiceDomain(rule, ['ops-1'])).toBe(false);
    for (const c of rule.citations) expect(Object.keys(DOC_SOURCES)).toContain(c.source);
  });
});

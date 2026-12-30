// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS, confinedUser, createArguments, differences, effectiveConfiguration, imageEnvironment, imageProblems, sameSource, type ContainerSpec } from '../../src/application/confinement/profile.js';
import { DISTRIBUTION, FakeRuntime, IMAGE, describeContainer, type Json } from './fake-runtime.js';

const spec: ContainerSpec = {
  image: IMAGE,
  imageEnvironment: imageEnvironment(new FakeRuntime().image),
  argv: ['/app/dist/application/main.js', 'verify'],
  input: '/scratch/in',
  workspace: '/scratch/workspace',
  user: '10001:10001',
  run: 'r1',
  limits: DEFAULT_LIMITS,
};
const container = (): Json => describeContainer(createArguments(spec));
const part = (value: Json, name: string): Json => value[name] as Json;
/** The differences after one change. */
function after(change: (value: Json) => void, changed: ContainerSpec = spec): string[] {
  const value = container();
  change(value);
  return differences(value, changed);
}

describe('settings asked from the engine', () => {
  const text = createArguments(spec).join(' ');

  it.each([
    '--pull never', '--network none', '--read-only', '--user 10001:10001', '--cap-drop ALL', '--security-opt no-new-privileges', '--security-opt seccomp=builtin',
    '--ipc none', '--memory 1073741824 --memory-swap 1073741824', '--cpus 2', '--pids-limit 128', '--tmpfs /tmp:rw,noexec,nosuid,nodev,size=67108864,mode=1777', '--ulimit cpu=600', '--ulimit fsize=536870912', '--restart no', '--log-driver none', '--stop-timeout 1',
  ])('has %s', (setting) => {
    expect(text).toContain(setting);
  });

  it('mounts the input read-only and only the workspace writable', () => {
    const mounts = createArguments(spec).filter((a) => a.startsWith('type='));
    expect(mounts).toEqual(['type=bind,source=/scratch/in,target=/in,bind-propagation=rprivate,readonly', 'type=bind,source=/scratch/workspace,target=/workspace,bind-propagation=rprivate']);
    expect(createArguments({ ...spec, workspace: null }).filter((a) => a.startsWith('type='))).toHaveLength(1);
  });

  it('passes no variable but the home directory and the names of profile and image', () => {
    const args = createArguments(spec);
    expect(args.filter((_, i) => args[i - 1] === '--env')).toEqual(['HOME=/tmp', 'STRATOVIGIL_PROFILE=stratovigil.confinement-profile/v0.2', `STRATOVIGIL_IMAGE=${IMAGE}`]);
  });

  it('never runs as root', () => {
    expect(confinedUser(0, 0)).toBe('10001:10001');
    expect(confinedUser(1000, 1000)).toBe('1000:1000');
    expect(confinedUser(1000, 0)).toBe('1000:10001');
  });
});

describe('comparison with what the engine reports', () => {
  it('accepts the profile, and a protected path more', () => {
    expect(differences(container(), spec)).toEqual([]);
    expect(after((c) => { (part(c, 'HostConfig')['MaskedPaths'] as string[]).push('/proc/more'); })).toEqual([]);
    expect(after((c) => { c['AppArmorProfile'] = 'docker-default'; })).toEqual([]);
    expect(after((c) => { Object.assign(c, { Id: 'x', Name: '/x', RestartCount: 0, ExecIDs: null }); part(c, 'NetworkSettings')['SandboxID'] = 'x'; })).toEqual([]);
  });

  it('refuses a change of any single setting, reported or missing', () => {
    // `Labels` counts only for the label of the run; the attached streams change nothing.
    const free = new Set(['Labels', 'AttachStdout', 'AttachStderr']);
    let seen = 0;
    for (const name of ['HostConfig', 'Config']) {
      for (const key of Object.keys(part(container(), name)).filter((k) => !free.has(k))) {
        seen += 1;
        expect(after((c) => { part(c, name)[key] = 'other'; }), `${name}.${key}`).not.toEqual([]);
        const value = part(container(), name)[key];
        const isEmptySetting = [null, false, 0, ''].includes(value as null) || (typeof value === 'object' && ['[]', '{}', '[0,0]'].includes(JSON.stringify(value)));
        expect(after((c) => { Reflect.deleteProperty(part(c, name), key); }).length > 0, `${name}.${key} missing`).toBe(!isEmptySetting);
      }
    }
    expect(seen).toBeGreaterThan(35);
  });

  it.each<[string, (c: Json) => void]>([
    ['network', (c) => { part(c, 'NetworkSettings')['Networks'] = { bridge: {} }; }],
    ['second network', (c) => { part(c, 'NetworkSettings')['Networks'] = { none: {}, bridge: {} }; }],
    ['published port', (c) => { part(c, 'NetworkSettings')['Ports'] = { '80/tcp': [{ HostPort: '80' }] }; }],
    ['another image', (c) => { c['Image'] = `sha256:${'9'.repeat(64)}`; }],
    ['another program', (c) => { c['Path'] = 'sh'; }],
    ['other arguments', (c) => { c['Args'] = ['-e', '1']; }],
    ['a capability', (c) => { part(c, 'HostConfig')['CapAdd'] = ['CAP_NET_ADMIN']; }],
    ['no seccomp', (c) => { part(c, 'HostConfig')['SecurityOpt'] = ['no-new-privileges', 'seccomp=unconfined']; }],
    ['one more security option', (c) => { part(c, 'HostConfig')['SecurityOpt'] = ['no-new-privileges', 'seccomp=builtin', 'something=new']; }],
    ['AppArmor off', (c) => { c['AppArmorProfile'] = 'unconfined'; }],
    ['kernel paths visible', (c) => { part(c, 'HostConfig')['MaskedPaths'] = ['/proc/kcore']; }],
    ['kernel paths writable', (c) => { part(c, 'HostConfig')['ReadonlyPaths'] = []; }],
    ['no stop timeout', (c) => { delete part(c, 'Config')['StopTimeout']; }],
    ['another stop timeout', (c) => { part(c, 'Config')['StopTimeout'] = 10; }],
    ['a stop timeout of none', (c) => { part(c, 'Config')['StopTimeout'] = 0; }],
    ['a stop timeout that is text', (c) => { part(c, 'Config')['StopTimeout'] = '1'; }],
    ['swap', (c) => { part(c, 'HostConfig')['MemorySwap'] = -1; }],
    ['one more variable', (c) => { (part(c, 'Config')['Env'] as string[]).push('AWS_PROFILE=x'); }],
    ['the label of another run', (c) => { part(c, 'Config')['Labels'] = {}; }],
    ['a setting this build does not know', (c) => { part(c, 'HostConfig')['NewSetting'] = { Enabled: true }; }],
    ['the same in the container settings', (c) => { part(c, 'Config')['NewSetting'] = 1; }],
    ['a part this build does not know', (c) => { c['NewPart'] = { Enabled: true }; }],
    ['a network setting this build does not know', (c) => { part(c, 'NetworkSettings')['Gateway'] = '10.0.0.1'; }],
    ['another value of the label', (c) => { part(c, 'Config')['Labels'] = { 'stratovigil.confined': 'r2' }; }],
    ['input writable', (c) => { delete ((part(c, 'HostConfig')['Mounts'] as Json[])[0] ?? {})['ReadOnly']; }],
    ['input writable in effect', (c) => { ((c['Mounts'] as Json[])[0] ?? {})['RW'] = true; }],
    ['another source', (c) => { ((c['Mounts'] as Json[])[0] ?? {})['Source'] = '/scratch'; }],
    ['shared propagation', (c) => { ((c['Mounts'] as Json[])[1] ?? {})['Propagation'] = 'shared'; }],
    ['one more mount', (c) => { (c['Mounts'] as Json[]).push({ Type: 'bind', Source: '/', Destination: '/host', RW: false, Propagation: 'rprivate' }); }],
    ['one mount twice', (c) => { (c['Mounts'] as Json[])[1] = (c['Mounts'] as Json[])[0] ?? {}; }],
    ['nothing at all', (c) => { for (const key of Object.keys(c)) Reflect.deleteProperty(c, key); }],
  ])('refuses %s', (_name, change) => {
    expect(after(change)).not.toEqual([]);
  });

  it('knows how Docker Desktop names a host directory, and no other name', () => {
    const source = String.raw`C:\Temp\run 1\in`;
    for (const seen of [source, 'C:/Temp/run 1/in', '/run/desktop/mnt/host/c/Temp/run 1/in', '/host_mnt/c/Temp/run 1/in', '/mnt/host/c/Temp/run 1/in']) expect(sameSource(source, seen), seen).toBe(true);
    for (const seen of [String.raw`D:\Temp\run 1\in`, String.raw`C:\Temp\run 1`, '/Temp/run 1/in', '', null]) expect(sameSource(source, seen), String(seen)).toBe(false);
    expect(sameSource('/private/tmp/in', '/host_mnt/private/tmp/in')).toBe(true);
    expect(sameSource('/tmp/in', '/tmp/in/..')).toBe(false);
  });
});

describe('the image', () => {
  const { image } = new FakeRuntime();
  const changed = (change: (config: Json) => void): string[] => {
    const value = structuredClone(image);
    change(part(value, 'Config'));
    return imageProblems(value, IMAGE, DISTRIBUTION);
  };

  it('must be named by its id and hold the build of the wrapper', () => {
    expect(imageProblems(image, IMAGE, DISTRIBUTION)).toEqual([]);
    expect(imageProblems({ ...image, Id: 'stratovigil:latest' }, 'stratovigil:latest', DISTRIBUTION)).not.toEqual([]);
    expect(imageProblems(image, `sha256:${'8'.repeat(64)}`, DISTRIBUTION)).not.toEqual([]);
    expect(imageProblems(image, IMAGE, '0'.repeat(64))).not.toEqual([]);
    expect(imageProblems({ ...image, Os: 'windows' }, IMAGE, DISTRIBUTION)).not.toEqual([]);
    expect(changed((c) => { c['Labels'] = null; })).not.toEqual([]);
  });

  it('may set only the variables of the base image', () => {
    expect(changed((c) => { c['Env'] = ['PATH=/bin', 'NODE_VERSION=1']; })).toEqual([]);
    expect(changed((c) => { c['Env'] = ['PATH=/bin', 'NODE_OPTIONS=--inspect']; })).toEqual(['the image sets the variable NODE_OPTIONS']);
  });
});

describe('the settings in a record', () => {
  it('name no directory of the host and do not depend on the run', () => {
    const effective = effectiveConfiguration(container(), spec);
    expect(JSON.stringify(effective)).not.toContain('/scratch');
    const other = { ...spec, input: '/elsewhere/in', workspace: '/elsewhere/workspace', run: 'r2' };
    expect(effectiveConfiguration(describeContainer(createArguments(other)), other)).toEqual(effective);
  });
});

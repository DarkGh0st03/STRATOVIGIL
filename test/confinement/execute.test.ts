// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { ConfinementRefused, executeConfined, type ConfinedRequest } from '../../src/application/confinement/execute.js';
import { DEFAULT_LIMITS } from '../../src/application/confinement/profile.js';
import { CONTAINER, DISTRIBUTION, FakeRuntime, IMAGE } from './fake-runtime.js';

const request = (changes: Partial<ConfinedRequest> = {}): ConfinedRequest => ({
  image: IMAGE,
  distribution: DISTRIBUTION,
  argv: ['x'],
  input: '/scratch/in',
  workspace: '/scratch/workspace',
  user: '10001:10001',
  // Shorter than the time limit of a test, so that a bound that does not work gives a failed expectation.
  limits: { ...DEFAULT_LIMITS, wallMs: 5_000 },
  excess: () => Promise.resolve(null),
  ...changes,
});
const forever = (): Promise<never> => new Promise(() => undefined);
const runtimeWith = (changes: Partial<FakeRuntime>): FakeRuntime => Object.assign(new FakeRuntime(), changes);

describe('before the start', () => {
  it('creates, inspects, starts, inspects again and removes, in this order', async () => {
    const runtime = new FakeRuntime();
    const run = await executeConfined(runtime, request());
    expect(run).toMatchObject({ ending: 'exited', exitCode: 0, removed: true, leftovers: [] });
    expect(runtime.steps).toEqual(['create', 'inspect', 'start', 'inspect', 'remove']);
  });

  it('starts nothing when a setting differs, and removes the container', async () => {
    const runtime = runtimeWith({ alter: (c) => { (c['HostConfig'] as Record<string, unknown>)['Privileged'] = true; } });
    await expect(executeConfined(runtime, request())).rejects.toBeInstanceOf(ConfinementRefused);
    expect(runtime.steps).toEqual(['create', 'inspect', 'remove']);
  });

  it.each<[string, (r: FakeRuntime) => void]>([
    ['the engine does not answer', (r) => { r.describe = () => Promise.reject(new Error('no engine')); }],
    ['the engine runs other containers', (r) => { r.engine = { ...r.engine, osType: 'windows' }; }],
    ['the engine has no seccomp', (r) => { r.engine = { ...r.engine, securityOptions: ['name=cgroupns'] }; }],
    ['the image is missing', (r) => { r.inspectImage = () => Promise.reject(new Error('No such image')); }],
    ['the image is of another build', (r) => { r.image = { ...r.image, Config: {} }; }],
    ['the containers cannot be listed', (r) => { r.list = () => Promise.reject(new Error('no list')); }],
    ['the container cannot be created', (r) => { r.create = () => Promise.reject(new Error('no space')); }],
    ['the container cannot be inspected', (r) => { r.inspect = () => Promise.reject(new Error('gone')); }],
  ])('is refused when %s', async (_name, change) => {
    const runtime = new FakeRuntime();
    change(runtime);
    await expect(executeConfined(runtime, request())).rejects.toBeInstanceOf(ConfinementRefused);
    expect(runtime.steps).not.toContain('start');
  });

  it('starts nothing after an interruption', async () => {
    const runtime = new FakeRuntime();
    await expect(executeConfined(runtime, request({ signal: AbortSignal.abort() }))).rejects.toBeInstanceOf(ConfinementRefused);
    expect(runtime.steps).not.toContain('start');
  });

  it.each([
    { ExitCode: 127, Error: 'exec failed', StartedAt: '2026-01-01T00:00:00Z' },
    { ExitCode: 0, Error: '', StartedAt: '0001-01-01T00:00:00Z' },
    { ExitCode: 0, Error: '' },
  ])('is a refusal when the engine did not start the container: %j', async (state) => {
    const runtime = runtimeWith({ alterAfter: (c) => { c['State'] = { Running: false, ...state }; } });
    await expect(executeConfined(runtime, request())).rejects.toThrow('did not start');
    expect(runtime.steps.at(-1)).toBe('remove');
  });
});

describe('the end of a run', () => {
  const limits = (changes: object): Partial<ConfinedRequest> => ({ limits: { ...DEFAULT_LIMITS, ...changes } });

  it('leaves the exit code to a command that ended by itself', async () => {
    const run = await executeConfined(runtimeWith({ behaviour: () => Promise.resolve({ code: 65, stdout: 'a', stderr: 'b' }) }), request());
    expect(run).toMatchObject({ ending: 'exited', exitCode: 65, stdout: 'a', stderr: 'b' });
  });

  it('kills at the deadline', async () => {
    const runtime = runtimeWith({ behaviour: forever });
    const run = await executeConfined(runtime, request(limits({ wallMs: 30 })));
    expect(run).toMatchObject({ ending: 'timeout', removed: true });
    expect(run.wallMs).toBeLessThan(2_000);
    expect(runtime.steps).toEqual(['create', 'inspect', 'start', 'kill', 'inspect', 'remove']);
  });

  it('kills when the workspace passes its bound, or cannot be measured', async () => {
    const measures: [string, ReturnType<typeof request>['excess']][] = [
      ['output-limit', () => Promise.resolve('output-limit')],
      ['disk-space', () => Promise.resolve('disk-space')],
      ['output-limit', () => Promise.reject(new Error('unreadable'))],
    ];
    for (const [ending, excess] of measures) {
      expect(await executeConfined(runtimeWith({ behaviour: forever }), request({ excess })), String(excess)).toMatchObject({ ending });
    }
  });

  it('finds a workspace past its bound also when the command ended first', async () => {
    for (const ending of ['output-limit', 'disk-space'] as const) expect(await executeConfined(new FakeRuntime(), request({ excess: () => Promise.resolve(ending) }))).toMatchObject({ ending });
  });

  it('kills when the output passes its bound', async () => {
    const behaviour: FakeRuntime['behaviour'] = ({ options }) => { options.onOverflow(); return forever(); };
    expect(await executeConfined(runtimeWith({ behaviour }), request())).toMatchObject({ ending: 'output-limit' });
  });

  it('kills when it is interrupted', async () => {
    const interrupted = new AbortController();
    const behaviour: FakeRuntime['behaviour'] = () => { interrupted.abort(); return forever(); };
    expect(await executeConfined(runtimeWith({ behaviour }), request({ signal: interrupted.signal }))).toMatchObject({ ending: 'interrupted', removed: true });
  });

  it.each<[string, string, (state: Record<string, unknown>, container: Record<string, unknown>) => void]>([
    ['memory ran out', 'out-of-memory', (s) => { s['OOMKilled'] = true; }],
    ['memory ran out for a part of it', 'out-of-memory', (s) => { s['OOMKilled'] = true; s['ExitCode'] = 0; }],
    ['a signal ended it', 'killed', (s) => { s['ExitCode'] = 137; }],
    ['it still runs', 'killed', (s) => { s['Running'] = true; }],
    ['the engine gives no exit code', 'killed', (s) => { delete s['ExitCode']; }],
    ['its settings are not those of the start', 'killed', (_s, c) => { (c['HostConfig'] as Record<string, unknown>)['Memory'] = 1; }],
    ['a harmless setting changed', 'killed', (_s, c) => { (c['HostConfig'] as Record<string, unknown>)['CapAdd'] = []; }],
    ['the out-of-memory killer is off after the start', 'killed', (_s, c) => { (c['HostConfig'] as Record<string, unknown>)['OomKillDisable'] = true; }],
  ])('does not speak for the command when %s', async (_name, ending, change) => {
    const runtime = runtimeWith({ alterAfter: (c) => { change(c['State'] as Record<string, unknown>, c); } });
    expect((await executeConfined(runtime, request())).ending).toBe(ending);
  });

  it.each([[false, null], [null, false], [false, false], [null, null], [false, undefined]])('takes no killer that is on for a change: %j, then %j', async (before, after) => {
    const set = (value: unknown) => (c: Record<string, unknown>): void => { (c['HostConfig'] as Record<string, unknown>)['OomKillDisable'] = value; };
    expect(await executeConfined(runtimeWith({ alter: set(before), alterAfter: set(after) }), request())).toMatchObject({ ending: 'exited', changed: [] });
  });

  it('starts nothing when the out-of-memory killer is off', async () => {
    const runtime = runtimeWith({ alter: (c) => { (c['HostConfig'] as Record<string, unknown>)['OomKillDisable'] = true; } });
    await expect(executeConfined(runtime, request())).rejects.toThrow('HostConfig.OomKillDisable');
    expect(runtime.steps).not.toContain('start');
  });

  it('names the settings that changed, of every part', async () => {
    const alterAfter = (c: Record<string, unknown>): void => {
      Object.assign(c['HostConfig'] as object, { Memory: 1, NewSetting: null });
      delete (c['Config'] as Record<string, unknown>)['Hostname'];
      Object.assign(c, { Image: 'x', AppArmorProfile: 'unconfined', Mounts: [] });
      (c['NetworkSettings'] as Record<string, unknown>)['Networks'] = { bridge: {} };
    };
    const { changed } = await executeConfined(runtimeWith({ alterAfter }), request());
    expect([...changed].sort()).toEqual(['Config.Hostname', 'HostConfig.Memory', 'HostConfig.NewSetting', 'appArmorProfile', 'image', 'mounts', 'networks']);
  });

  it.each([1, null])('does not speak for the command when the client that carried its output ended with %j', async (clientCode) => {
    expect(await executeConfined(runtimeWith({ clientCode }), request())).toMatchObject({ ending: 'output-lost', exitCode: 0 });
  });

  it('says when the container could not be removed, and which ones were there before', async () => {
    expect(await executeConfined(runtimeWith({ removable: false, leftovers: ['old'] }), request())).toMatchObject({ removed: false, leftovers: ['old'] });
  });

  it('removes the container when the engine fails during the run', async () => {
    const runtime = runtimeWith({ start: () => Promise.reject(new Error('connection lost')) });
    await expect(executeConfined(runtime, request())).rejects.toThrow('connection lost');
    expect(runtime.steps.at(-1)).toBe('remove');
    expect(CONTAINER).toHaveLength(64);
  });
});

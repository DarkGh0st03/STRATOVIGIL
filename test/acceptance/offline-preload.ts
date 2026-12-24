// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Preloaded into a process and its workers: the functions of node that open a
 * socket, ask for a name or start another process throw, and say so on
 * standard error. It shows that none of them was tried. It is not a sandbox:
 * code that hides from it, or a native addon, would pass.
 */
import childProcess from 'node:child_process';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { writeSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';

const refuse = (what: string) => (): never => {
  // Not through the stream: a parent may drain the one of its worker.
  writeSync(2, `offline: ${what} was tried\n`);
  throw new Error(`offline: ${what}`);
};
net.Socket.prototype.connect = refuse('a connection');
net.Server.prototype.listen = refuse('a listener');
dgram.createSocket = refuse('a datagram socket');
for (const asks of [dns, dns.promises, dns.Resolver.prototype, dns.promises.Resolver.prototype]) {
  for (const name of Object.getOwnPropertyNames(asks).concat(Object.getOwnPropertyNames(Object.getPrototypeOf(asks)))) {
    if (/^(?:lookup|resolve|reverse)/u.test(name)) Object.defineProperty(asks, name, { value: refuse('a name'), configurable: true, writable: true, enumerable: true });
  }
}
for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) Object.assign(childProcess, { [name]: refuse('a process') });
// What the asynchronous ones and a cluster go through, also where they were taken before this ran.
Object.assign(childProcess.ChildProcess.prototype, { spawn: refuse('a process') });
syncBuiltinESMExports();

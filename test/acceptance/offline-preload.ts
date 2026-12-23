// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Preloaded into a process and its workers: every way of node to open a
 * socket, to ask for a name or to start another process throws, and says so
 * on standard error. It shows that nothing was tried. It is not a sandbox.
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
Object.assign(dns, { lookup: refuse('a name'), resolve: refuse('a name') });
Object.assign(dns.promises, { lookup: refuse('a name'), resolve: refuse('a name') });
Object.assign(childProcess, { spawn: refuse('a process'), spawnSync: refuse('a process'), exec: refuse('a process'), execFile: refuse('a process'), fork: refuse('a process') });
syncBuiltinESMExports();

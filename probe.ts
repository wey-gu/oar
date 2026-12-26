// Drives kimi-code's own OAuthManager and FileTokenStorage. No network, synthetic tokens.
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OAuthUnauthorizedError } from './src/errors';
import { OAuthManager } from './src/oauth-manager';
import { FileTokenStorage } from './src/storage';

const NAME = 'kimi-code';
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const token = (n: number, left: number) => ({ accessToken: `access-${n}`, refreshToken: `refresh-${n}`,
  expiresAt: Math.floor(Date.now() / 1000) + left, scope: 'test', tokenType: 'Bearer', expiresIn: 900 });

if (process.argv[2] === 'read') {
  // What every other Kimi process does to look up the login: FileTokenStorage.load, no lock.
  const storage = new FileTokenStorage(join(process.argv[3]!, 'credentials'));
  const pause = Number(process.argv[4]);
  process.send!('ready');
  for (;;) { await storage.load(NAME); await sleep(pause); }
}
async function run(label: string, pause: number | null, readers: number, rounds: number): Promise<void> {
  const home = mkdtempSync(join(tmpdir(), 'kimi-save-'));
  const storage = new FileTokenStorage(join(home, 'credentials'));
  await storage.save(NAME, token(0, -10));
  const children = pause === null ? [] : Array.from({ length: readers }, () =>
    spawn(process.execPath, [...process.execArgv, fileURLToPath(import.meta.url), 'read', home, String(pause)], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] }));
  await Promise.all(children.map((c) => new Promise((r) => c.once('message', r))));
  let current = 0; let failed = 0; let signedOut = 0; const codes: Record<string, number> = {};
  for (let i = 0; i < rounds; i++) {
    // A login host that rotates: only the newest refresh token works.
    current = i * 10;
    for (;;) { try { await storage.save(NAME, token(current, -10)); break; } catch { await sleep(5); } }
    const refreshTokenImpl = async (_c: unknown, refresh: string) => {
      if (refresh !== `refresh-${current}`) { throw new OAuthUnauthorizedError('invalid_grant', { httpStatus: 401, oauthErrorCode: 'invalid_grant' } as never); }
      current += 1; await sleep(20); return token(current, 900);
    };
    const manager = () => new OAuthManager({ config: { name: NAME, oauthHost: 'http://127.0.0.1:1', clientId: 'x' }, storage, configDir: home, refreshTokenImpl });
    try { await manager().ensureFresh(); } catch (error) {
      failed++; const code = String((error as NodeJS.ErrnoException).code ?? error); codes[code] = (codes[code] ?? 0) + 1;
      try { await manager().ensureFresh(); } catch { /* the retired token is refused */ }
      if (JSON.parse(readFileSync(join(home, 'credentials', `${NAME}.json`), 'utf8')).refresh_token === '') { signedOut++; }
    }
  }
  for (const c of children) { c.kill(); }
  console.log(`RESULT ${process.platform} node ${process.version} | ${label} | refreshes ${rounds} | save failed ${failed} ${JSON.stringify(codes)} | signed out ${signedOut}`);
}
const n = Number(process.env.ROUNDS ?? 200);
await run('no reader', null, 0, n);
await run('1 reader, every 25 ms', 25, 1, n);
await run('1 reader, every 1 ms', 1, 1, n);
await run('4 readers, every 1 ms', 1, 4, n);

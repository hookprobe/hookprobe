// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A real browser with passkeys goes the whole way: owner key, invitation, sign-in, changes, MySQL, restart.
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import https from 'node:https';
import http from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
const { chromium } = createRequire(`${process.env.PLAYWRIGHT_FROM}/`)('playwright');

const [server, connector, port, storePort, storeKey, dir] = process.argv.slice(2);
const HOST = 'signin.example';
// HTTPS in front, as the device has it: passkeys and the passkey check accept nothing else.
const front = https.createServer({ key: readFileSync(`${dir}/tls.key`), cert: readFileSync(`${dir}/tls.pem`) }, (q, a) => {
  const on = http.request({ port, method: q.method, path: q.url, headers: q.headers }, (r) => { a.writeHead(r.statusCode, r.headers); r.pipe(a); });
  on.on('error', () => a.destroy());
  q.pipe(on);
}).listen(0, '127.0.0.1');
await once(front, 'listening');
const base = `https://${HOST}:${front.address().port}`;
let bad = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok ' : 'BAD'} ${what}`); if (!ok) bad++; };
setTimeout(() => { console.log('BAD took too long'); for (const p of children) p.kill(); process.exit(1); }, 80000).unref();
const refused = async (p, why, what) => { const [no, e] = await p.then((v) => [false, `NOT refused: ${JSON.stringify(v)}`], (e) => [true, e.message]); check(no && e.includes(why), `${what} (${e.split('\n')[0].replace('page.evaluate: ', '').slice(0, 90)})`); };

const owner = generateKeyPairSync('ed25519');
const ownerPublic = owner.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const memory = `${dir}/memory`;
const children = new Set();
async function run(cmd, args, ready) {
  const p = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'inherit'] });
  children.add(p);
  let out = '';
  await new Promise((done, fail) => {
    p.stdout.on('data', (d) => { out += d; if (out.includes(ready)) done(); });
    p.on('exit', () => fail(new Error(`${cmd} ended: ${out}`)));
  });
  return { p, out };
}
const stop = async ({ p }) => { children.delete(p); const gone = once(p, 'exit'); p.kill(); await gone; };
const heqk = () => run(server, [port, base, `127.0.0.1:${storePort}`, storeKey, ownerPublic, memory], 'ready');
const store = async () => { // it says nothing when it is ready
  const p = spawn(connector, ['run', `${dir}/conf`], { stdio: 'inherit' });
  children.add(p);
  const { connect } = await import('node:net');
  for (let i = 0; i < 100; i++) {
    const s = connect(Number(storePort), '127.0.0.1');
    const up = await Promise.race([once(s, 'connect').then(() => true, () => false)]);
    s.destroy();
    if (up) return { p };
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('the connector did not start');
};

let db = await store();
let os = await heqk();
const browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${readFileSync(`${dir}/spki`, 'utf8').trim()}`, `--host-resolver-rules=MAP ${HOST} 127.0.0.1`] });
async function person(options = {}) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(base);
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, ...options } });
  return { context, page, cdp, authenticatorId, do: (f, ...a) => page.evaluate(([f, a]) => window[f](...a), [f, a]) };
}
async function byOwner(who, op, fields, key = owner.privateKey) {
  const { raw } = await who.do('post', '/ask-owner', { op: Buffer.from(op).toString('hex'), ...fields });
  return who.do('post', '/approve', { owner: sign(null, Buffer.from(raw, 'hex'), key).toString('hex') });
}
const HOUR = (3600).toString(16).padStart(16, '0');

try {
  const ana = await person();
  const bob = await person({ defaultBackupEligibility: true, defaultBackupState: true }); // a phone, copied to a cloud

  // the owner key invites the first admin
  await refused(ana.do('signIn'), '', 'nobody can sign in on a new system');
  const first = await ana.do('invitation');
  await refused(byOwner(ana, 'invite', { role: '04', key: first.key, seconds: HOUR }, generateKeyPairSync('ed25519').privateKey), 'Proof', 'another owner key is refused');
  check((await byOwner(ana, 'invite', { role: '04', key: first.key, seconds: HOUR })).number === '0000000000000001', 'the owner key invites the first admin');
  const thief = await person();
  await refused(thief.do('enrol', 1, (await thief.do('invitation')).secret), 'Proof', 'an invitation that was made up is refused');
  await ana.do('enrol', 1, first.secret);
  await refused(ana.do('post', '/me'), 'not signed in', 'enrolling does not sign in');
  let me = await ana.do('signIn');
  check(me.user === '1' && me.role === 'Admin', 'Ana signs in with her passkey and is admin');

  // the admin invites an analyst
  const second = await ana.do('invitation');
  const invited = parseInt((await ana.do('change', 'invite', { role: '02', key: second.key, seconds: 3600 })).number, 16);
  await bob.do('enrol', invited, second.secret);
  me = await bob.do('signIn');
  check(me.role === 'Analyst', 'Bob enrols with his invitation, signs in and is analyst');
  await refused(bob.do('change', 'remove', { user: 1 }), 'NotAllowed', 'an analyst cannot remove anybody');
  await refused(ana.do('change', 'role', { user: invited, role: '04' }), 'NeedsHardwareKey', 'a copied passkey cannot become admin');
  await ana.do('change', 'role', { user: invited, role: '03' });
  check((await bob.do('post', '/me')).role === 'Responder', "Bob's open session has the new role at once");

  // a session token from somewhere else, another site, a missing PIN
  const cookies = await bob.context.cookies();
  check(cookies.length === 2 && cookies.every((c) => c.secure && c.httpOnly && c.sameSite === 'Strict'), 'scripts and other sites cannot use the cookies');
  const r = await fetch(`http://127.0.0.1:${port}/me`, { method: 'POST', headers: { cookie: cookies.map((c) => `${c.name}=${c.value}`).join('; '), origin: 'https://evil.example' } });
  check(r.status === 403 && (await r.text()) === 'another site', 'a request from another site is refused, even with the cookies');
  await ana.cdp.send('WebAuthn.setUserVerified', { authenticatorId: ana.authenticatorId, isUserVerified: false });
  await refused(ana.do('signIn'), 'NotAllowedError', 'no PIN or fingerprint: the browser gives nothing');
  await ana.cdp.send('WebAuthn.setUserVerified', { authenticatorId: ana.authenticatorId, isUserVerified: true });

  // the copy of a hardware key
  const { credentials: [real] } = await ana.cdp.send('WebAuthn.getCredentials', { authenticatorId: ana.authenticatorId });
  await ana.do('signIn');
  await ana.do('signIn');
  await ana.cdp.send('WebAuthn.removeCredential', { authenticatorId: ana.authenticatorId, credentialId: real.credentialId });
  await ana.cdp.send('WebAuthn.addCredential', { authenticatorId: ana.authenticatorId, credential: real });
  await refused(ana.do('signIn'), 'CopiedKey', 'an older copy of the key is noticed');
  await ana.cdp.send('WebAuthn.removeCredential', { authenticatorId: ana.authenticatorId, credentialId: real.credentialId });
  await ana.cdp.send('WebAuthn.addCredential', { authenticatorId: ana.authenticatorId, credential: { ...real, signCount: 1000 } });
  await ana.do('signIn');

  // the admin role takes two admins
  await refused(ana.do('change', 'invite', { role: '04', key: second.key, seconds: 3600 }), 'OwnerKey', 'one admin alone cannot make another one');
  const cid = await person();
  const third = await cid.do('invitation');
  const cidNo = parseInt((await byOwner(ana, 'invite', { role: '04', key: third.key, seconds: HOUR })).number, 16);
  await cid.do('enrol', cidNo, third.secret);
  await cid.do('signIn');
  const dan = await person();
  const fourth = await dan.do('invitation');
  check((await ana.do('change', 'invite', { role: '04', key: fourth.key, seconds: 3600 })).waits === 'second', 'with two admins, the first touch only asks the other one');
  await refused(ana.do('second'), 'NotAllowed', 'the first admin cannot be the second one as well');
  await refused(bob.do('second'), 'NotAllowed', 'nor can somebody who is not an admin');
  const done = await cid.do('second');
  check(done.change.startsWith('Invite { role: Admin'), 'the second admin sees the change and approves it');
  await dan.do('enrol', parseInt(done.number, 16), fourth.secret);
  check((await dan.do('signIn')).role === 'Admin', 'Dan enrols and is admin');

  // the connector goes away while a change is written
  await stop(db);
  await refused(ana.do('change', 'role', { user: invited, role: '01' }), '', 'without the store a change is not done');
  await refused(bob.do('post', '/me'), '', 'and nothing goes on before it is written');
  db = await store();
  check((await bob.do('post', '/me')).role === 'Viewer', 'when the store is back, the same change is written once');

  // what a thief of the database gets
  const { bytes } = await ana.do('post', '/stored');
  const readable = ['HQIDCHG1', 'webauthn', HOST].map((t) => Buffer.from(t).toString('hex')).concat(Buffer.from(real.credentialId, 'base64').toString('hex'));
  check(bytes.length > 4000 && readable.every((t) => !bytes.includes(t)), `the database holds ${bytes.length / 2} bytes and nothing readable`);

  // the device starts again
  await stop(os);
  os = await heqk();
  check(os.out.includes('ready, 10 changes'), `after a restart the chain is loaded and checked again (${os.out.trim()})`);
  await refused(ana.do('post', '/me'), 'not signed in', 'sessions do not survive a restart');
  check((await ana.do('signIn')).role === 'Admin', 'Ana signs in again');
  await bob.do('signIn');
  await ana.do('change', 'remove', { user: invited });
  await refused(bob.do('post', '/me'), 'session over: Person', 'Bob is removed: his open session ends at once');
  await refused(bob.do('signIn'), 'Unknown', 'and his passkey opens nothing');

  // somebody cuts the last change off the store: the device remembers it. Here the memory is made one change newer.
  await stop(os);
  const kept = readFileSync(memory, 'utf8');
  writeFileSync(memory, kept.replace(/^11\n/, '12\n'));
  os = await heqk();
  check(os.out.includes('not loaded'), `a store that lost a change is noticed (${os.out.split('\n')[0]})`);
  await refused(ana.do('signIn'), 'Unknown', 'and nobody gets in');
} catch (e) {
  check(false, e.stack);
} finally {
  await browser.close();
  for (const p of children) p.kill();
}
console.log(bad ? `${bad} BAD` : 'all ok');
process.exit(bad ? 1 : 0);

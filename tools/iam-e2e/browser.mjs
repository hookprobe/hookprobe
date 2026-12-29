// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A real browser with passkeys goes the whole way: owner key, invitation, sign-in, changes, MySQL, restart.
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import https from 'node:https';
import http from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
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
setTimeout(() => { console.log('BAD took too long'); for (const p of children) p.kill(); process.exit(1); }, 100000).unref();
const refused = async (p, why, what) => { const [no, e] = await p.then((v) => [false, `NOT refused: ${JSON.stringify(v)}`], (e) => [true, e.message]); check(no && e.includes(why), `${what} (${e.split('\n')[0].replace('page.evaluate: ', '').slice(0, 90)})`); };

const owner = generateKeyPairSync('ed25519');
const ownerPublic = owner.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
// The owner signs with the owner's own tool, which reads the bytes with its own decoder and says what they do.
const TOOL = new URL('../owner-sign/identity-sign.py', import.meta.url).pathname;
const pem = (key, name) => { writeFileSync(`${dir}/${name}`, key.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 }); return `${dir}/${name}`; };
const ownerFile = pem(owner.privateKey, 'owner.pem');
const note = `${dir}/note`;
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
const heqk = () => run(server, [port, base, `127.0.0.1:${storePort}`, storeKey, ownerPublic, note], 'ready');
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
async function byOwner(who, op, fields, words, key = ownerFile) {
  const { raw } = await who.do('post', '/ask-owner', { op: Buffer.from(op).toString('hex'), ...fields });
  const number = Buffer.from(raw, 'hex').readBigUInt64BE(24);
  const t = spawnSync('python3', ['-I', TOOL, 'sign', key, raw, ...(fields.key ? [fields.key] : [])], { input: `${number}\n`, encoding: 'utf8' });
  check(t.status === 0 && t.stderr.includes(words) && !t.stderr.includes('CAREFUL'), `the owner is told: ${words}`);
  return who.do('post', '/approve', { owner: t.stdout.trim() });
}
const N = (n) => n.toString(16).padStart(16, '0');
const later = (seconds) => ana.do('post', '/later', { seconds: N(seconds) });
const HOUR = (3600).toString(16).padStart(16, '0');

let ana;
try {
  ana = await person();
  const bob = await person({ defaultBackupEligibility: true, defaultBackupState: true }); // a phone, copied to a cloud

  // the owner key invites the first admin
  await refused(ana.do('signIn'), '', 'nobody can sign in on a new system');
  const first = await ana.do('invitation');
  await refused(byOwner(ana, 'invite', { role: '04', key: first.key, seconds: HOUR }, 'INVITE a new person (number 1) as ADMIN', pem(generateKeyPairSync('ed25519').privateKey, 'other.pem')), 'Proof', 'another owner key is refused');
  check((await byOwner(ana, 'invite', { role: '04', key: first.key, seconds: HOUR }, 'INVITE a new person (number 1) as ADMIN')).number === '0000000000000001', 'the owner key invites the first admin');
  const thief = await person();
  // a service that puts its own invitation key under the owner's signature
  const swapped = await ana.do('post', '/ask-owner', { op: Buffer.from('invite').toString('hex'), role: '04', key: (await thief.do('invitation')).key, seconds: HOUR });
  const t = spawnSync('python3', ['-I', TOOL, 'sign', ownerFile, swapped.raw, first.key], { input: '2\n', encoding: 'utf8' });
  check(t.status === 1 && t.stdout === '' && t.stderr.includes('NOT the key of the person'), "the owner's tool does not sign an invitation with somebody else's key");
  await refused(thief.do('enrol', 1, (await thief.do('invitation')).secret), 'Writing', 'while the owner is asked, nobody else changes anything');
  await ana.do('post', '/withdraw');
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
  const cidNo = parseInt((await byOwner(ana, 'invite', { role: '04', key: third.key, seconds: HOUR }, 'as ADMIN')).number, 16);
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
  await refused(bob.do('post', '/me'), '', 'and the person it concerns is held up until it is written');
  check((await ana.do('post', '/me')).role === 'Admin', 'whoever it does not concern stays signed in');
  db = await store();
  await later(2);
  check((await bob.do('post', '/me')).role === 'Viewer', 'when the store is back, the same change is written once');

  // what a thief of the database gets
  const { bytes } = await ana.do('post', '/stored');
  const readable = ['HQIDCHG1', 'webauthn', HOST].map((t) => Buffer.from(t).toString('hex')).concat(Buffer.from(real.credentialId, 'base64').toString('hex'));
  check(bytes.length > 4000 && readable.every((t) => !bytes.includes(t)), `the database holds ${bytes.length / 2} bytes and nothing readable`);

  // names are kept apart from the chain, so that one can be deleted
  const text = (s) => Buffer.from(s).toString('hex');
  await ana.do('post', '/set-name', { name: text('Ana Example') });
  await bob.do('signIn');
  await bob.do('post', '/set-name', { name: text('Bob') });
  await bob.do('post', '/set-name', { name: text('Bob Example') });
  const names = await ana.do('post', '/names');
  check(names.person1 === text('Ana Example') && names[`person${invited}`] === text('Bob Example') && Object.keys(names).length === 2, 'an admin reads the names, the newest of each person');
  await refused(bob.do('post', '/names'), 'NotAllowed', 'somebody else does not');
  const sealedNames = (await ana.do('post', '/stored-names')).bytes;
  check(sealedNames.length > 100 && !sealedNames.includes(text('Example')) && !sealedNames.includes(text('Bob')), 'the database holds no readable name');

  // the record of who did what
  await later(60);
  const record = async (u) => {
    const all = {};
    for (let from = 0; ;) {
      const page = await u.do('post', '/record', { from: N(from) });
      const keys = Object.keys(page).filter((k) => k !== 'ended');
      for (const k of keys) all[k.slice(5)] = Buffer.from(page[k], 'hex').toString();
      if (+page.ended) return all;
      if (!keys.length) throw new Error('the end of the record is missing');
      from = Math.max(...keys.map((k) => +k.slice(5))) + 1;
    }
  };
  const inOrder = (r) => Object.keys(r).every((k, i) => +k === i + 1);
  const before = await record(ana);
  check(inOrder(before) && Object.values(before).join().includes('SignedIn(1)'), `an admin reads the record of who did what (${Object.keys(before).length} entries)`);
  await refused(bob.do('post', '/record', { from: N(0) }), 'NotAllowed', 'somebody else does not');
  const sealedRecord = (await ana.do('post', '/stored-record')).bytes;
  check(sealedRecord.length > 1000 && !sealedRecord.includes('7f000001'), 'the database holds no readable entry');

  // the device starts again, in the middle of a change that never reached the store
  await stop(db);
  await refused(ana.do('change', 'role', { user: invited, role: '02' }), '', 'a change on its way when the power goes');
  check(readFileSync(note).length > 400 && !readFileSync(note).includes('webauthn'), 'the device has the whole change in its note, sealed');
  await stop(os);
  db = await store();
  os = await heqk();
  check(os.out.includes('ready, 11 changes'), `after a restart the chain is checked again and the change goes on where it stopped (${os.out.trim()})`);
  await refused(ana.do('post', '/me'), 'not signed in', 'sessions do not survive a restart');
  check((await ana.do('signIn')).role === 'Admin', 'Ana signs in again');
  check(readFileSync(note).length === 57, 'the note is short again');
  await bob.do('signIn');
  check((await bob.do('post', '/me')).role === 'Analyst', 'Bob has the role that was given before the power went');
  // Ana's cookie, in another browser
  await thief.context.addCookies((await ana.context.cookies()).filter((c) => c.name === 'session'));
  await thief.do('post', '/me');
  await ana.do('signIn');
  for (const [op, fields, words] of [['role', { user: N(invited), role: '02' }, 'SET THE ROLE of person 3 to analyst'], ['lend', { user: N(invited), role: '03', seconds: HOUR }, 'LEND person 3 the role responder until'], ['remove', { user: N(invited) }, 'REMOVE person 3']]) {
    const { raw } = await ana.do('post', '/ask-owner', { op: Buffer.from(op).toString('hex'), ...fields });
    const t = spawnSync('python3', ['-I', TOOL, 'show', raw], { encoding: 'utf8' });
    check(t.status === 0 && t.stderr.includes(words), `the owner's tool reads: ${words}`);
  }

  // emergency: Cid has lost every passkey
  const again = await cid.do('invitation');
  await byOwner(ana, 'recover', { user: N(cidNo), key: again.key, seconds: HOUR }, `RECOVER person ${cidNo}: all their passkeys stop now`);
  await refused(cid.do('signIn'), 'Unknown', 'after a recovery the lost passkeys open nothing');
  const cid2 = await person();
  await cid2.do('enrol', cidNo, again.secret);
  check((await cid2.do('signIn')).role === 'Admin', 'Cid enrols a new passkey with the recovery and is admin again');

  await bob.do('signIn');
  await refused(bob.do('change', 'review'), 'NotAllowed', 'only an admin confirms the list of people and roles');
  await ana.do('change', 'review');
  check(true, 'Ana confirms it with a touch');
  await ana.do('change', 'remove', { user: invited });
  await refused(bob.do('post', '/me'), 'session over: Person', 'Bob is removed: his open session ends at once');
  await refused(bob.do('signIn'), 'Unknown', 'and his passkey opens nothing');
  await ana.do('post', '/drop-name', { user: N(invited) });
  const left = await ana.do('post', '/names');
  check(left.person1 === text('Ana Example') && Object.keys(left).length === 1, 'his name is deleted');

  const events = Buffer.from((await ana.do('post', '/events')).events, 'hex').toString();
  check([`Changed { number: 12, by: 0, whom: ${cidNo}, what: Recovered, admin_less: true }`, `Changed { number: 15, by: 1, whom: ${invited}, what: Removed, admin_less: false }`, `SessionEnded(${invited}, Person)`, 'Attack(Finding { kind: SessionElsewhere, user: Some(1)', `Changed { number: 11, by: 1, whom: ${invited}, what: Role(Analyst)`].every((e) => events.includes(e)) && !events.includes('Example'), `what happened is on record, by numbers and without names`);

  await later(60);
  const after = await record(ana);
  const lines = Object.values(after).join('\n');
  check(inOrder(after) && Object.keys(before).every((k) => after[k] === before[k]) && lines.includes('SignedIn(1)'), `the record outlives the restart (${Object.keys(after).length} entries)`);
  const changes = [...new Set([...lines.matchAll(/Changed { number: (\d+)/g)].map((m) => +m[1]))];
  check(changes.join() === Array.from({ length: 15 }, (_, i) => i + 1).join() && !lines.includes('Example'), 'and has all 15 changes in order, by numbers and without names');
  check(!os.out.includes('the record:'), 'nothing is wrong with it');

  // somebody cuts the last change off the store: the device remembers it. Here the note is made one change newer.
  await stop(os);
  const kept = readFileSync(note);
  kept.writeBigUInt64BE(kept.readBigUInt64BE(17) + 1n, 17);
  writeFileSync(note, kept);
  os = await heqk();
  check(os.out.includes('not loaded'), `a store that lost a change is noticed (${os.out.split('\n')[0]})`);
  await refused(ana.do('signIn'), 'NotLoaded', 'and nobody gets in');

  // the device was replaced: no note at all. The owner says that the list is complete
  await stop(os);
  writeFileSync(note, 'gone');
  os = await heqk();
  check(os.out.includes('NoNote'), `without its note the device does not start by itself (${os.out.split('\n')[0]})`);
  await refused(ana.do('signIn'), 'NotLoaded', 'and nobody gets in');
  const { raw: end } = await ana.do('post', '/the-end');
  await refused(ana.do('post', '/resume', { owner: '00'.repeat(64) }), 'not signed', 'a made-up signature changes nothing');
  const signed = spawnSync('python3', ['-I', TOOL, 'sign', ownerFile, end], { input: '15\n', encoding: 'utf8' });
  check(signed.status === 0 && signed.stderr.includes('number 15, made') && signed.stderr.includes('START AGAIN'), 'the owner is told: START AGAIN from change 15');
  await ana.do('post', '/resume', { owner: signed.stdout.trim() });
  check((await ana.do('signIn')).role === 'Admin' && readFileSync(note).length === 57, 'Ana signs in again, and there is a note');
} catch (e) {
  check(false, e.stack);
} finally {
  await browser.close();
  for (const p of children) p.kill();
}
console.log(bad ? `${bad} BAD` : 'all ok');
process.exit(bad ? 1 : 0);

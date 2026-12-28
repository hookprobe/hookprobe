// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A TEST server, never a product: it stands where `el0-iam` and the kernel will stand, so that a real browser can use
//! every part of ADR 0092 together: passkey, signed changes, sign-in, connector, MySQL.
//!
//! iam-e2e public                 (its key for the connector)
//! iam-e2e PORT ORIGIN CONNECTOR CONNECTOR_PUBLIC_HEX OWNER_PUBLIC_HEX MEMORY_FILE
//!
//! It follows the duties that the crates give their caller, in the order they give them. Requests are handled one after
//! another: one writer per customer. Fields are `name=hex` lines, so no JSON parser is needed.
use heqk_iam::{Author, Desk, Refusal, Session, Step, Time, Visitor, Waiting};
use heqk_idlog::{Head, Log, Memory, Op, Proof, Role, Site, Touch, MAX_RECORD};
use heqk_idstore::{CustomerKey, Kind, Link, Reply, Request, HELLO, MAX_REPLY, MAX_REQUEST, SEAL, TAG};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{initiator_read_msg2, initiator_write_msg1, InitiatorRandomness, KeyPair, ResponderPub};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The site the test browser is sent to. `browser.mjs` puts HTTPS in front.
const RP: &[u8] = b"signin.example";
const TENANT: [u8; 16] = *b"e2e-customer-001";
type Res<T> = Result<T, String>;
// Every record heqk can make has to fit into the store.
const _: () = assert!(MAX_RECORD + SEAL <= heqk_idstore::MAX_RECORD);

struct Os;
impl EntropySource for Os {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::getrandom(&mut b).expect("randomness");
    b
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// heqk's side of the connector.
struct Store {
    at: String,
    to: ResponderPub,
    line: Option<(TcpStream, Link)>,
    /// This customer's. A test key: where the real one comes from is open (ADR 0092 D9).
    key: CustomerKey,
}
impl Store {
    fn dial(&self) -> Res<(TcpStream, Link)> {
        let e = |e: std::io::Error| e.to_string();
        let mut s = TcpStream::connect(&self.at).map_err(e)?;
        s.set_read_timeout(Some(Duration::from_secs(15))).map_err(e)?;
        let rnd = InitiatorRandomness::from_entropy(&mut Os).map_err(|_| "randomness")?;
        let me = KeyPair::from_seed([5; 32].into()); // a test key
        let (msg1, pending) = initiator_write_msg1(&me, &self.to, &rnd, HELLO).ok_or("msg1")?;
        send(&mut s, msg1.as_slice())?;
        let (session, _) = initiator_read_msg2(pending, &receive(&mut s)?).map_err(|_| "msg2")?;
        Ok((s, Link::new(session)))
    }
    fn ask(&mut self, q: &Request) -> Res<Vec<u8>> {
        let (mut s, mut link) = match self.line.take() {
            Some(l) => l,
            None => self.dial()?,
        };
        let (mut plain, mut sealed) = (vec![0; MAX_REQUEST], vec![0; MAX_REQUEST + TAG]);
        let n = q.encode(&mut plain).ok_or("request")?;
        let n = link.seal(&plain[..n], &mut sealed).ok_or("seal")?;
        send(&mut s, &sealed[..n])?;
        let b = receive(&mut s)?;
        let mut out = vec![0; MAX_REPLY];
        let n = link.open(&b, &mut out).ok_or("open")?;
        out.truncate(n);
        self.line = Some((s, link));
        Ok(out)
    }
    fn kept(&mut self, q: &Request) -> Res<()> {
        match Reply::decode(&self.ask(q)?) {
            Some(Reply::Kept) => Ok(()),
            other => Err(format!("the store says {other:?}")),
        }
    }
}
fn send(s: &mut TcpStream, b: &[u8]) -> Res<()> {
    s.write_all(&[&(b.len() as u16).to_be_bytes(), b].concat()).map_err(|e| e.to_string())
}
fn receive(s: &mut TcpStream) -> Res<Vec<u8>> {
    let mut n = [0; 2];
    s.read_exact(&mut n).map_err(|e| e.to_string())?;
    let mut b = vec![0; u16::from_be_bytes(n).into()];
    s.read_exact(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// What a device keeps in its sealed store: the last change and the one being written.
struct Remembered(String);
impl Remembered {
    fn keep(&self, m: Memory) -> Res<()> {
        let [next, lost] = [m.next, m.lost].map(|d| d.map_or(String::new(), |d| hex(&d)));
        let new = format!("{}.new", self.0);
        std::fs::write(&new, format!("{}\n{}\n{next}\n{lost}\n", m.head.number, hex(&m.head.digest))).and_then(|()| std::fs::rename(&new, &self.0)).map_err(|e| e.to_string())
    }
    fn load(&self) -> Option<Memory> {
        let t = std::fs::read_to_string(&self.0).ok()?;
        let mut l = t.lines();
        let head = Head { number: l.next()?.parse().ok()?, digest: unhex(l.next()?)?.try_into().ok()? };
        let mut digest = || l.next().and_then(unhex).and_then(|v| v.try_into().ok());
        Some(Memory { head, next: digest(), lost: digest() })
    }
}

struct Server {
    origin: String,
    rp: [u8; 32],
    start: Instant,
    owner: [u8; 32],
    desk: Desk<16>,
    log: Log<16, 32>,
    /// A record the store has not answered for yet: written again before anything else.
    waiting: Option<Vec<u8>>,
    /// A change that waits for the second admin.
    second: Option<Waiting>,
    sessions: HashMap<[u8; 32], Session>,
    store: Store,
    memory: Remembered,
}

struct Asked<'a> {
    path: &'a str,
    fields: HashMap<String, Vec<u8>>,
    visitor: Visitor,
    session: Option<[u8; 32]>,
}
impl Asked<'_> {
    fn get(&self, k: &str) -> Res<&[u8]> {
        self.fields.get(k).map(Vec::as_slice).ok_or(format!("missing: {k}"))
    }
    fn array<const N: usize>(&self, k: &str) -> Res<[u8; N]> {
        self.get(k)?.try_into().map_err(|_| format!("length: {k}"))
    }
    fn number(&self, k: &str) -> Res<u64> {
        Ok(u64::from_be_bytes(self.array(k)?))
    }
    fn role(&self) -> Res<Role> {
        Ok(match self.get("role")? {
            [1] => Role::Viewer,
            [2] => Role::Analyst,
            [3] => Role::Responder,
            [4] => Role::Admin,
            _ => return Err("role".into()),
        })
    }
    fn touch(&self) -> Res<Touch<'_>> {
        Ok(Touch { credential_id: self.get("id")?, client_data: self.get("client")?, auth_data: self.get("auth")?, signature: self.get("sig")? })
    }
}

fn no(r: Refusal) -> String {
    format!("{:?} user={:?}", r.why, r.user)
}

impl Server {
    fn time(&self) -> Time {
        Time { up: self.start.elapsed().as_secs(), clock: SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()) }
    }

    /// Read the customer's whole chain.
    fn load(&mut self) -> Res<()> {
        self.log = Log::new(TENANT, self.owner);
        self.sessions.clear();
        if let Some(m) = self.memory.load() {
            self.log.remember(m);
        }
        let (origin, rp) = (self.origin.clone(), self.rp);
        loop {
            let from = self.log.head().number + 1;
            let r = self.store.ask(&Request::Read { tenant: TENANT, from })?;
            let Some(Reply::Page(page)) = Reply::decode(&r) else { return Err("the store has no answer".into()) };
            let before = self.log.head();
            for sealed in page {
                let (mut record, number) = ([0; MAX_RECORD], self.log.head().number + 1);
                let n = self.store.key.open(Kind::Change, &TENANT, number, sealed, &mut record).ok_or(format!("change {number} does not open"))?;
                self.log.apply(&record[..n], &Site { origin: &origin, rp_id_hash: &rp }).map_err(|e| format!("change {}: {e:?}", self.log.head().number + 1))?;
            }
            if self.log.head() == before {
                break;
            }
        }
        // The store has nothing more. A change that was announced and never written must not stand in the way.
        self.memory.keep(self.log.settled())?;
        if self.log.is_current() { Ok(()) } else { Err("the chain is older than what is remembered".into()) }
    }

    /// Write the waiting record, and take it over once it is kept.
    fn write(&mut self) -> Res<()> {
        let Some(record) = self.waiting.clone() else { return Ok(()) };
        let number = self.log.head().number + 1;
        let mut sealed = [0; heqk_idstore::MAX_RECORD];
        let n = self.store.key.seal(Kind::Change, &TENANT, number, &record, &mut sealed).ok_or("seal")?;
        let r = self.store.ask(&Request::Add { tenant: TENANT, number, record: &sealed[..n] })?;
        match Reply::decode(&r) {
            Some(Reply::Kept) => {}
            other => return Err(format!("the store says {other:?}")),
        }
        self.log.apply(&record, &Site { origin: &self.origin, rp_id_hash: &self.rp }).map_err(|e| format!("{e:?}"))?;
        self.waiting = None;
        self.memory.keep(self.log.memory())
    }

    fn approve(&mut self, v: Visitor, proof: &Proof) -> Res<String> {
        let (time, mut out) = (self.time(), [0; MAX_RECORD]);
        let site = Site { origin: &self.origin, rp_id_hash: &self.rp };
        let step = self.desk.approve(&mut self.log, v, proof, self.second.as_ref(), time, &site, &mut out).map_err(no)?;
        if let Step::Second(len) = step {
            self.second = Waiting::new(&self.log, &out[..len], time, &site);
        }
        self.finish(step, &out)
    }

    fn finish(&mut self, step: Step, out: &[u8]) -> Res<String> {
        let Step::Write(a) = step else { return Ok("waits=second".into()) };
        self.second = None;
        self.memory.keep(a.memory)?;
        self.waiting = Some(out[..a.len].to_vec());
        self.write()?;
        Ok(format!("number={}", hex(&a.number.to_be_bytes())))
    }

    /// (text, a new session)
    fn answer(&mut self, q: &Asked) -> Res<(String, Option<[u8; 32]>)> {
        self.write()?;
        let (time, v) = (self.time(), q.visitor);
        let origin = self.origin.clone();
        let rp = self.rp;
        let site = Site { origin: &origin, rp_id_hash: &rp };
        // the state now, at every request
        let mut me = None;
        if let Some(s) = q.session.and_then(|t| self.sessions.get_mut(&<[u8; 32]>::from(Sha256::digest(t)))) {
            match s.check(&self.log, time) {
                Ok(role) => me = Some((*s, role)),
                Err(e) => {
                    let gone = *s;
                    self.sessions.retain(|_, s| *s != gone);
                    return Err(format!("session over: {e:?}"));
                }
            }
        }
        let inside = me.map(|m| m.0).ok_or("not signed in".to_string());
        let said = |c: [u8; 32]| (format!("challenge={}", hex(&c)), None);
        Ok(match q.path {
            "/me" => me.map(|(s, r)| (format!("user={} role={r:?}", s.user), None)).ok_or("not signed in")?,
            "/ask-sign-in" => said(self.desk.ask_sign_in(v, TENANT, time, random()).map_err(no)?),
            "/sign-in" => {
                let (s, role) = self.desk.sign_in(&mut self.log, v, &q.touch()?, time, &site).map_err(no)?;
                let token = random();
                self.sessions.insert(Sha256::digest(token).into(), s);
                (format!("user={} role={role:?}", s.user), Some(token))
            }
            "/ask-confirm" => said(self.desk.ask_confirm(v, &inside?, q.array("action")?, time, random()).map_err(no)?),
            "/confirm" => (format!("action={}", hex(&self.desk.confirm(&mut self.log, v, &q.touch()?, time, &site).map_err(no)?)), None),
            "/ask-new-key" => {
                let s = inside.clone();
                let author = match q.number("user") {
                    Ok(user) => Author::Invited(user),
                    Err(_) => Author::Person(s.as_ref().map_err(Clone::clone)?),
                };
                said(self.desk.ask_new_key(&self.log, v, author, time, random()).map_err(no)?)
            }
            "/new-key" => {
                let c = self.desk.new_key(&self.log, v, q.get("client")?, q.get("attestation")?, time, &site).map_err(no)?;
                let raw = self.desk.asked(v).ok_or("asked")?.0;
                (format!("challenge={}\nraw={}", hex(&c), hex(raw)), None)
            }
            "/ask-change" | "/ask-owner" => {
                let user = || q.number("user");
                let until = || Ok::<_, String>(time.clock.ok_or("clock")? + q.number("seconds")?);
                let key = q.array::<32>("key");
                let op = match q.get("op")? {
                    b"invite" => Op::Invite { role: q.role()?, key: key?, until: until()? },
                    b"role" => Op::SetRole { user: user()?, role: q.role()? },
                    b"lend" => Op::Lend { user: user()?, role: q.role()?, until: until()? },
                    b"recover" => Op::Recover { user: user()?, key: key?, until: until()? },
                    b"remove" => Op::RemoveUser { user: user()? },
                    b"review" => Op::Review,
                    b"remove-key" => Op::RemoveKey { user: user()?, id: q.get("key")? },
                    _ => return Err("op".into()),
                };
                let c = if q.path == "/ask-owner" { self.desk.ask_change(&self.log, Author::Owner, v, op, time) } else { self.desk.ask_change(&self.log, Author::Person(&inside?), v, op, time) }.map_err(no)?;
                let raw = self.desk.asked(v).ok_or("asked")?.0;
                (format!("challenge={}\nraw={}", hex(&c), hex(raw)), None)
            }
            "/withdraw" => {
                self.desk.withdraw(v);
                (String::new(), None)
            }
            "/approve" => {
                let said = match (q.array::<64>("owner"), q.array::<64>("invitation")) {
                    (Ok(sig), _) => self.approve(v, &Proof::Owner(sig)),
                    (_, Ok(sig)) => self.approve(v, &Proof::Enrol(sig, q.touch()?)),
                    _ => self.approve(v, &Proof::Touch(q.touch()?)),
                };
                (said?, None)
            }
            "/ask-second" => {
                let w = self.second.as_ref().ok_or("nothing waits")?;
                let c = self.desk.ask_second(&self.log, v, &inside?, w, time).map_err(no)?;
                let op = w.change().ok_or("change")?.op;
                // who may hold the account of the person who becomes admin
                let opened = match op {
                    Op::SetRole { user, .. } | Op::Lend { user, .. } => self.log.opened(user),
                    _ => None,
                };
                (format!("challenge={}\nchange={}\nopened={}", hex(&c), hex(format!("{op:?}").as_bytes()), opened.map_or(String::new(), |(by, _)| by.to_string())), None)
            }
            "/approve-second" => {
                let (w, mut out) = (self.second.as_ref().ok_or("nothing waits")?, [0; MAX_RECORD]);
                let step = self.desk.approve_second(&mut self.log, v, w, &q.touch()?, time, &site, &mut out).map_err(no)?;
                (self.finish(step, &out)?, None)
            }
            "/set-name" => {
                let (s, mut sealed) = (inside?, [0; heqk_idstore::MAX_NAME]);
                let n = self.store.key.seal(Kind::Name, &TENANT, s.user, q.get("name")?, &mut sealed).ok_or("too long")?;
                self.store.kept(&Request::SetName { tenant: TENANT, person: s.user, name: &sealed[..n] })?;
                (String::new(), None)
            }
            "/names" | "/drop-name" | "/stored-names" => {
                if me.is_none_or(|m| m.1 != Role::Admin) {
                    return Err("not an admin".into());
                }
                if q.path == "/drop-name" {
                    self.store.kept(&Request::DropName { tenant: TENANT, person: q.number("user")? })?;
                    return Ok((String::new(), None));
                }
                let bytes = self.store.ask(&Request::Names { tenant: TENANT, from: 0 })?;
                if q.path == "/stored-names" {
                    return Ok((format!("bytes={}", hex(&bytes)), None));
                }
                let Some(Reply::Page(page)) = Reply::decode(&bytes) else { return Err("the store has no answer".into()) };
                let mut text = String::new();
                for entry in page {
                    let ((person, sealed), mut name) = (heqk_idstore::named(entry).ok_or("not a name")?, [0; heqk_idstore::MAX_NAME]);
                    let n = self.store.key.open(Kind::Name, &TENANT, person, sealed, &mut name).ok_or(format!("the name of {person} does not open"))?;
                    text += &format!("person{person}={}\n", hex(&name[..n]));
                }
                (text, None)
            }
            "/stored" => (format!("bytes={}", hex(&self.store.ask(&Request::Read { tenant: TENANT, from: 1 })?)), None),
            "/load" => {
                self.load()?;
                (format!("changes={}", self.log.head().number), None)
            }
            _ => return Err("no such page".into()),
        })
    }

    fn serve(&mut self, s: TcpStream) -> std::io::Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut r = BufReader::new(s.try_clone()?.take(64 * 1024));
        let mut line = String::new();
        r.read_line(&mut line)?;
        let mut words = line.split(' ');
        let (method, path) = (words.next().unwrap_or("").to_string(), words.next().unwrap_or("").to_string());
        let (mut len, mut cookies, mut own) = (0, HashMap::new(), true);
        loop {
            let mut h = String::new();
            if r.read_line(&mut h)? == 0 || h.trim().is_empty() {
                break;
            }
            let Some((k, v)) = h.trim().split_once(':') else { continue };
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "origin" => own = v.trim() == self.origin,
                "cookie" => cookies.extend(v.split(';').filter_map(|c| c.trim().split_once('=')).map(|(k, v)| (k.to_string(), v.to_string()))),
                _ => {}
            }
        }
        let mut body = vec![0; len.min(32 * 1024)];
        r.read_exact(&mut body)?;
        let mut w = s;
        if method == "GET" {
            let page = include_str!("../page.html");
            return write!(w, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
        }
        let array = |k: &str| cookies.get(k).and_then(|c| unhex(c));
        let known: Option<[u8; 16]> = array("visitor").and_then(|v| v.try_into().ok());
        let id = known.unwrap_or_else(random);
        let fields = String::from_utf8_lossy(&body).lines().filter_map(|l| l.split_once('=')).filter_map(|(k, v)| Some((k.to_string(), unhex(v.trim())?))).collect();
        let q = Asked { path: &path, fields, visitor: Visitor { id, address: [0; 16] }, session: array("session").and_then(|v| v.try_into().ok()) };
        let r = if own { self.answer(&q) } else { Err("another site".into()) };
        let (code, text, token) = match r {
            Ok((t, k)) => ("200 OK", t, k),
            // A product says only "refused". A test must see why.
            Err(e) => ("403 Forbidden", e, None),
        };
        let mut set = String::new();
        if known.is_none() {
            set += &format!("Set-Cookie: visitor={}; Secure; HttpOnly; SameSite=Strict; Path=/\r\n", hex(&id));
        }
        if let Some(t) = token {
            set += &format!("Set-Cookie: session={}; Secure; HttpOnly; SameSite=Strict; Path=/\r\n", hex(&t));
        }
        write!(w, "HTTP/1.1 {code}\r\nContent-Type: text/plain\r\n{set}Content-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len())
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().is_some_and(|a| a == "public") {
        return println!("{}", hex(&KeyPair::from_seed([5; 32].into()).pk[..]));
    }
    let [port, origin, at, public, owner, memory] = &a[..] else { panic!("iam-e2e PORT ORIGIN CONNECTOR CONNECTOR_PUBLIC_HEX OWNER_PUBLIC_HEX MEMORY_FILE") };
    let public = unhex(public).expect("hex");
    let to = ResponderPub::from_provisioned(public[..32].try_into().expect("32 bytes"), &public[32..]).expect("the connector's key");
    let owner: [u8; 32] = unhex(owner).and_then(|v| v.try_into().ok()).expect("the owner's key");
    let mut s = Server {
        origin: origin.clone(),
        rp: Sha256::digest(RP).into(),
        start: Instant::now(),
        owner,
        desk: Desk::new(),
        log: Log::new(TENANT, owner),
        waiting: None,
        second: None,
        sessions: HashMap::new(),
        store: Store { at: at.clone(), to, line: None, key: CustomerKey::new(&[6; 32]) },
        memory: Remembered(memory.clone()),
    };
    // Without the customer's chain the server runs and refuses: only then can a test see that it refuses.
    if let Err(e) = s.load() {
        println!("not loaded: {e}");
    }
    let l = TcpListener::bind(format!("127.0.0.1:{port}")).expect("port");
    println!("ready, {} changes", s.log.head().number);
    for c in l.incoming().flatten() {
        if let Err(e) = s.serve(c) {
            println!("connection: {e}");
        }
    }
}

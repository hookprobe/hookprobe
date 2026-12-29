// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A TEST server, never a product: it stands where `el0-iam` and the kernel will stand, so that a real browser can use
//! every part of ADR 0092 together: passkey, signed changes, sign-in, connector, MySQL.
//!
//! iam-e2e public                 (its key for the connector)
//! iam-e2e PORT ORIGIN CONNECTOR CONNECTOR_PUBLIC_HEX OWNER_PUBLIC_HEX NOTE_FILE
//!
//! The rules are in `heqk_idhost`; this program brings what that crate does not have: network, disk, clock, randomness and
//! HTTP. Fields are `name=hex` lines, so no JSON parser is needed.
use heqk_iam::{Time, Visitor};
use heqk_idhost::record::{Check, Record, MAX_PLAIN};
use heqk_idhost::{Accepted, Event, Health, Host, Need, No, Start, Written, MAX_NOTE};
use heqk_idlog::{Op, Proof, Role, Site, Touch};
use heqk_idstore::{CustomerKey, Link, Reply, Request, HELLO, MAX_NAME, MAX_REPLY, MAX_REQUEST, TAG};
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
    fn ask(&mut self, q: &[u8]) -> Res<Vec<u8>> {
        let (mut s, mut link) = match self.line.take() {
            Some(l) => l,
            None => self.dial()?,
        };
        let mut sealed = vec![0; MAX_REQUEST + TAG];
        let n = link.seal(q, &mut sealed).ok_or("seal")?;
        send(&mut s, &sealed[..n])?;
        let b = receive(&mut s)?;
        let mut out = vec![0; MAX_REPLY];
        let n = link.open(&b, &mut out).ok_or("open")?;
        out.truncate(n);
        self.line = Some((s, link));
        Ok(out)
    }
    fn kept(&mut self, q: &[u8]) -> Res<()> {
        match Reply::decode(&self.ask(q)?) {
            Some(Reply::Kept) => Ok(()),
            other => Err(format!("the store says {other:?}")),
        }
    }
    /// What the database holds, for the test to look at.
    fn raw(&mut self, q: &Request) -> Res<String> {
        let mut b = vec![0; MAX_REQUEST];
        let n = q.encode(&mut b).ok_or("request")?;
        Ok(format!("bytes={}", hex(&self.ask(&b[..n])?)))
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

/// Whole or not at all, and on the disk before it counts.
fn keep(file: &str, note: &[u8]) -> std::io::Result<()> {
    let new = format!("{file}.new");
    let mut f = std::fs::File::create(&new)?;
    f.write_all(note)?;
    f.sync_all()?;
    std::fs::rename(&new, file)?;
    let folder = std::path::Path::new(file).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(".".as_ref());
    std::fs::File::open(folder)?.sync_all()
}

struct Server {
    origin: &'static str,
    start: Instant,
    /// Seconds that the test has skipped.
    skipped: u64,
    host: Host<'static, 16, 32, 16, 64>,
    store: Store,
    /// Stands for the device's sealed store.
    note: String,
    record: Record,
    /// What was told at once, since the start.
    events: Vec<Event>,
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

/// A product says only "refused". A test must see why.
fn no(n: No) -> String {
    match n {
        No::NotSignedIn => "not signed in".into(),
        No::Ended(e) => format!("session over: {e:?}"),
        No::Refused(r) => format!("{:?} user={:?}", r.why, r.user),
        other => format!("{other:?}"),
    }
}

impl Server {
    fn time(&self) -> Time {
        Time { up: self.start.elapsed().as_secs() + self.skipped, clock: SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs() + self.skipped) }
    }

    /// Do what the host needs, as far as the store answers.
    fn work(&mut self) -> Res<()> {
        let mut out = Box::new([0; MAX_NOTE]);
        loop {
            self.take();
            if let Some((job, n)) = self.record.need(&self.host, self.time(), &mut out[..]) {
                let r = self.store.ask(&out[..n]);
                self.record.replied(&self.host, job, r.as_deref().ok(), self.time());
                continue;
            }
            if self.record.holds() {
                return Ok(());
            }
            match self.host.need(self.time(), &mut out) {
                Need::Nothing => return Ok(()),
                Need::Tell => {}
                Need::Keep(job, n) => {
                    keep(&self.note, &out[..n]).map_err(|e| e.to_string())?;
                    self.host.kept(job);
                }
                Need::Send(job, n) => {
                    let r = self.store.ask(&out[..n]);
                    while self.host.replied(job, r.as_deref().ok(), self.time()) {}
                }
            }
        }
    }

    fn take(&mut self) {
        let time = self.time();
        self.record.take(&mut self.host, time, |e| self.events.push(*e));
        while let Some(flaw) = self.record.flaw(&self.host, time) {
            println!("the record: {flaw:?}");
        }
    }

    fn done(&mut self, a: Accepted) -> Res<String> {
        let Accepted::Writing(change) = a else { return Ok("waits=second".into()) };
        self.work()?;
        match self.record.written(&self.host, &change) {
            Written::Yes => Ok(format!("number={}", hex(&self.host.changes().to_be_bytes()))),
            Written::WillBe => Err("not written yet; it will be when the store answers".into()),
            _ => Err("not written".into()),
        }
    }

    /// (text, a new session)
    fn answer(&mut self, q: &Asked) -> Res<(String, Option<[u8; 32]>)> {
        self.work()?;
        let (time, v) = (self.time(), q.visitor);
        let me = || q.session.ok_or("not signed in".to_string());
        let said = |c: [u8; 32]| (format!("challenge={}", hex(&c)), None);
        let mut out = vec![0; MAX_REQUEST];
        let h = &mut self.host;
        Ok(match q.path {
            "/me" => h.who(&me()?, v, time).map(|(user, role)| (format!("user={user} role={role:?}"), None)).map_err(no)?,
            "/ask-sign-in" => said(h.ask_sign_in(v, time, random()).map_err(no)?),
            "/sign-in" => {
                let token = random();
                let (user, role) = h.sign_in(v, &q.touch()?, time, &token).map_err(no)?;
                (format!("user={user} role={role:?}"), Some(token))
            }
            "/ask-new-key" => said(match q.number("user") {
                Ok(invited) => h.ask_enrol(v, invited, time, random()),
                Err(_) => h.ask_new_key(&me()?, v, time, random()),
            }.map_err(no)?),
            "/new-key" => {
                let c = h.new_key(v, q.get("client")?, q.get("attestation")?, time).map_err(no)?;
                (format!("challenge={}\nraw={}", hex(&c), hex(h.asked(v).ok_or("asked")?.0)), None)
            }
            // A product must know that whoever asks this is at the device or has the owner key.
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
                let c = if q.path == "/ask-owner" { h.owner_change(v, op, time) } else { h.ask_change(&me()?, v, op, time) }.map_err(no)?;
                (format!("challenge={}\nraw={}", hex(&c), hex(h.asked(v).ok_or("asked")?.0)), None)
            }
            "/the-end" => (format!("raw={}", hex(&h.the_end().ok_or("there is a note")?)), None),
            "/resume" => {
                if !h.resume(&q.array("owner")?) {
                    return Err("not signed by the owner".into());
                }
                self.work()?;
                (String::new(), None)
            }
            "/withdraw" => {
                h.withdraw(v);
                (String::new(), None)
            }
            "/approve" => {
                let a = match (q.array::<64>("owner"), q.array::<64>("invitation")) {
                    (Ok(sig), _) => h.approve(v, &Proof::Owner(sig), time),
                    (_, Ok(sig)) => h.approve(v, &Proof::Enrol(sig, q.touch()?), time),
                    _ => h.approve(v, &Proof::Touch(q.touch()?), time),
                }.map_err(no)?;
                (self.done(a)?, None)
            }
            "/waits" => {
                let p = h.waits(&me()?, v, time).map_err(no)?;
                (format!("digest={}\nchange={}\nopened={}", hex(&p.digest), hex(format!("{:?}", p.change.op).as_bytes()), p.opened.map_or(String::new(), |(by, _)| by.to_string())), None)
            }
            "/ask-second" => said(h.ask_second(&me()?, v, &q.array("digest")?, time).map_err(no)?),
            "/approve-second" => {
                let a = h.approve_second(v, &q.touch()?, time).map_err(no)?;
                (self.done(a)?, None)
            }
            "/set-name" => {
                let n = h.set_name(&me()?, v, q.get("name")?, time, &mut out).map_err(no)?;
                self.store.kept(&out[..n])?;
                (String::new(), None)
            }
            "/drop-name" => {
                let n = h.drop_name(&me()?, v, q.number("user")?, time, &mut out).map_err(no)?;
                self.store.kept(&out[..n])?;
                (String::new(), None)
            }
            "/names" => {
                let n = h.ask_names(&me()?, v, 0, time, &mut out).map_err(no)?;
                let bytes = self.store.ask(&out[..n])?;
                let Some(Reply::Page(page)) = Reply::decode(&bytes) else { return Err("the store has no answer".into()) };
                let (mut text, mut name) = (String::new(), [0; MAX_NAME]);
                for entry in page {
                    let (person, n) = h.name(entry, &mut name).ok_or("not a name of this customer")?;
                    text += &format!("person{person}={}\n", hex(&name[..n]));
                }
                (text, None)
            }
            "/record" => {
                let mut out = vec![0; MAX_REQUEST];
                let from = q.number("from")?;
                let n = h.ask_record(&me()?, v, from, time, &mut out).map_err(no)?;
                let reply = self.store.ask(&out[..n])?;
                let Some(Reply::Page(page)) = Reply::decode(&reply) else { return Err("the store gives no record".into()) };
                let (mut text, mut plain, mut check) = (String::new(), [0; MAX_PLAIN], Check::new(from));
                for item in page {
                    let e = h.recorded(item, &mut plain).ok_or("not an entry of this customer")?;
                    if !check.follows(&e, time.clock) {
                        return Err(format!("an entry before number {} is missing", e.number));
                    }
                    let events: Vec<String> = e.events().map(|(at, e)| format!("{} {e:?}", if at.is_some() { "at" } else { "?" })).collect();
                    text += &format!("entry{}={}\n", e.number, hex(events.join("\n").as_bytes()));
                }
                text += &format!("ended={}\n", u8::from(check.ended(&self.record)));
                (text, None)
            }
            // For the test alone: what the database holds, what was noticed, and time that passes.
            "/stored" => (self.store.raw(&Request::Read { tenant: TENANT, from: 1 })?, None),
            "/stored-names" => (self.store.raw(&Request::Names { tenant: TENANT, from: 0 })?, None),
            "/stored-record" => (self.store.raw(&Request::Logged { tenant: TENANT, from: 0 })?, None),
            "/events" => {
                self.take();
                (format!("events={}", hex(format!("{:?}", self.events).as_bytes())), None)
            }
            "/later" => {
                self.skipped += q.number("seconds")?;
                self.work()?;
                (String::new(), None)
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
        let q = Asked { path: &path, fields, visitor: Visitor::v4(id, [127, 0, 0, 1]), session: array("session").and_then(|v| v.try_into().ok()) };
        let r = if own { self.answer(&q) } else { Err("another site".into()) };
        let (code, text, token) = match r {
            Ok((t, k)) => ("200 OK", t, k),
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
    let [port, origin, at, public, owner, note] = &a[..] else { panic!("iam-e2e PORT ORIGIN CONNECTOR CONNECTOR_PUBLIC_HEX OWNER_PUBLIC_HEX NOTE_FILE") };
    let public = unhex(public).expect("hex");
    let to = ResponderPub::from_provisioned(public[..32].try_into().expect("32 bytes"), &public[32..]).expect("the connector's key");
    let owner: [u8; 32] = unhex(owner).and_then(|v| v.try_into().ok()).expect("the owner's key");
    // They live as long as the program.
    let (origin, rp): (&'static str, &'static [u8; 32]) = (origin.clone().leak(), Box::leak(Box::new(Sha256::digest(RP).into())));
    // A product knows from elsewhere whether a customer is new. Here the test decides, by whether the file is there.
    let kept = std::fs::read(note);
    let start = match &kept {
        Err(_) => Start::First,
        Ok(n) if n == b"gone" => Start::NoNote(random()),
        Ok(n) => Start::Kept(n),
    };
    // The key is a test key: where the real one comes from is open (ADR 0092 D9).
    let mut host = Host::empty();
    assert!(host.start(TENANT, owner, Site { origin, rp_id_hash: rp }, CustomerKey::new(&[6; 32]), start), "the note is damaged");
    let mut s = Server {
        origin,
        start: Instant::now(),
        skipped: 0,
        host,
        store: Store { at: at.clone(), to, line: None },
        note: note.clone(),
        record: Record::new(),
        events: vec![],
    };
    // Without the customer's chain the server runs and refuses: only then can a test see that it refuses.
    if let Err(e) = s.work() {
        println!("not kept: {e}");
    }
    if let Health::Loading | Health::Stopped(_) = s.host.health() {
        println!("not loaded: {:?}", s.host.health());
    }
    let l = TcpListener::bind(format!("127.0.0.1:{port}")).expect("port");
    println!("ready, {} changes", s.host.changes());
    for c in l.incoming().flatten() {
        if let Err(e) = s.serve(c) {
            println!("connection: {e}");
        }
    }
}

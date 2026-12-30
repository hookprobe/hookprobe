// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bytes of a change and of a stored record. Numbers are big-endian. A change has exactly one form: what
//! [`decode`] accepts, [`encode`] writes back byte for byte.
use crate::{Change, Key, Op, Proof, Role, Touch};
use heqk_passkey::{MAX_AUTH_DATA, MAX_CLIENT_DATA, MAX_CREDENTIAL_ID, MAX_SIGNATURE};

const MAGIC: &[u8] = b"HQIDCHG1";
/// Magic, tenant, number, previous, time, author, kind.
const HEADER: usize = 8 + 16 + 8 + 32 + 8 + 8 + 1;
/// The longest change: one that brings a passkey.
pub const MAX_CHANGE: usize = HEADER + 1 + MAX_CREDENTIAL_ID + 64 + 1;
const MAX_TOUCH: usize = 1 + MAX_CREDENTIAL_ID + 2 + MAX_CLIENT_DATA + 2 + MAX_AUTH_DATA + 1 + MAX_SIGNATURE;
/// The longest record: such a change with two touches.
pub const MAX_RECORD: usize = 2 + MAX_CHANGE + 1 + 2 * MAX_TOUCH;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(u8::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    /// One length byte, then that many bytes.
    fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n.into())
    }
    fn long(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(u16::from_be_bytes(self.array()?));
        if n > max {
            return None;
        }
        self.take(n)
    }
    fn role(&mut self) -> Option<Role> {
        [Role::Viewer, Role::Analyst, Role::Responder, Role::Admin].into_iter().find(|r| Some(*r as u8) == self.0.first().copied()).inspect(|_| {
            self.take(1);
        })
    }
    fn id(&mut self) -> Option<&'a [u8]> {
        self.short().filter(|id| !id.is_empty())
    }
    fn key(&mut self) -> Option<Key<'a>> {
        let (id, public_key) = (self.id()?, self.array()?);
        let device_bound = match self.u8()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Key { id, public_key, device_bound })
    }
    fn touch(&mut self) -> Option<Touch<'a>> {
        Some(Touch { credential_id: self.id()?, client_data: self.long(MAX_CLIENT_DATA)?, auth_data: self.long(MAX_AUTH_DATA)?, signature: self.short()? })
    }
    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        let end = self.len.checked_add(b.len())?;
        self.out.get_mut(self.len..end)?.copy_from_slice(b);
        self.len = end;
        Some(())
    }
    fn short(&mut self, b: &[u8]) -> Option<()> {
        self.put(&[u8::try_from(b.len()).ok()?])?;
        self.put(b)
    }
    fn long(&mut self, b: &[u8]) -> Option<()> {
        self.put(&u16::try_from(b.len()).ok()?.to_be_bytes())?;
        self.put(b)
    }
    fn key(&mut self, k: &Key) -> Option<()> {
        self.short(k.id)?;
        self.put(&k.public_key)?;
        self.put(&[u8::from(k.device_bound)])
    }
    fn touch(&mut self, t: &Touch) -> Option<()> {
        self.short(t.credential_id)?;
        self.long(t.client_data)?;
        self.long(t.auth_data)?;
        self.short(t.signature)
    }
}

/// The bytes that are hashed and signed. `None`: `out` is too small ([`MAX_CHANGE`] always fits) or an id too long.
pub fn encode(c: &Change, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer { out, len: 0 };
    w.put(MAGIC)?;
    w.put(&c.tenant)?;
    w.put(&c.number.to_be_bytes())?;
    w.put(&c.previous)?;
    w.put(&c.time.to_be_bytes())?;
    w.put(&c.author.to_be_bytes())?;
    match &c.op {
        Op::Invite { role, key, until } => {
            w.put(&[1, *role as u8])?;
            w.put(key)?;
            w.put(&until.to_be_bytes())?;
        }
        Op::Enrol { key } => {
            w.put(&[2])?;
            w.key(key)?;
        }
        Op::AddKey { key } => {
            w.put(&[3])?;
            w.key(key)?;
        }
        Op::RemoveKey { user, id } => {
            w.put(&[4])?;
            w.put(&user.to_be_bytes())?;
            w.short(id)?;
        }
        Op::SetRole { user, role } => {
            w.put(&[5])?;
            w.put(&user.to_be_bytes())?;
            w.put(&[*role as u8])?;
        }
        Op::Lend { user, role, until } => {
            w.put(&[6])?;
            w.put(&user.to_be_bytes())?;
            w.put(&[*role as u8])?;
            w.put(&until.to_be_bytes())?;
        }
        Op::Recover { user, key, until } => {
            w.put(&[7])?;
            w.put(&user.to_be_bytes())?;
            w.put(key)?;
            w.put(&until.to_be_bytes())?;
        }
        Op::RemoveUser { user } => {
            w.put(&[8])?;
            w.put(&user.to_be_bytes())?;
        }
        Op::Review => w.put(&[9])?,
        Op::HardwareOnly => w.put(&[10])?,
        Op::NewOwner { key } => {
            w.put(&[11])?;
            w.put(key)?;
        }
        Op::AskOwner { key } => {
            w.put(&[12])?;
            w.put(key)?;
        }
        Op::KeepOwner => w.put(&[13])?,
    }
    Some(w.len)
}

/// Read a change. It says nothing about whether the change is allowed or signed.
pub fn decode(raw: &[u8]) -> Option<Change<'_>> {
    let mut r = Reader(raw.strip_prefix(MAGIC)?);
    let (tenant, number, previous, time, author) = (r.array()?, r.u64()?, r.array()?, r.u64()?, r.u64()?);
    let op = match r.u8()? {
        1 => Op::Invite { role: r.role()?, key: r.array()?, until: r.u64()? },
        2 => Op::Enrol { key: r.key()? },
        3 => Op::AddKey { key: r.key()? },
        4 => Op::RemoveKey { user: r.u64()?, id: r.id()? },
        5 => Op::SetRole { user: r.u64()?, role: r.role()? },
        6 => Op::Lend { user: r.u64()?, role: r.role()?, until: r.u64()? },
        7 => Op::Recover { user: r.u64()?, key: r.array()?, until: r.u64()? },
        8 => Op::RemoveUser { user: r.u64()? },
        9 => Op::Review,
        10 => Op::HardwareOnly,
        11 => Op::NewOwner { key: r.array()? },
        12 => Op::AskOwner { key: r.array()? },
        13 => Op::KeepOwner,
        _ => return None,
    };
    r.end()?;
    Some(Change { tenant, number, previous, time, author, op })
}

/// What goes into the database: the change and its proof. `None`: `out` is too small ([`MAX_RECORD`] always fits).
pub fn record(change: &[u8], proof: &Proof, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer { out, len: 0 };
    w.long(change)?;
    match proof {
        Proof::Owner(sig) => {
            w.put(&[1])?;
            w.put(sig)?;
        }
        Proof::Touch(t) => {
            w.put(&[2])?;
            w.touch(t)?;
        }
        Proof::Enrol(sig, t) => {
            w.put(&[3])?;
            w.put(sig)?;
            w.touch(t)?;
        }
        Proof::Two(first, second) => {
            w.put(&[4])?;
            w.touch(first)?;
            w.touch(second)?;
        }
        Proof::NewOwner(old, new, t) => {
            w.put(&[5])?;
            w.put(old)?;
            w.put(new)?;
            w.touch(t)?;
        }
    }
    Some(w.len)
}

/// A record's change bytes and proof. It says nothing about whether they are good: `Log::check` does.
pub fn split(record: &[u8]) -> Option<(&[u8], Proof<'_>)> {
    let mut r = Reader(record);
    let change = r.long(MAX_CHANGE)?;
    let proof = match r.u8()? {
        1 => Proof::Owner(r.array()?),
        2 => Proof::Touch(r.touch()?),
        3 => Proof::Enrol(r.array()?, r.touch()?),
        4 => Proof::Two(r.touch()?, r.touch()?),
        5 => Proof::NewOwner(r.array()?, r.array()?, r.touch()?),
        _ => return None,
    };
    r.end()?;
    Some((change, proof))
}

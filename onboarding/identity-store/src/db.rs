// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! MySQL. Always over TLS, and the server's certificate and name are always checked.
use crate::{Added, Down, Store};
use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder, SslOpts};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

/// Shorter than heqk waits for an answer.
const WAIT: Duration = Duration::from_secs(5);
/// The database gives up before the connector does. It would otherwise go on waiting for a lock after the connector has gone,
/// and write minutes or hours later: a name, for example, that was deleted in the meantime.
const GIVE_UP: &str = "SET SESSION innodb_lock_wait_timeout = 3, SESSION lock_wait_timeout = 3";
/// Without this, MySQL also locks the empty places next to a row, where another customer's first change or name goes: two
/// new customers at the same moment were in each other's way, and one was refused. Nothing here needs those locks:
/// what a request writes is one statement, and a change is never deleted.
const ALONE: &str = "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED";
/// More than a page can hold is not asked for.
const ROWS: u32 = 64;
const DUPLICATE: u16 = 1062;

#[derive(Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// The certificate authority of the database, when it is not one the system knows.
    pub ca: Option<PathBuf>,
}

impl Config {
    fn opts(&self) -> Opts {
        // Without a local address `mysql` 28.0.4 gives up when the first address of a name refuses, and never tries the
        // others. With one it tries every address of that kind.
        let v4 = (&self.host[..], self.port).to_socket_addrs().is_ok_and(|mut a| a.any(|a| a.is_ipv4()));
        let from: SocketAddr = if v4 { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
        let tls = SslOpts::default().with_root_cert_path(self.ca.clone());
        OptsBuilder::new()
            .ip_or_hostname(Some(&self.host))
            .tcp_port(self.port)
            .bind_address(Some(from))
            .user(Some(&self.user))
            .pass(Some(&self.password))
            .db_name(Some("identity"))
            .prefer_socket(false) // the socket would skip TLS
            .ssl_opts(tls)
            .tcp_connect_timeout(Some(WAIT))
            .read_timeout(Some(WAIT))
            .write_timeout(Some(WAIT))
            .init(vec![GIVE_UP, ALONE])
            .into()
    }
}

pub struct Mysql {
    config: Config,
    conn: Option<Conn>,
}

impl Mysql {
    pub fn new(config: Config) -> Self {
        Mysql { config, conn: None }
    }

    /// Run `f` on the open connection, or a new one. After any failure the connection is dropped, so that the next
    /// request starts clean.
    fn with<T>(&mut self, f: impl FnOnce(&mut Conn) -> mysql::Result<T>) -> Result<T, Down> {
        let mut conn = match self.conn.take() {
            Some(c) => c,
            None => Conn::new(self.config.opts()).map_err(|e| Down(e.to_string()))?,
        };
        let r = f(&mut conn).map_err(|e| Down(e.to_string()))?;
        self.conn = Some(conn);
        Ok(r)
    }
}

/// The two lists that are only ever added to.
#[derive(Clone, Copy)]
enum List {
    Changes,
    Entries,
}

impl Mysql {
    fn append(&mut self, list: List, tenant: &[u8; 16], number: u64, record: &[u8]) -> Result<Added, Down> {
        let Some(before) = number.checked_sub(1) else { return Ok(Added::Gap) };
        // One statement: it is added only behind the one before it, and the primary key allows it only once.
        let (insert, look) = match list {
            List::Changes => (
                "INSERT INTO changes (tenant, number, record) SELECT ?, ?, ? FROM DUAL WHERE ? = 0 OR EXISTS (SELECT 1 FROM changes WHERE tenant = ? AND number = ?)",
                "SELECT record FROM changes WHERE tenant = ? AND number = ?",
            ),
            List::Entries => (
                "INSERT INTO entries (tenant, number, record) SELECT ?, ?, ? FROM DUAL WHERE ? = 0 OR EXISTS (SELECT 1 FROM entries WHERE tenant = ? AND number = ?)",
                "SELECT record FROM entries WHERE tenant = ? AND number = ?",
            ),
        };
        self.with(|c| match c.exec_drop(insert, (&tenant[..], number, record, before, &tenant[..], before)) {
            Ok(()) if c.affected_rows() == 1 => Ok(Added::Kept),
            Ok(()) => Ok(Added::Gap),
            Err(mysql::Error::MySqlError(e)) if e.code == DUPLICATE => {
                let there: Option<Vec<u8>> = c.exec_first(look, (&tenant[..], number))?;
                Ok(if there.as_deref() == Some(record) { Added::Kept } else { Added::Taken })
            }
            Err(e) => Err(e),
        })
    }
}

/// Rows with a number of their own, until `take` has enough.
fn give(rows: Vec<(u64, Vec<u8>)>, take: &mut dyn FnMut(&[u8]) -> bool) {
    for (number, record) in rows {
        if !take(&[&number.to_be_bytes()[..], &record].concat()) {
            break;
        }
    }
}

impl Store for Mysql {
    fn add(&mut self, tenant: &[u8; 16], number: u64, record: &[u8]) -> Result<Added, Down> {
        self.append(List::Changes, tenant, number, record)
    }

    fn log(&mut self, tenant: &[u8; 16], number: u64, entry: &[u8]) -> Result<Added, Down> {
        self.append(List::Entries, tenant, number, entry)
    }

    fn logged(&mut self, tenant: &[u8; 16], from: Option<u64>, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        let rows = self.with(|c| match from {
            Some(from) => c.exec("SELECT number, record FROM entries WHERE tenant = ? AND number >= ? ORDER BY number LIMIT ?", (&tenant[..], from, ROWS)),
            None => c.exec("SELECT number, record FROM entries WHERE tenant = ? ORDER BY number DESC LIMIT 1", (&tenant[..],)),
        })?;
        give(rows, take);
        Ok(())
    }

    fn read(&mut self, tenant: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        let rows: Vec<(u64, Vec<u8>)> = self.with(|c| c.exec("SELECT number, record FROM changes WHERE tenant = ? AND number >= ? ORDER BY number LIMIT ?", (&tenant[..], from, ROWS)))?;
        for (i, (number, record)) in rows.iter().enumerate() {
            if Some(*number) != from.checked_add(i as u64) {
                return Err(Down(format!("the change before number {number} is missing")));
            }
            if !take(record) {
                break;
            }
        }
        Ok(())
    }

    fn set_name(&mut self, tenant: &[u8; 16], person: u64, name: Option<&[u8]>) -> Result<(), Down> {
        self.with(|c| match name {
            Some(name) => c.exec_drop("INSERT INTO names (tenant, person, name) VALUES (?, ?, ?) AS new ON DUPLICATE KEY UPDATE name = new.name", (&tenant[..], person, name)),
            None => c.exec_drop("DELETE FROM names WHERE tenant = ? AND person = ?", (&tenant[..], person)),
        })
    }

    fn names(&mut self, tenant: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        let rows: Vec<(u64, Vec<u8>)> = self.with(|c| c.exec("SELECT person, name FROM names WHERE tenant = ? AND person >= ? ORDER BY person LIMIT ?", (&tenant[..], from, ROWS)))?;
        give(rows, take);
        Ok(())
    }
}

// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Against a real MySQL. tests/with-mysql.sh starts one and runs these; without it they are skipped and say so.
//! IDSTORE_TEST_HOST and IDSTORE_TEST_PASSWORD point them at another one, such as the cloud service's test database.
mod common;
use common::*;
use heqk_idstore::{Reply, HELLO};
use htp_noise::ResponderPub;
use identity_store::db::{Config, Mysql};
use std::process::Command;

fn config() -> Option<Config> {
    let var = |name: &str| std::env::var(name).ok();
    let port = var("IDSTORE_TEST_PORT")?.parse().unwrap();
    let host = var("IDSTORE_TEST_HOST").unwrap_or("localhost".into());
    let password = var("IDSTORE_TEST_PASSWORD").unwrap_or("test-only".into());
    Some(Config { host, port, user: "connector".into(), password, ca: Some(var("IDSTORE_TEST_CA").unwrap().into()) })
}
fn with(change: impl Fn(&mut Config)) -> Option<Client> {
    let mut c = config()?;
    change(&mut c);
    Some(Client::new(start(move || Mysql::new(c.clone()))))
}

#[test]
fn mysql_behaves() {
    let Some(c) = config() else { return println!("skipped: no MySQL") };
    behaves(start(move || Mysql::new(c.clone())));
}

/// The database is only spoken to when it proves who it is.
#[test]
fn a_false_database() {
    let Some(mut right) = with(|_| ()) else { return };
    assert_eq!(right.add(9, 1, b"one"), Reply::Kept);
    let refused = |mut c: Client| assert_eq!(c.add(9, 2, b"two"), Reply::Unavailable);
    refused(with(|c| c.ca = None).unwrap()); // an authority the system does not know
    refused(with(|c| c.ca = Some(std::env::var("IDSTORE_TEST_OTHER_CA").unwrap().into())).unwrap());
    refused(with(|c| c.host = "127.0.0.1".into()).unwrap()); // a certificate for another name
    refused(with(|c| c.password = "wrong".into()).unwrap());
    refused(with(|c| c.port = 1).unwrap());
    assert_eq!(right.all(9), Some(vec![b"one".to_vec()]));
}

/// A connection of its own, past the connector.
fn past(d: Config) -> mysql::Conn {
    let tls = mysql::SslOpts::default().with_root_cert_path(d.ca);
    let o = mysql::OptsBuilder::new().ip_or_hostname(Some(d.host)).tcp_port(d.port).bind_address(Some(std::net::SocketAddr::from(([0, 0, 0, 0], 0)))).user(Some(d.user)).pass(Some(d.password)).db_name(Some("identity")).prefer_socket(false).ssl_opts(tls);
    mysql::Conn::new(o).unwrap()
}

/// When the connector has given up a write, so has the database. MySQL alone goes on waiting for a lock after nobody
/// waits for the answer: 50 seconds for a row, a year for a table that is being altered.
#[test]
fn a_write_that_was_given_up() {
    use mysql::prelude::Queryable;
    let Some(mut c) = with(|_| ()) else { return };
    assert_eq!(c.add(11, 1, b"one"), Reply::Kept);
    let mut row = past(config().unwrap());
    row.query_drop("BEGIN").unwrap();
    row.exec_drop("INSERT INTO changes VALUES (?, 2, 'somebody')", (&tenant(11)[..],)).unwrap();
    assert_eq!(c.add(11, 2, b"two"), Reply::Unavailable);
    row.query_drop("ROLLBACK").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(c.all(11).map(|a| a.len()), Some(1), "written after it was given up: a row");
    // a table that is being altered; only the container's administrator can do that
    let admin = Config { user: "root".into(), password: String::new(), ..config().unwrap() };
    if admin.host != "localhost" {
        return println!("skipped: not our own MySQL");
    }
    let mut table = past(admin);
    table.query_drop("LOCK TABLES changes WRITE").unwrap();
    assert_eq!(c.add(11, 2, b"two"), Reply::Unavailable);
    table.query_drop("UNLOCK TABLES").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(c.all(11).map(|a| a.len()), Some(1), "written after it was given up: the table");
    assert_eq!(c.add(11, 2, b"two"), Reply::Kept);
}

/// Many customers write at the same time, new ones among them, each to their own list. No one stands in another's way.
#[test]
fn customers_side_by_side() {
    let Some(c) = config() else { return };
    let (together, refused) = (std::sync::Barrier::new(8), std::sync::atomic::AtomicUsize::new(0));
    std::thread::scope(|t| {
        for me in 0..8 {
            let (c, together, refused) = (c.clone(), &together, &refused);
            t.spawn(move || {
                let mut client = Client::new(start(move || Mysql::new(c.clone())));
                for round in 0..20 {
                    let who = 20 + 8 * round + me;
                    together.wait();
                    for n in 1..=3 {
                        let kept = client.add(who, n, b"a change") == Reply::Kept;
                        // a name that was never there is deleted too
                        if !(kept & client.named(who, n + 1, None) & client.named(who, n, Some(b"a name"))) {
                            refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    assert_eq!(refused.into_inner(), 0, "of 480");
}

/// The database's administrator takes one out. A hole is an error, not the end of the list.
#[test]
fn a_hole() {
    use mysql::prelude::Queryable;
    let Some(mut c) = with(|_| ()) else { return };
    let admin = Config { user: "root".into(), password: String::new(), ..config().unwrap() };
    if admin.host != "localhost" {
        return println!("skipped: not our own MySQL");
    }
    for n in 1..=3 {
        assert_eq!(c.add(7, n, b"a change"), Reply::Kept);
    }
    past(admin).exec_drop("DELETE FROM changes WHERE tenant = ? AND number = 2", (&tenant(7)[..],)).unwrap();
    assert_eq!(c.all(7), None);
    assert_eq!(c.add(7, 2, b"a change"), Reply::Kept);
    assert_eq!(c.all(7).map(|a| a.len()), Some(3));
}

/// The database deletes by itself what is older than a year. The last entry of a customer stays, or nothing could follow it.
#[test]
fn one_year() {
    use mysql::prelude::Queryable;
    let Some(mut c) = with(|_| ()) else { return };
    for (who, entries) in [(12, 6), (13, 2), (14, 1)] {
        for n in 1..=entries {
            assert_eq!(c.log(who, n, b"an entry"), Reply::Kept);
        }
    }
    // the connector cannot say when an entry came, nor change or delete one
    let mut db = past(config().unwrap());
    for sql in ["INSERT INTO entries (tenant, number, record, at) VALUES (?, 7, 'x', '2020-01-01')", "UPDATE entries SET record = 'x' WHERE tenant = ?", "DELETE FROM entries WHERE tenant = ?"] {
        assert!(format!("{:?}", db.exec_drop(sql, (&tenant(12)[..],))).contains("denied"), "{sql}");
    }
    // whoever has its password cannot leave numbers out either, nor use one that was there
    let mut raw = |table: &str, who, n: u64| db.exec_drop(format!("INSERT INTO {table} (tenant, number, record) VALUES (?, ?, 'x')"), (&tenant(who)[..], n)).map_err(|e| e.to_string());
    for (table, who, n) in [("entries", 12, 8), ("entries", 12, 0), ("entries", 12, u64::MAX), ("entries", 15, 2), ("changes", 15, 2), ("changes", 15, 0), ("changes", 15, u64::MAX)] {
        assert!(raw(table, who, n).unwrap_err().contains("not behind"), "{table} {n}");
    }
    assert!(raw("entries", 12, 1).unwrap_err().contains("Duplicate"));
    let admin = Config { user: "root".into(), password: String::new(), ..config().unwrap() };
    if admin.host != "localhost" {
        return println!("skipped: not our own MySQL");
    }
    let mut admin = past(admin);
    let mut old = |who, up_to: u64, days: u64| admin.exec_drop("UPDATE entries SET at = NOW() - INTERVAL ? DAY WHERE tenant = ? AND number <= ?", (days, &tenant(who)[..], up_to)).unwrap();
    old(12, 4, 364);
    old(12, 3, 367);
    old(13, 2, 900);
    old(14, 1, 900);
    // the very statement that the database runs every day
    let run: (String, String, String, String) = admin.query_first("SHOW CREATE EVENT one_year").unwrap().map(|(a, b, c, d, _, _, _): (String, String, String, String, String, String, String)| (a, b, c, d)).unwrap();
    let on: Option<(String, String)> = admin.query_first("SELECT STATUS, CONCAT(INTERVAL_VALUE, INTERVAL_FIELD) FROM information_schema.EVENTS WHERE EVENT_NAME = 'one_year'").unwrap();
    assert_eq!(on, Some(("ENABLED".into(), "1DAY".into())));
    assert_eq!(admin.query_first::<String, _>("SELECT @@event_scheduler").unwrap().as_deref(), Some("ON"));
    let (_, delete) = run.3.split_once(" DO ").unwrap();
    admin.query_drop(delete).unwrap();
    let numbers = |c: &mut Client, who| c.logged(who).iter().map(|e| e.0).collect::<Vec<_>>();
    assert_eq!((numbers(&mut c, 12), numbers(&mut c, 13), numbers(&mut c, 14)), (vec![4, 5, 6], vec![2], vec![1]));
    assert_eq!((c.log(12, 7, b"next"), c.log(13, 3, b"next"), c.log(14, 2, b"next")), (Reply::Kept, Reply::Kept, Reply::Kept));
    assert!(raw("entries", 12, 1).unwrap_err().contains("not behind"), "number 1 again after its year");
}

/// Stopped at the end, also when the test fails.
struct Running(std::process::Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program itself: its key, its settings, and one customer through all of it.
#[test]
fn the_program() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("idstore-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let at = |f: &str| dir.join(f).to_str().unwrap().to_string();
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_identity-store")).args(args).output().unwrap();
    let mode = |f: &str, m| std::fs::set_permissions(at(f), std::fs::Permissions::from_mode(m)).unwrap();

    let made = run(&["keygen", &at("key")]);
    assert!(made.status.success());
    assert_eq!(std::fs::metadata(at("key")).unwrap().permissions().mode() & 0o777, 0o600);
    let hex = String::from_utf8(made.stdout).unwrap();
    let public: Vec<u8> = (0..hex.trim().len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let public = ResponderPub::from_provisioned(public[..32].try_into().unwrap(), &public[32..]).unwrap();
    assert!(!run(&["keygen", &at("key")]).status.success()); // never over an old key

    // held until the program may start: one that starts too early ends at once instead of serving for ever
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap();
    let db = config();
    let me: String = heqk().pk.iter().map(|b| format!("{b:02x}")).collect();
    let good = format!(
        "# test\nlisten = {port}\nheqk = {me}\nkey_file = {}\ndb_host = {}\ndb_port = {}\ndb_user = connector\ndb_password_file = {}\n{}",
        at("key"), db.as_ref().map_or("localhost", |d| &d.host), db.as_ref().map_or(1, |d| d.port), at("password"),
        db.as_ref().map_or(String::new(), |d| format!("db_ca = {}\n", d.ca.as_ref().unwrap().display()))
    );
    std::fs::write(at("password"), db.as_ref().map_or("none", |d| &d.password)).unwrap();
    mode("password", 0o600);
    let refused = |text: &str, why: &str| {
        std::fs::write(at("conf"), text).unwrap();
        let r = run(&["run", &at("conf")]);
        let said = String::from_utf8(r.stderr).unwrap();
        assert!(!r.status.success() && said.contains(why), "{why}: {said}");
    };
    refused(&good.replace("db_user", "db_usr"), "missing: db_user");
    refused(&format!("{good}tls = off\n"), "unknown: tls");
    refused(&format!("{good}db_port = 2\n"), "twice: db_port");
    refused(&good.replace(&me, "00"), "heqk");
    for f in ["key", "password"] {
        mode(f, 0o640);
        refused(&good, "others can read it");
        mode(f, 0o600);
    }
    if db.is_some() {
        std::fs::write(at("conf"), &good).unwrap();
        drop(held);
        let _program = Running(Command::new(env!("CARGO_BIN_EXE_identity-store")).args(["run", &at("conf")]).spawn().unwrap());
        for _ in 0..100 {
            if std::net::TcpStream::connect(port).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut c = Client::with(port, &heqk(), &public, HELLO).unwrap();
        assert_eq!((c.add(8, 1, b"one"), c.all(8)), (Reply::Kept, Some(vec![b"one".to_vec()])));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

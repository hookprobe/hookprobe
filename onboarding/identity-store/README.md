# identity-store: the connector between heqk and the identity database

A small host program (ADR 0092 D9). It is used by the cloud service only: a HookProbe device keeps its own accounts on
its own disk and never needs it.

heqk decides who may do what and checks every change (`os/kernel/idlog`). The database only keeps the signed changes.
heqk cannot open a TLS connection to a database, so this program stands next to the database and passes the changes on.

| Side | How |
|---|---|
| heqk to the connector | heqk's own channel (`os/kernel/htp-noise`) over TCP. Each knows the other's public key. No password |
| the connector to MySQL | TLS, always. The certificate and the name of the server are always checked |

**What it can do:** add a change, and read a customer's changes. Its database user has only `SELECT` and `INSERT` on that
table, so it can neither alter nor delete one. The table's primary key keeps two writers from adding the same number.
People's names are in a second table, sealed one by one. There it can also replace and delete, because a person may ask
for that. The database's backups keep a deleted name until they expire.

**What somebody who takes it over gets:** the records, which hold no personal data in clear, and the power to hide or
withhold them. heqk notices that with changes, and in the record of who did what with one exception (ADR 0092 D9). It can also delete names or bring back an older one, which changes nobody's rights. It
gets no key that signs or decrypts anything.

## Set up

1. As the database's administrator, run `schema.sql` and create the user as its last lines show.
   It makes two triggers. Where the server keeps a binary log, that needs the setting `log_bin_trust_function_creators`
   or the right `SUPER`. Not tried yet on a rented database.
2. `identity-store keygen connector.key` makes the key and prints its public half. That goes to heqk.
3. Write the settings and start it with `identity-store run connector.conf`, as a user of its own:

```
# an address only heqk can reach
listen = ADDRESS:PORT
# heqk's public key
heqk = HEX
# readable by this user only
key_file = connector.key
# as in the database's certificate
db_host = NAME
db_port = 3306
db_user = connector
# readable by this user only
db_password_file = FILE
# leave out when the system knows the authority
db_ca = FILE
```

Some hosted databases have a certificate with an authority of their own and a name that is not in the DNS. Then `db_ca` is
that authority, `db_host` is exactly the name in the certificate, and `/etc/hosts` gives it the database's address. The
check stays as strict as with any other name. There is no setting that turns it off.

Tests: `tests/with-mysql.sh cargo test` starts a MySQL in a container and throws it away afterwards.

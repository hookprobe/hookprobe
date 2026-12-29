#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Run the tests against a real MySQL in a container that is thrown away: tests/with-mysql.sh <command...>
# Its certificate is made here, and its user has exactly the rights of schema.sql.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
image=docker.io/library/mysql@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea
oci=$(command -v podman || command -v docker) || { echo "with-mysql: needs podman or docker" >&2; exit 1; }
tmp=$(mktemp -d); name=idstore-test-$$
trap '"$oci" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

for ca in ca other; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test $ca" -keyout "$tmp/$ca.key" -out "$tmp/$ca.pem" 2>/dev/null
done
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\n' > "$tmp/san"
openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 2 -extfile "$tmp/san" -out "$tmp/server.pem" 2>/dev/null
mkdir "$tmp/tls" "$tmp/init"
cp "$tmp/ca.pem" "$tmp/server.pem" "$tmp/server.key" "$tmp/tls/"
{ cat "$here/schema.sql"
  echo "CREATE USER 'connector'@'%' IDENTIFIED BY 'test-only' REQUIRE SSL;"
  sed -n 's/^-- GRANT/GRANT/p' "$here/schema.sql"; } > "$tmp/init/schema.sql"
chmod -R a+rX "$tmp/tls" "$tmp/init"; chmod a+x "$tmp"   # the server in the container is another user; test keys only

# Under /etc/mysql, because a host with a MySQL of its own (GitHub's machines) has an AppArmor profile that also binds
# the one in the container and lets it read little else.
"$oci" run -d --name "$name" --memory 700m -p 127.0.0.1::3306 -e MYSQL_ALLOW_EMPTY_PASSWORD=yes \
  -v "$tmp/tls:/etc/mysql/tls:ro" -v "$tmp/init:/docker-entrypoint-initdb.d:ro" "$image" \
  --ssl-ca=/etc/mysql/tls/ca.pem --ssl-cert=/etc/mysql/tls/server.pem --ssl-key=/etc/mysql/tls/server.key --innodb-buffer-pool-size=64M --performance-schema=OFF --skip-log-bin --mysqlx=OFF >/dev/null
port=$("$oci" port "$name" 3306 | head -1); port=${port##*:}
# The first start works on a socket only. Over TCP, and encrypted, it answers when the schema is in.
for i in $(seq 1 90); do
  "$oci" exec "$name" mysql -h127.0.0.1 --ssl-mode=REQUIRED -uroot -e 'SELECT 1 FROM identity.changes LIMIT 1' >/dev/null 2>&1 && break
  [ "$i" = 90 ] && { "$oci" logs "$name" 2>&1 | tail -40 >&2; exit 1; }
  sleep 1
done
rights=$("$oci" exec "$name" mysql -h127.0.0.1 -uroot -N -e "SHOW GRANTS FOR 'connector'@'%'")
[ "$(grep -c GRANT <<<"$rights")" = 4 ] && grep -q 'GRANT SELECT, INSERT ON `identity`.`changes`' <<<"$rights" && grep -q 'GRANT SELECT, INSERT (`number`, `record`, `tenant`) ON `identity`.`entries`' <<<"$rights" && grep -q 'GRANT SELECT, INSERT, UPDATE, DELETE ON `identity`.`names`' <<<"$rights" || { echo "with-mysql: rights: $rights" >&2; exit 1; }
IDSTORE_TEST_PORT=$port IDSTORE_TEST_CA=$tmp/ca.pem IDSTORE_TEST_OTHER_CA=$tmp/other.pem "$@"

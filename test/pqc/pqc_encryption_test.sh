#!/bin/sh
#
# PQLite - Post-Quantum SQLite
# Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
#
# End-to-end test of transparent database encryption through the CLI:
# create, close, re-open, wrong key, rekey, rollback journal, hot journal,
# savepoints, WAL, VACUUM, overflow pages, and checks that no plaintext
# reaches the database, journal or WAL files.
#
# Usage: test/pqc/pqc_encryption_test.sh [path/to/pqlite3]
#
# PQLite is a product of Dyber, Inc.

CLI=${1:-./build/pqlite3}
T=$(mktemp -d)
PASS=0
FAIL=0
trap 'rm -rf "$T"' EXIT

ok()   { echo "  [PASS] $1"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got: $2, want: $3)"; fi; }
sql()  { "$CLI" -batch "$@" 2>&1; }
noplain(){ # file, needle, name
  if [ -f "$1" ] && grep -q "$2" "$1"; then bad "$3"; else ok "$3"; fi
}

echo "PQLite encryption end-to-end tests ($CLI)"

DB=$T/a.db
sql "$DB" >/dev/null <<'EOF'
PRAGMA pqc_key='s3cret';
CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT, b BLOB);
WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<3000)
  INSERT INTO t(x) SELECT printf('PLAINTEXT-MARKER-%06d', i) FROM c;
INSERT INTO t(x,b) VALUES('big', randomblob(200000));
PRAGMA shrink_memory;
EOF
check "integrity after cache eviction" \
  "$(printf "PRAGMA pqc_key='s3cret';\nPRAGMA integrity_check;\n" | sql "$DB" | tail -1)" "ok"
check "file starts with PQLite magic" "$(head -c 15 "$DB")" "PQLite format 1"
noplain "$DB" "PLAINTEXT-MARKER" "no row data in database file"
noplain "$DB" "CREATE TABLE" "no schema text in database file"

R=$(printf "PRAGMA pqc_key='s3cret';\nSELECT count(*), sum(length(x)), max(length(b)) FROM t;\n" | sql "$DB" | tail -1)
check "re-open with key: rows and overflow blob intact" "$R" "3001|69003|200000"
R=$(printf "PRAGMA pqc_key='s3cret';\nSELECT x FROM t WHERE id=1234;\n" | sql "$DB" | tail -1)
check "re-open with key: point lookup" "$R" "PLAINTEXT-MARKER-001234"

R=$(printf "PRAGMA pqc_key='nope';\n" | sql "$DB")
case "$R" in *"wrong key"*) ok "wrong key is an error";; *) bad "wrong key is an error ($R)";; esac
R=$(printf "SELECT count(*) FROM t;\n" | sql "$DB")
case "$R" in *rror*) ok "no key: database unreadable";; *) bad "no key: database unreadable ($R)";; esac

# --- rekey ---------------------------------------------------------------
check "rekey" "$(printf "PRAGMA pqc_key='s3cret';\nPRAGMA pqc_rekey='n3w';\n" | sql "$DB" | tail -1)" "ok"
check "new key opens" \
  "$(printf "PRAGMA pqc_key='n3w';\nSELECT count(*) FROM t;\n" | sql "$DB" | tail -1)" "3001"
R=$(printf "PRAGMA pqc_key='s3cret';\n" | sql "$DB")
case "$R" in *"wrong key"*) ok "old key rejected after rekey";; *) bad "old key rejected after rekey ($R)";; esac

# --- rollback journal, savepoints, hot journal ------------------------------
R=$(sql "$DB" <<'EOF'
PRAGMA pqc_key='n3w';
BEGIN; UPDATE t SET x='CHANGED-MARKER' WHERE id<=1000; ROLLBACK;
BEGIN; UPDATE t SET x='S1' WHERE id=1; SAVEPOINT sp;
  UPDATE t SET x='CHANGED-MARKER' WHERE id<=2000; ROLLBACK TO sp; RELEASE sp; COMMIT;
SELECT count(*) FROM t WHERE x='CHANGED-MARKER';
SELECT x FROM t WHERE id=1;
PRAGMA integrity_check;
EOF
)
check "rollback and savepoint rollback" "$(echo $R | tr -d '\r')" "ok 0 S1 ok"

sql "$DB" >/dev/null <<EOF
PRAGMA pqc_key='n3w';
PRAGMA cache_size=10;
BEGIN;
UPDATE t SET x='HOT-MARKER-' || id;
.shell cp "$DB" "$T/hot.db"; cp "$DB-journal" "$T/hot.db-journal"
ROLLBACK;
EOF
noplain "$T/hot.db-journal" "PLAINTEXT-MARKER" "rollback journal holds no plaintext"
R=$(printf "PRAGMA pqc_key='n3w';\nSELECT count(*) FROM t WHERE x LIKE 'HOT-MARKER%%';\nSELECT x FROM t WHERE id=2;\nPRAGMA integrity_check;\n" | sql "$T/hot.db" | tr '\n' ' ')
check "hot journal rolled back on open" "$R" "ok 0 PLAINTEXT-MARKER-000002 ok "

# --- WAL -----------------------------------------------------------------
W=$T/w.db
sql "$W" >/dev/null <<EOF
PRAGMA pqc_key='walpw';
PRAGMA journal_mode=WAL;
PRAGMA wal_autocheckpoint=0;
CREATE TABLE w(x);
WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<2000)
  INSERT INTO w SELECT printf('WAL-MARKER-%06d', i) FROM c;
.shell cp "$W" "$T/w2.db"; cp "$W-wal" "$T/w2.db-wal"
EOF
noplain "$T/w2.db-wal" "WAL-MARKER" "WAL file holds no plaintext"
check "WAL frames readable after re-open (uncheckpointed)" \
  "$(printf "PRAGMA pqc_key='walpw';\nSELECT count(*) FROM w;\nPRAGMA integrity_check;\n" | sql "$T/w2.db" | tr '\n' ' ')" "ok 2000 ok "
check "WAL database after checkpoint" \
  "$(printf "PRAGMA pqc_key='walpw';\nPRAGMA wal_checkpoint(TRUNCATE);\nSELECT count(*) FROM w;\n" | sql "$W" | tail -1)" "2000"
noplain "$W" "WAL-MARKER" "checkpointed database holds no plaintext"

# --- VACUUM, page sizes ------------------------------------------------------
printf "PRAGMA pqc_key='n3w';\nDELETE FROM t WHERE id%%2=0;\nVACUUM;\n" | sql "$DB" >/dev/null
check "VACUUM" \
  "$(printf "PRAGMA pqc_key='n3w';\nSELECT count(*) FROM t;\nPRAGMA integrity_check;\n" | sql "$DB" | tr '\n' ' ')" "ok 1501 ok "
for ps in 1024 65536; do
  P=$T/p$ps.db
  printf "PRAGMA page_size=$ps;\nPRAGMA pqc_key='k';\nCREATE TABLE p(x);\nWITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<50) INSERT INTO p SELECT randomblob(3000) FROM c;\n" | sql "$P" >/dev/null
  check "page_size=$ps round trip" \
    "$(printf "PRAGMA pqc_key='k';\nPRAGMA page_size;\nSELECT count(*) FROM p;\nPRAGMA integrity_check;\n" | sql "$P" | tr '\n' ' ')" "ok $ps 50 ok "
done

# --- refusals ----------------------------------------------------------------
PL=$T/plain.db
printf "CREATE TABLE z(x);\n" | sql "$PL" >/dev/null
R=$(printf "PRAGMA pqc_key='k';\n" | sql "$PL")
case "$R" in *"already has content"*) ok "existing plaintext database is not silently keyed";; *) bad "plaintext refusal ($R)";; esac
R=$(printf "PRAGMA pqc_key='k';\n" | sql ":memory:")
case "$R" in *"on-disk"*) ok "in-memory database refused";; *) bad "in-memory refusal ($R)";; esac

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

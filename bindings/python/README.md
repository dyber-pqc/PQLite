# pqlite3 — PQLite for Python

Python interface to [PQLite](https://github.com/dyber-pqc/PQLite), a fork
of SQLite with post-quantum encryption (ML-KEM-768 key encapsulation,
AES-256-GCM page encryption). The API matches Python's `sqlite3` module.

```python
import pqlite3 as sqlite3

conn = sqlite3.connect("secure.db")    # raises if not running on PQLite
conn.pqc_key("my-password")            # first operation on the database
conn.execute("CREATE TABLE IF NOT EXISTS t(x TEXT)")
conn.execute("INSERT INTO t VALUES (?)", ("quantum-safe",))
conn.commit()
print(conn.pqc_version())
conn.close()
```

## Requirements

This package uses Python's built-in `sqlite3` module, which must be linked
against the PQLite library (`libpqlite3`) rather than stock SQLite.

Stock SQLite silently ignores `PRAGMA pqc_key`, which would leave the
database unencrypted. So when the `sqlite3` module is not running on
PQLite, `pqlite3.connect()` raises `pqlite3.PQLiteNotAvailableError`
instead of opening the database. `pqlite3.has_pqc()` reports whether
PQLite is available.

## Notes

- Call `pqc_key()` before any other statement, on a new empty database or
  an existing encrypted one. A wrong key raises `sqlite3.DatabaseError`.
- `pqc_rekey()` changes the password.
- Temporary files are not encrypted; use `PRAGMA temp_store=MEMORY` for
  sensitive data.

MIT licensed. PQLite is a product of Dyber, Inc.

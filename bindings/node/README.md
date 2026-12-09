# pqlite3 — PQLite for Node.js

Node.js interface to [PQLite](https://github.com/dyber-pqc/PQLite), a fork
of SQLite with post-quantum encryption (ML-KEM-768 key encapsulation,
AES-256-GCM page encryption). It extends
[better-sqlite3](https://github.com/WiseLibs/better-sqlite3).

```javascript
const PQLite = require('pqlite3');

const db = new PQLite('secure.db');   // throws if not running on PQLite
db.pqcKey('my-password');             // first operation on the database
db.exec('CREATE TABLE IF NOT EXISTS t(x TEXT)');
db.prepare('INSERT INTO t VALUES (?)').run('quantum-safe');
console.log(db.pqcVersion());
db.close();
```

## Requirements

`better-sqlite3` must be built from source against the PQLite library
instead of its bundled SQLite.

Stock SQLite silently ignores `PRAGMA pqc_key`, which would leave the
database unencrypted. So when `better-sqlite3` is not running on PQLite,
the constructor throws an error with `code === 'PQLITE_NOT_AVAILABLE'`
instead of opening the database.

## Notes

- Call `pqcKey()` before any other statement, on a new empty database or
  an existing encrypted one. A wrong key throws.
- `pqcRekey()` changes the password.
- Temporary files are not encrypted; use `PRAGMA temp_store=MEMORY` for
  sensitive data.

MIT licensed. PQLite is a product of Dyber, Inc.

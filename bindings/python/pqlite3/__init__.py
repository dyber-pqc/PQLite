"""
PQLite3 — Post-Quantum SQLite for Python
Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.

Drop-in replacement for Python's built-in sqlite3 module with
post-quantum cryptographic protection.

Usage:
    import pqlite3 as sqlite3

    conn = sqlite3.connect('secure.db')   # raises if not running on PQLite
    conn.pqc_key('my-password')
    conn.execute("CREATE TABLE t(x)")
    conn.execute("INSERT INTO t VALUES(?)", ('quantum-safe',))

    # PQC functions available in SQL
    cursor = conn.execute("SELECT pqc_version()")
    print(cursor.fetchone()[0])

    conn.close()

Install:
    pip install pqlite3

PQLite is a product of Dyber, Inc.
"""

__version__ = "1.3.1"
__author__ = "Dyber, Inc."
__license__ = "MIT"

import sqlite3 as _stdlib_sqlite3

# Re-export standard sqlite3 module constants and exceptions
from sqlite3 import (
    Warning, Error, InterfaceError, DatabaseError,
    DataError, OperationalError, IntegrityError,
    InternalError, ProgrammingError, NotSupportedError,
    PARSE_DECLTYPES, PARSE_COLNAMES,
    Row,
    apilevel, paramstyle, threadsafety,
    sqlite_version, sqlite_version_info,
)


class PQLiteNotAvailableError(NotSupportedError):
    """The SQLite library behind Python's sqlite3 module is not PQLite.

    Stock SQLite silently ignores PRAGMA pqc_key, so a database opened
    through it would be written unencrypted. pqlite3 refuses to open
    databases in that case rather than fall back to plaintext.
    """


_NOT_AVAILABLE_MSG = (
    "Python's sqlite3 module is not linked against PQLite (it uses SQLite "
    "%s), so PRAGMA pqc_key would be ignored and data written unencrypted. "
    "pqlite3 refuses to open databases without PQLite. Use a Python whose "
    "sqlite3 module is built against libpqlite3: "
    "https://github.com/dyber-pqc/PQLite/tree/main/bindings/python"
)


def _engine_has_pqc(conn):
    """Return True if the SQLite engine behind conn is PQLite."""
    try:
        conn.execute("SELECT pqc_version()").fetchone()
        return True
    except _stdlib_sqlite3.OperationalError:
        return False


def _probe():
    # Probe a separate in-memory database: querying the caller's database
    # before PRAGMA pqc_key would try to read its encrypted schema.
    conn = _stdlib_sqlite3.connect(":memory:")
    try:
        return _engine_has_pqc(conn)
    finally:
        conn.close()


_has_pqc = _probe()


def connect(database, timeout=5.0, detect_types=0, isolation_level='',
            check_same_thread=True, factory=None, cached_statements=128,
            uri=False):
    """Open a connection to a PQLite database.

    A drop-in replacement for sqlite3.connect(). Raises
    PQLiteNotAvailableError if the underlying SQLite library is not
    PQLite, instead of silently opening an unencrypted database.

    After connecting, set encryption with:
        conn.pqc_key("your-password")
    """
    if not _has_pqc:
        raise PQLiteNotAvailableError(_NOT_AVAILABLE_MSG % sqlite_version)
    if factory is None:
        factory = Connection

    conn = _stdlib_sqlite3.connect(
        database,
        timeout=timeout,
        detect_types=detect_types,
        isolation_level=isolation_level,
        check_same_thread=check_same_thread,
        factory=factory,
        cached_statements=cached_statements,
        uri=uri,
    )
    return conn


def _sql_quote(value):
    """Quote a string as an SQL literal (pragmas cannot take parameters)."""
    return "'" + str(value).replace("'", "''") + "'"


class Connection(_stdlib_sqlite3.Connection):
    """PQLite database connection.

    Extends sqlite3.Connection with PQC-aware methods.
    """

    def pqc_key(self, password):
        """Set the PQC encryption key for this database.

        Equivalent to: PRAGMA pqc_key='password'
        """
        self.execute("PRAGMA pqc_key=" + _sql_quote(password))

    def pqc_rekey(self, new_password):
        """Change the PQC encryption key.

        Equivalent to: PRAGMA pqc_rekey='new_password'
        """
        self.execute("PRAGMA pqc_rekey=" + _sql_quote(new_password))

    def pqc_version(self):
        """Return the PQLite version string."""
        cursor = self.execute("SELECT pqc_version()")
        row = cursor.fetchone()
        return row[0] if row else None

    def pqc_status(self):
        """Return the PQC encryption status."""
        cursor = self.execute("PRAGMA pqc_status")
        row = cursor.fetchone()
        return row[0] if row else None

    @property
    def is_encrypted(self):
        """Check if this database is PQC-encrypted."""
        cursor = self.execute("PRAGMA pqc_key")
        row = cursor.fetchone()
        return row and row[0] == 'encrypted'


# Module-level convenience
version = __version__
pqlite_version = __version__

def has_pqc():
    """Return True if Python's sqlite3 module is running on PQLite."""
    return _has_pqc

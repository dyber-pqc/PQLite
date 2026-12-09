# Changelog

All notable changes to PQLite will be documented in this file.

## [1.3.1] - 2026-12-09

### Fixed
- **Reported SQLite version.** Releases since 1.0.0 overwrote SQLite's
  `VERSION` file with the PQLite version, so `sqlite3_libversion()` and
  `sqlite_version()` reported "1.2.0" instead of "3.53.0". Software that
  checks the SQLite version (Python's `sqlite3` module requires 3.7.15 or
  later) refused to load PQLite. PQLite's own version is reported by
  `pqc_version()`.
- **Python and Node.js bindings fall back to unencrypted SQLite.** Both
  packages ran on stock SQLite (Python's built-in `sqlite3` module, and
  `better-sqlite3`), which silently ignores `PRAGMA pqc_key`, so databases
  were written unencrypted. They now fail closed: Python's `connect()`
  raises `PQLiteNotAvailableError`, and Node.js throws an error with code
  `PQLITE_NOT_AVAILABLE`, unless the engine is PQLite.
- **Password quoting in all bindings.** The `pqc_key`/`pqc_rekey` helpers
  (Python, Node.js, Rust, Go, Java, C#) interpolated the password into the
  PRAGMA unescaped; a password containing `'` broke the statement or
  injected SQL.
- **npm package install.** The package ran `node-gyp rebuild` without a
  `binding.gyp`, so `npm install pqlite3` failed.

### Changed
- Python, Node.js and Rust bindings are versioned with PQLite (1.3.1) and
  published to PyPI, npm and crates.io.

## [1.3.0] - 2026-12-09

### Security
- **Use-after-free in `pqc_kem_decapsulate()` error path.** When
  `OQS_KEM_decaps()` failed, the cleanup freed the `OQS_KEM` object and then
  read `kem->length_shared_secret` to wipe the output buffer. The secret is
  now wiped before the object is freed. Regression test:
  `test/pqc/pqc_kem_decaps_fail_test.c` (forces the failure, runs under
  AddressSanitizer). Reported by **Liheng Ji** (Ant Group & Tsinghua
  University). Thank you.

The following issues in the page-encryption codec were found while fixing
the report above:

- **ML-KEM keypair not bound to the password; decapsulation success
  trusted.** On open, a fresh random keypair decapsulated the stored
  ciphertext; ML-KEM implicit rejection (FIPS 203) returns a pseudorandom
  secret instead of an error, so wrong keys and tampered headers were not
  detected. The keypair is now derived from the password-derived master key
  with `OQS_KEM_keypair_derand()`, and an AES-256-GCM-wrapped data key
  provides explicit key confirmation.
- **AES-GCM nonce reuse.** The page IV was derived only from the page
  number, so every rewrite of a page (and every WAL frame for it) reused the
  same key and IV. Each write now uses a fresh random IV.
- **Page corruption.** The 16-byte GCM tag overwrote the last 16 bytes of
  every page because no reserved space was set aside; databases became
  corrupt once pages were re-read from disk. Pages now reserve 32 bytes for
  the IV and tag.
- **Plaintext on disk.** Rollback-journal and statement-journal records,
  and WAL frames when WAL was enabled after keying, were written in
  plaintext. Large values read through SQLite's direct overflow-page path
  bypassed decryption. All are now encrypted / disabled for encrypted
  databases. Encryption failures now abort the write instead of falling
  back to plaintext.
- **Encrypted databases could not be re-opened.** `PRAGMA pqc_key` always
  generated new keys and the header was never persisted. The header is now
  stored at the start of the database file (see Changed) and re-opening
  with the right key works.
- `pqc_codec_init_existing()` bounds-checks all header fields.

### Changed
- **New encrypted file format (header version 1.2.0).** A 4 KiB header
  with two key slots precedes the SQLite image; a `pqlite` VFS shim
  (`src/pqc/pqc_vfs.c`, installed as the default VFS) hides it from the
  pager and keeps SQLite's lock-byte range free of data. Databases written
  by earlier versions could not be re-opened and are not supported.
- `PRAGMA pqc_key` raises an SQL error for a wrong key, an existing
  plaintext database, or an in-memory database, instead of returning text.
- `PRAGMA pqc_rekey` rewraps the data key in a new key slot, then erases the
  old slot; it no longer leaves the database unreadable.
- `pqc_*` pragmas now declare their result column, so their values are
  visible to callers (previously returned as empty rows).
- liboqs minimum version is now **0.13.0** (`OQS_KEM_keypair_derand`); CI,
  release workflows and the Dockerfile are updated.

### Added
- `pqc_kem_keygen_derand()`, `pqc_codec_encrypt_copy()`.
- Tests: `test/pqc/pqc_codec_test.c`, `test/pqc/pqc_vfs_test.c`,
  `test/pqc/pqc_kem_decaps_fail_test.c`, `test/pqc/pqc_encryption_test.sh`
  (end-to-end: re-open, wrong key, rekey, rollback/hot journal, savepoints,
  WAL, VACUUM, page sizes, no plaintext on disk). All run in CI.

### Known limitations
- Temporary files (temp tables, the `VACUUM` scratch database, backup
  targets) are not encrypted; use `PRAGMA temp_store=MEMORY`.
- Encryption cannot be added to an existing plaintext database in place.

## [1.2.0] - 2026-04-01

### Added — Language Bindings
- **Python** (`bindings/python/`): Drop-in replacement for `sqlite3` module
  with `pqc_key()`, `pqc_version()`, `is_encrypted` methods. PyPI: `pqlite3`
- **Rust** (`bindings/rust/`): `libpqlite3-sys` FFI crate + safe `pqlite`
  wrapper with `Connection::open()`, `pqc_key()`. crates.io: `pqlite`
- **Node.js** (`bindings/node/`): Extends `better-sqlite3` with `pqcKey()`,
  `pqcVersion()`, `algorithmInfo()`. npm: `pqlite3`
- **Go** (`bindings/go/`): CGo wrapper with `Open()`, `PQCKey()`,
  `PQCVersion()`. `go get github.com/dyber-pqc/PQLite/bindings/go`
- **Java** (`bindings/java/`): JDBC-compatible `PQLiteConnection` class
  with `pqcKey()`, `pqcVersion()`, `algorithmInfo()`. Maven: `io.dyber.pqlite`
- **C#/.NET** (`bindings/dotnet/`): P/Invoke wrapper `PQLiteConnection`
  with `PqcKey()`, `PqcVersion()`. NuGet: `PQLite`

## [1.1.0] - 2026-04-01

### Added — Full Encryption Pipeline
- **PRAGMA pqc_key wired to full codec pipeline**: Password → PBKDF2-HMAC-SHA-512
  → ML-KEM-768 encapsulate → HKDF-SHA-256 → per-page AES-256-GCM keys →
  codec attached to pager via pqlitePagerSetCodec()
- **PRAGMA pqc_rekey**: Re-encrypt database with new password (codec-backed)
- **WAL frame encryption**: walWriteOneFrame() encrypts page data before WAL write
- **WAL frame decryption**: sqlite3WalReadFrame() decryption hook (pager-level)
- **WAL codec propagation**: pqlitePagerSetCodec() propagates codec to WAL subsystem
- **PQC integration tests in CI**: PRAGMA pqc_version, pqc_algorithm, pqc_cipher,
  pqc_key; SELECT pqc_version(), pqc_algorithm_info()
- **Homebrew tap**: `brew tap dyber-pqc/tap && brew install pqlite`

### Changed
- PRAGMA pqc_key now creates and attaches a real PqcCodec (was placeholder)
- PRAGMA pqc_rekey now calls pqc_codec_rekey() (was placeholder)
- Pager encrypt/decrypt hooks now call pqc_codec_encrypt_page/decrypt_page
- WAL struct now carries pPqcCodec pointer for frame encryption

### Fixed
- WAL mode encryption: frames are now encrypted before writing to WAL file

## [1.0.0] - 2026-03-31

### Added — Post-Quantum Cryptography Core
- ML-KEM-512/768/1024 key encapsulation (FIPS 203) via liboqs
- ML-DSA-44/65/87 digital signatures (FIPS 204) via liboqs
- SLH-DSA (SPHINCS+) hash-based signatures (FIPS 205) — 12 variants
- Secure memory management with mlock/VirtualLock and guaranteed wipe

### Added — Transparent Database Encryption
- AES-256-GCM page-level encryption with per-page key derivation
- PBKDF2-HMAC-SHA-512 password-based key derivation (256K iterations)
- HKDF-SHA-256 per-page key and IV derivation
- ML-KEM key wrapping for database master keys
- WAL and rollback journal encryption
- PQLite header format in page 1 for encryption metadata

### Added — Database Integrity
- HMAC-SHA-256 per-page integrity verification
- ML-DSA-65 WAL frame signing with .wal.sig sidecar files
- Whole-database ML-DSA signing and verification

### Added — Column-Level Encryption
- Per-column encryption with individual column encryption keys (CEKs)
- Randomized mode (IND-CPA secure) for maximum privacy
- Deterministic mode for equality-searchable encrypted columns

### Added — Cryptographic Audit Log
- Tamper-proof hash chain (blockchain-style) audit trail
- ML-DSA-65 signed audit entries
- Chain integrity verification (PRAGMA pqc_audit_verify)

### Added — Dynamic Data Masking
- Role-based real-time masking policies
- Masking types: FULL, PARTIAL, EMAIL, HASH, NULLIFY, RANGE
- Same data, different views per session role

### Added — Key Management Framework
- Pluggable key providers: password, file, environment, command
- macOS Keychain integration
- Windows DPAPI integration
- PKCS#11 HSM interface (stub for future hardware integration)

### Added — Row-Level Security
- SQL expression-based row filtering per role
- Context functions: pqc_current_user(), pqc_current_role(), pqc_clearance()
- Admin bypass for full access

### Added — FIPS 140-3 Compliance Mode
- OpenSSL FIPS provider loading
- Known Answer Tests (KATs) for AES-256-GCM, SHA-256, DRBG
- FIPS-approved algorithm whitelist enforcement

### Added — Encrypted Backup & Restore
- ML-KEM-encrypted backup files (.pqlbak format)
- ML-DSA-signed backups with signature verification before restore
- Backup metadata inspection

### Added — SQL Functions
- pqc_kem_keygen(), pqc_sig_keygen() — key generation
- pqc_sign(), pqc_verify() — signing and verification
- pqc_algorithm_info() — algorithm metadata
- pqc_version() — version string

### Added — PRAGMA Interface
- pqc_key, pqc_key_raw, pqc_rekey — encryption key management
- pqc_algorithm, pqc_sig_algorithm — algorithm selection
- pqc_status, pqc_version — status queries
- pqc_wal_signing, pqc_audit, pqc_fips_mode — feature toggles
- pqc_integrity_check, pqc_verify_database — verification

### Added — Build & Infrastructure
- CMake build system with -DPQLITE_PQC=ON/OFF
- GitHub Actions CI (Linux, macOS, Windows)
- Security audit workflow (cppcheck, CodeQL, ASan)
- Performance benchmark workflow
- Release pipeline with multi-platform binaries

### Base
- Based on SQLite 3.53.0 (public domain)

---

Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
PQLite is a product of Dyber, Inc.

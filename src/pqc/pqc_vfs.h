/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** PQLite VFS shim — keeps the encryption header inside the database file.
**
** An encrypted PQLite database file is:
**
**   [PQLITE_FILE_HDR_SIZE-byte PQLite header][SQLite database image]
**
** The "pqlite" VFS wraps the default VFS and, for main database files that
** start with the PQLite magic, shifts every read/write/truncate/size by the
** header size so the pager sees an ordinary SQLite image.  It also keeps
** the byte range SQLite uses for file locking (PENDING_BYTE .. +512) free
** of data after the shift, which matters on Windows where those locks are
** mandatory.
**
** PQLite is a product of Dyber, Inc.
*/
#ifndef PQLITE_PQC_VFS_H
#define PQLITE_PQC_VFS_H

#ifdef PQLITE_ENABLE_PQC

#include "sqlite3.h"

#define PQLITE_VFS_NAME "pqlite"

/* Custom file-control opcodes understood by pqlite VFS files. */
#define PQLITE_FCNTL_INFO        0x7051c001  /* arg: PqliteVfsInfo*        */
#define PQLITE_FCNTL_WRITE_HDR   0x7051c002  /* arg: const unsigned char*  */
#define PQLITE_FCNTL_LOCK_OFFSET 0x7051c003  /* arg: sqlite3_int64* (tests) */

/* Byte offset of SQLite's lock range (PENDING_BYTE) and its size. */
#define PQLITE_LOCK_BYTE         0x40000000
#define PQLITE_LOCK_GAP          4096        /* >= 512, keeps alignment */

typedef struct PqliteVfsInfo {
  int isMainDb;                  /* File was opened as a main database */
  int isEncrypted;               /* File carries a PQLite header */
  const unsigned char *hdr;      /* Header bytes (if isEncrypted) */
  int nHdr;                      /* Header length */
  sqlite3_int64 rawSize;         /* Size of the underlying file in bytes */
} PqliteVfsInfo;

/*
** Register the "pqlite" VFS as the default VFS, wrapping whatever VFS is
** the default when it is called.  Safe to call more than once.
*/
int pqlite_vfs_register(void);

#endif /* PQLITE_ENABLE_PQC */
#endif /* PQLITE_PQC_VFS_H */

/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** pqlite VFS shim test: header offset mapping and the lock-byte gap.
**
** The lock gap is normally at 1 GiB (SQLite's PENDING_BYTE).  This test
** moves it to 16 KiB with PQLITE_FCNTL_LOCK_OFFSET so a small file
** exercises reads/writes that straddle it, and checks that the physical
** lock range never receives data.
**
** Build (after the CMake build):
**   cc -DPQLITE_ENABLE_PQC -I. -Isrc/pqc -o pqc_vfs_test \
**      test/pqc/pqc_vfs_test.c build/libpqlite3.a -loqs -lcrypto -lpthread -ldl -lm
**
** PQLite is a product of Dyber, Inc.
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"
#include "pqc_vfs.h"
#include "pqc_codec.h"

#define LOCK_AT  16384
#define NDATA    40000

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, name) do { \
  if( cond ){ printf("  [PASS] %s\n", name); g_pass++; } \
  else      { printf("  [FAIL] %s\n", name); g_fail++; } \
} while(0)

int main(int argc, char **argv){
  const char *zPath = argc > 1 ? argv[1] : "pqc_vfs_test.bin";
  sqlite3_vfs *pVfs;
  sqlite3_file *f;
  unsigned char *hdr, *data, *back;
  sqlite3_int64 lockAt = LOCK_AT, sz = 0;
  PqliteVfsInfo info;
  FILE *raw;
  long rawSize;
  int rc, i, gapClean;

  printf("PQLite VFS shim tests\n");
  sqlite3_initialize();
  remove(zPath);

  pVfs = sqlite3_vfs_find(0);
  CHECK(pVfs && strcmp(pVfs->zName, PQLITE_VFS_NAME) == 0,
        "pqlite VFS is the default");
  if( !pVfs ) return 1;

  f = (sqlite3_file*)calloc(1, (size_t)pVfs->szOsFile);
  hdr = calloc(1, PQLITE_FILE_HDR_SIZE);
  data = malloc(NDATA);
  back = malloc(NDATA);
  rc = pVfs->xOpen(pVfs, zPath, f,
         SQLITE_OPEN_MAIN_DB|SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE, 0);
  CHECK(rc == SQLITE_OK, "open main-db file through shim");
  if( rc ) return 1;

  rc = f->pMethods->xFileControl(f, PQLITE_FCNTL_LOCK_OFFSET, &lockAt);
  CHECK(rc == SQLITE_OK, "move lock gap for testing");

  memcpy(hdr, PQLITE_FILE_MAGIC, PQLITE_FILE_MAGIC_LEN);
  rc = f->pMethods->xFileControl(f, PQLITE_FCNTL_WRITE_HDR, hdr);
  CHECK(rc == SQLITE_OK, "write header to empty file");

  for(i = 0; i < NDATA; i++) data[i] = (unsigned char)(1 + i % 251);
  rc = f->pMethods->xWrite(f, data, NDATA, 0);   /* straddles the gap */
  CHECK(rc == SQLITE_OK, "write across the lock gap");
  rc = f->pMethods->xFileSize(f, &sz);
  CHECK(rc == SQLITE_OK && sz == NDATA, "logical size excludes header and gap");
  memset(back, 0, NDATA);
  rc = f->pMethods->xRead(f, back, NDATA, 0);
  CHECK(rc == SQLITE_OK && memcmp(back, data, NDATA) == 0, "read back across gap");
  memset(back, 0, 100);
  rc = f->pMethods->xRead(f, back, 100, LOCK_AT - PQLITE_FILE_HDR_SIZE - 50);
  CHECK(rc == SQLITE_OK &&
        memcmp(back, data + LOCK_AT - PQLITE_FILE_HDR_SIZE - 50, 100) == 0,
        "small read straddling the boundary");

  memset(&info, 0, sizeof(info));
  f->pMethods->xFileControl(f, PQLITE_FCNTL_INFO, &info);
  CHECK(info.isMainDb && info.isEncrypted && info.nHdr == PQLITE_FILE_HDR_SIZE,
        "INFO reports encrypted main db");
  rc = f->pMethods->xFileControl(f, PQLITE_FCNTL_LOCK_OFFSET, &lockAt);
  CHECK(rc == SQLITE_MISUSE, "lock gap cannot move once header exists");

  rc = f->pMethods->xTruncate(f, 10000);
  f->pMethods->xFileSize(f, &sz);
  CHECK(rc == SQLITE_OK && sz == 10000, "truncate below the gap");
  f->pMethods->xWrite(f, data, NDATA, 0);
  f->pMethods->xClose(f);

  /* Inspect the raw file */
  raw = fopen(zPath, "rb");
  fseek(raw, 0, SEEK_END);
  rawSize = ftell(raw);
  CHECK(rawSize == PQLITE_FILE_HDR_SIZE + PQLITE_LOCK_GAP + NDATA,
        "physical size = header + gap + data");
  fseek(raw, LOCK_AT, SEEK_SET);
  gapClean = 1;
  for(i = 0; i < PQLITE_LOCK_GAP; i++) if( fgetc(raw) != 0 ) gapClean = 0;
  CHECK(gapClean, "physical lock range holds no data");
  fseek(raw, 0, SEEK_SET);
  memset(back, 0, 16);
  CHECK(fread(back, 1, 16, raw) == 16 &&
        memcmp(back, PQLITE_FILE_MAGIC, 16) == 0, "file starts with magic");
  fclose(raw);

  /* Re-open: header detected, mapping restored (default 1 GiB gap) */
  memset(f, 0, (size_t)pVfs->szOsFile);
  rc = pVfs->xOpen(pVfs, zPath, f, SQLITE_OPEN_MAIN_DB|SQLITE_OPEN_READWRITE, 0);
  memset(back, 0, NDATA);
  f->pMethods->xRead(f, back, 1000, 0);
  CHECK(rc == SQLITE_OK && memcmp(back, data, 1000) == 0,
        "re-open detects header and skips it");
  f->pMethods->xClose(f);

  /* Writing a header over existing non-PQLite content is refused */
  remove(zPath);
  memset(f, 0, (size_t)pVfs->szOsFile);
  pVfs->xOpen(pVfs, zPath, f,
      SQLITE_OPEN_MAIN_DB|SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE, 0);
  f->pMethods->xWrite(f, data, 512, 0);
  rc = f->pMethods->xFileControl(f, PQLITE_FCNTL_WRITE_HDR, hdr);
  CHECK(rc == SQLITE_MISUSE, "header not written over an existing image");
  f->pMethods->xClose(f);
  remove(zPath);

  free(f); free(hdr); free(data); free(back);
  printf("\n%d passed, %d failed\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}

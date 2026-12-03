/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** PQLite VFS shim — implementation.  See pqc_vfs.h.
**
** Logical (pager) offset L maps to physical file offset:
**
**   L + H          if L <  B
**   L + H + GAP    if L >= B
**
** where H = PQLITE_FILE_HDR_SIZE and B = LOCK - H.  Physical bytes
** [LOCK, LOCK + GAP) therefore never hold data, so SQLite's lock bytes at
** PENDING_BYTE are never read or written as page content.
**
** Plain (unencrypted) files and non-database files pass straight through.
**
** PQLite is a product of Dyber, Inc.
*/
#ifdef PQLITE_ENABLE_PQC

#include "pqc_vfs.h"
#include "pqc_codec.h"
#include <string.h>

typedef struct PqliteFile PqliteFile;
struct PqliteFile {
  sqlite3_file base;             /* Base class.  Must be first */
  sqlite3_file *pReal;           /* Underlying file (follows this struct) */
  int isMainDb;                  /* Opened with SQLITE_OPEN_MAIN_DB */
  int isEnc;                     /* Header present: apply offset mapping */
  sqlite3_int64 iLock;           /* Physical offset of the lock range */
  unsigned char *aHdr;           /* Cached header (PQLITE_FILE_HDR_SIZE) */
};

static sqlite3_vfs pqlite_vfs;
static sqlite3_vfs *pOrigVfs = 0;

#define ORIG(p) (((PqliteFile*)(p))->pReal)
#define HDRSZ   ((sqlite3_int64)PQLITE_FILE_HDR_SIZE)

/* Boundary (logical offset) at which the lock gap is inserted. */
static sqlite3_int64 pqliteBoundary(PqliteFile *p){
  return p->iLock - HDRSZ;
}

static sqlite3_int64 pqliteLogicalToPhys(PqliteFile *p, sqlite3_int64 L){
  return L < pqliteBoundary(p) ? L + HDRSZ : L + HDRSZ + PQLITE_LOCK_GAP;
}

static sqlite3_int64 pqlitePhysToLogical(PqliteFile *p, sqlite3_int64 P){
  if( P <= HDRSZ ) return 0;
  if( P <= p->iLock ) return P - HDRSZ;
  if( P <= p->iLock + PQLITE_LOCK_GAP ) return pqliteBoundary(p);
  return P - HDRSZ - PQLITE_LOCK_GAP;
}

/*
** Read or write amt bytes at logical offset iOfst, splitting the request
** if it straddles the lock-gap boundary.
*/
static int pqliteIo(PqliteFile *p, void *zBuf, int iAmt,
                    sqlite3_int64 iOfst, int bWrite){
  sqlite3_file *r = p->pReal;
  sqlite3_int64 B = pqliteBoundary(p);
  int rc, rc2;

  if( iOfst + iAmt <= B || iOfst >= B ){
    sqlite3_int64 P = pqliteLogicalToPhys(p, iOfst);
    return bWrite ? r->pMethods->xWrite(r, zBuf, iAmt, P)
                  : r->pMethods->xRead(r, zBuf, iAmt, P);
  }else{
    int n1 = (int)(B - iOfst);
    if( bWrite ){
      rc = r->pMethods->xWrite(r, zBuf, n1, iOfst + HDRSZ);
      if( rc!=SQLITE_OK ) return rc;
      return r->pMethods->xWrite(r, (char*)zBuf + n1, iAmt - n1,
                                 B + HDRSZ + PQLITE_LOCK_GAP);
    }
    rc = r->pMethods->xRead(r, zBuf, n1, iOfst + HDRSZ);
    if( rc!=SQLITE_OK && rc!=SQLITE_IOERR_SHORT_READ ) return rc;
    rc2 = r->pMethods->xRead(r, (char*)zBuf + n1, iAmt - n1,
                             B + HDRSZ + PQLITE_LOCK_GAP);
    if( rc2!=SQLITE_OK ) return rc2;
    return rc;
  }
}

/* ---------------------------------------------------------------- */
/* sqlite3_io_methods                                                */
/* ---------------------------------------------------------------- */

static int pqliteClose(sqlite3_file *pFile){
  PqliteFile *p = (PqliteFile*)pFile;
  int rc = p->pReal->pMethods ? p->pReal->pMethods->xClose(p->pReal) : SQLITE_OK;
  sqlite3_free(p->aHdr);
  p->aHdr = 0;
  return rc;
}

static int pqliteRead(sqlite3_file *pFile, void *zBuf, int iAmt,
                      sqlite3_int64 iOfst){
  PqliteFile *p = (PqliteFile*)pFile;
  if( !p->isEnc ) return ORIG(p)->pMethods->xRead(ORIG(p), zBuf, iAmt, iOfst);
  return pqliteIo(p, zBuf, iAmt, iOfst, 0);
}

static int pqliteWrite(sqlite3_file *pFile, const void *zBuf, int iAmt,
                       sqlite3_int64 iOfst){
  PqliteFile *p = (PqliteFile*)pFile;
  if( !p->isEnc ) return ORIG(p)->pMethods->xWrite(ORIG(p), zBuf, iAmt, iOfst);
  return pqliteIo(p, (void*)zBuf, iAmt, iOfst, 1);
}

static int pqliteTruncate(sqlite3_file *pFile, sqlite3_int64 size){
  PqliteFile *p = (PqliteFile*)pFile;
  if( p->isEnc ){
    size = size<=0 ? HDRSZ : pqliteLogicalToPhys(p, size-1) + 1;
  }
  return ORIG(p)->pMethods->xTruncate(ORIG(p), size);
}

static int pqliteSync(sqlite3_file *pFile, int flags){
  return ORIG(pFile)->pMethods->xSync(ORIG(pFile), flags);
}

static int pqliteFileSize(sqlite3_file *pFile, sqlite3_int64 *pSize){
  PqliteFile *p = (PqliteFile*)pFile;
  int rc = ORIG(p)->pMethods->xFileSize(ORIG(p), pSize);
  if( rc==SQLITE_OK && p->isEnc ) *pSize = pqlitePhysToLogical(p, *pSize);
  return rc;
}

static int pqliteLock(sqlite3_file *pFile, int eLock){
  return ORIG(pFile)->pMethods->xLock(ORIG(pFile), eLock);
}
static int pqliteUnlock(sqlite3_file *pFile, int eLock){
  return ORIG(pFile)->pMethods->xUnlock(ORIG(pFile), eLock);
}
static int pqliteCheckReservedLock(sqlite3_file *pFile, int *pResOut){
  return ORIG(pFile)->pMethods->xCheckReservedLock(ORIG(pFile), pResOut);
}

/*
** Write a new header.  Allowed when the file already has one (rekey) or
** when the underlying file is empty (creating an encrypted database).
*/
static int pqliteWriteHeader(PqliteFile *p, const unsigned char *aNew){
  sqlite3_file *r = p->pReal;
  sqlite3_int64 sz = 0;
  int rc;

  if( !p->isMainDb ) return SQLITE_MISUSE;
  if( !pqc_codec_is_pqlite(aNew, PQLITE_FILE_HDR_SIZE) ) return SQLITE_MISUSE;
  if( !p->isEnc ){
    rc = r->pMethods->xFileSize(r, &sz);
    if( rc!=SQLITE_OK ) return rc;
    if( sz!=0 ) return SQLITE_MISUSE;   /* never shift an existing image */
  }
  if( p->aHdr==0 ){
    p->aHdr = (unsigned char*)sqlite3_malloc(PQLITE_FILE_HDR_SIZE);
    if( p->aHdr==0 ) return SQLITE_NOMEM;
  }
  rc = r->pMethods->xWrite(r, aNew, PQLITE_FILE_HDR_SIZE, 0);
  if( rc==SQLITE_OK ) rc = r->pMethods->xSync(r, SQLITE_SYNC_NORMAL);
  if( rc!=SQLITE_OK ) return rc;
  memcpy(p->aHdr, aNew, PQLITE_FILE_HDR_SIZE);
  p->isEnc = 1;
  return SQLITE_OK;
}

static int pqliteFileControl(sqlite3_file *pFile, int op, void *pArg){
  PqliteFile *p = (PqliteFile*)pFile;
  switch( op ){
    case PQLITE_FCNTL_INFO: {
      PqliteVfsInfo *pInfo = (PqliteVfsInfo*)pArg;
      sqlite3_int64 sz = 0;
      int rc = ORIG(p)->pMethods->xFileSize(ORIG(p), &sz);
      if( rc!=SQLITE_OK ) return rc;
      pInfo->isMainDb = p->isMainDb;
      pInfo->isEncrypted = p->isEnc;
      pInfo->hdr = p->isEnc ? p->aHdr : 0;
      pInfo->nHdr = p->isEnc ? PQLITE_FILE_HDR_SIZE : 0;
      pInfo->rawSize = sz;
      return SQLITE_OK;
    }
    case PQLITE_FCNTL_WRITE_HDR:
      return pqliteWriteHeader(p, (const unsigned char*)pArg);
    case PQLITE_FCNTL_LOCK_OFFSET: {
      /* Testing aid: move the lock gap so it can be exercised with small
      ** files.  Only allowed before the header exists. */
      sqlite3_int64 v = *(sqlite3_int64*)pArg;
      if( p->isEnc || v < 2*HDRSZ ) return SQLITE_MISUSE;
      p->iLock = v;
      return SQLITE_OK;
    }
    case SQLITE_FCNTL_SIZE_HINT: {
      if( p->isEnc ){
        sqlite3_int64 sz = *(sqlite3_int64*)pArg;
        sz = sz<=0 ? HDRSZ : pqliteLogicalToPhys(p, sz-1) + 1;
        return ORIG(p)->pMethods->xFileControl(ORIG(p), op, &sz);
      }
      break;
    }
    case SQLITE_FCNTL_MMAP_SIZE: {
      /* Memory-mapped reads would bypass decryption */
      if( p->isEnc ){
        *(sqlite3_int64*)pArg = 0;
        return SQLITE_OK;
      }
      break;
    }
    case SQLITE_FCNTL_VFSNAME: {
      int rc = ORIG(p)->pMethods->xFileControl(ORIG(p), op, pArg);
      if( rc==SQLITE_OK ){
        *(char**)pArg = sqlite3_mprintf("pqlite/%z", *(char**)pArg);
      }
      return rc;
    }
  }
  return ORIG(p)->pMethods->xFileControl(ORIG(p), op, pArg);
}

static int pqliteSectorSize(sqlite3_file *pFile){
  return ORIG(pFile)->pMethods->xSectorSize(ORIG(pFile));
}
static int pqliteDeviceCharacteristics(sqlite3_file *pFile){
  return ORIG(pFile)->pMethods->xDeviceCharacteristics(ORIG(pFile));
}
static int pqliteShmMap(sqlite3_file *pFile, int iPg, int pgsz, int bExtend,
                        void volatile **pp){
  return ORIG(pFile)->pMethods->xShmMap(ORIG(pFile), iPg, pgsz, bExtend, pp);
}
static int pqliteShmLock(sqlite3_file *pFile, int offset, int n, int flags){
  return ORIG(pFile)->pMethods->xShmLock(ORIG(pFile), offset, n, flags);
}
static void pqliteShmBarrier(sqlite3_file *pFile){
  ORIG(pFile)->pMethods->xShmBarrier(ORIG(pFile));
}
static int pqliteShmUnmap(sqlite3_file *pFile, int deleteFlag){
  return ORIG(pFile)->pMethods->xShmUnmap(ORIG(pFile), deleteFlag);
}
static int pqliteFetch(sqlite3_file *pFile, sqlite3_int64 iOfst, int iAmt,
                       void **pp){
  PqliteFile *p = (PqliteFile*)pFile;
  if( p->isEnc ){ *pp = 0; return SQLITE_OK; }
  return ORIG(p)->pMethods->xFetch(ORIG(p), iOfst, iAmt, pp);
}
static int pqliteUnfetch(sqlite3_file *pFile, sqlite3_int64 iOfst, void *pPage){
  PqliteFile *p = (PqliteFile*)pFile;
  if( p->isEnc ) return SQLITE_OK;
  return ORIG(p)->pMethods->xUnfetch(ORIG(p), iOfst, pPage);
}

#define PQLITE_IO_METHODS(V) {                                            \
  V, pqliteClose, pqliteRead, pqliteWrite, pqliteTruncate, pqliteSync,    \
  pqliteFileSize, pqliteLock, pqliteUnlock, pqliteCheckReservedLock,      \
  pqliteFileControl, pqliteSectorSize, pqliteDeviceCharacteristics,       \
  pqliteShmMap, pqliteShmLock, pqliteShmBarrier, pqliteShmUnmap,          \
  pqliteFetch, pqliteUnfetch                                              \
}
/* One table per underlying iVersion so SQLite never calls a method the
** wrapped file does not implement. */
static const sqlite3_io_methods pqlite_io_methods[3] = {
  PQLITE_IO_METHODS(1), PQLITE_IO_METHODS(2), PQLITE_IO_METHODS(3)
};

/* ---------------------------------------------------------------- */
/* sqlite3_vfs                                                       */
/* ---------------------------------------------------------------- */

static int pqliteOpen(sqlite3_vfs *pVfs, const char *zName,
                      sqlite3_file *pFile, int flags, int *pOutFlags){
  PqliteFile *p = (PqliteFile*)pFile;
  int rc, v;
  (void)pVfs;

  memset(p, 0, sizeof(*p));
  p->pReal = (sqlite3_file*)&p[1];
  p->iLock = PQLITE_LOCK_BYTE;
  rc = pOrigVfs->xOpen(pOrigVfs, zName, p->pReal, flags, pOutFlags);
  if( rc!=SQLITE_OK || p->pReal->pMethods==0 ){
    pFile->pMethods = 0;
    return rc;
  }

  if( flags & SQLITE_OPEN_MAIN_DB ){
    unsigned char aMagic[PQLITE_FILE_MAGIC_LEN];
    p->isMainDb = 1;
    rc = p->pReal->pMethods->xRead(p->pReal, aMagic, sizeof(aMagic), 0);
    if( rc==SQLITE_OK && pqc_codec_is_pqlite(aMagic, sizeof(aMagic)) ){
      p->aHdr = (unsigned char*)sqlite3_malloc(PQLITE_FILE_HDR_SIZE);
      if( p->aHdr==0 ){
        rc = SQLITE_NOMEM;
      }else{
        rc = p->pReal->pMethods->xRead(p->pReal, p->aHdr,
                                       PQLITE_FILE_HDR_SIZE, 0);
        if( rc==SQLITE_IOERR_SHORT_READ ) rc = SQLITE_CORRUPT;
      }
      if( rc!=SQLITE_OK ){
        p->pReal->pMethods->xClose(p->pReal);
        sqlite3_free(p->aHdr);
        pFile->pMethods = 0;
        return rc;
      }
      p->isEnc = 1;
    }
    rc = SQLITE_OK;   /* short read of a new/empty file is fine */
  }

  v = p->pReal->pMethods->iVersion;
  if( v<1 ) v = 1;
  if( v>3 ) v = 3;
  pFile->pMethods = &pqlite_io_methods[v-1];
  return rc;
}

static int pqliteDelete(sqlite3_vfs *pVfs, const char *zName, int syncDir){
  (void)pVfs; return pOrigVfs->xDelete(pOrigVfs, zName, syncDir);
}
static int pqliteAccess(sqlite3_vfs *pVfs, const char *zName, int flags,
                        int *pResOut){
  (void)pVfs; return pOrigVfs->xAccess(pOrigVfs, zName, flags, pResOut);
}
static int pqliteFullPathname(sqlite3_vfs *pVfs, const char *zName, int nOut,
                              char *zOut){
  (void)pVfs; return pOrigVfs->xFullPathname(pOrigVfs, zName, nOut, zOut);
}
static void *pqliteDlOpen(sqlite3_vfs *pVfs, const char *zPath){
  (void)pVfs; return pOrigVfs->xDlOpen(pOrigVfs, zPath);
}
static void pqliteDlError(sqlite3_vfs *pVfs, int nByte, char *zErrMsg){
  (void)pVfs; pOrigVfs->xDlError(pOrigVfs, nByte, zErrMsg);
}
static void (*pqliteDlSym(sqlite3_vfs *pVfs, void *p, const char *zSym))(void){
  (void)pVfs; return pOrigVfs->xDlSym(pOrigVfs, p, zSym);
}
static void pqliteDlClose(sqlite3_vfs *pVfs, void *pHandle){
  (void)pVfs; pOrigVfs->xDlClose(pOrigVfs, pHandle);
}
static int pqliteRandomness(sqlite3_vfs *pVfs, int nByte, char *zBufOut){
  (void)pVfs; return pOrigVfs->xRandomness(pOrigVfs, nByte, zBufOut);
}
static int pqliteSleep(sqlite3_vfs *pVfs, int nMicro){
  (void)pVfs; return pOrigVfs->xSleep(pOrigVfs, nMicro);
}
static int pqliteCurrentTime(sqlite3_vfs *pVfs, double *pTimeOut){
  (void)pVfs; return pOrigVfs->xCurrentTime(pOrigVfs, pTimeOut);
}
static int pqliteGetLastError(sqlite3_vfs *pVfs, int a, char *b){
  (void)pVfs;
  return pOrigVfs->xGetLastError ? pOrigVfs->xGetLastError(pOrigVfs, a, b) : 0;
}
static int pqliteCurrentTimeInt64(sqlite3_vfs *pVfs, sqlite3_int64 *p){
  (void)pVfs; return pOrigVfs->xCurrentTimeInt64(pOrigVfs, p);
}
static int pqliteSetSystemCall(sqlite3_vfs *pVfs, const char *zName,
                               sqlite3_syscall_ptr pCall){
  (void)pVfs; return pOrigVfs->xSetSystemCall(pOrigVfs, zName, pCall);
}
static sqlite3_syscall_ptr pqliteGetSystemCall(sqlite3_vfs *pVfs,
                                               const char *zName){
  (void)pVfs; return pOrigVfs->xGetSystemCall(pOrigVfs, zName);
}
static const char *pqliteNextSystemCall(sqlite3_vfs *pVfs, const char *zName){
  (void)pVfs; return pOrigVfs->xNextSystemCall(pOrigVfs, zName);
}

int pqlite_vfs_register(void){
  sqlite3_vfs *pDefault;

  if( pOrigVfs ){
    /* Already set up: just make sure we are still the default */
    return sqlite3_vfs_register(&pqlite_vfs, 1);
  }
  pDefault = sqlite3_vfs_find(0);
  if( pDefault==0 ) return SQLITE_ERROR;
  if( strcmp(pDefault->zName, PQLITE_VFS_NAME)==0 ) return SQLITE_OK;
  pOrigVfs = pDefault;

  memset(&pqlite_vfs, 0, sizeof(pqlite_vfs));
  pqlite_vfs.iVersion = pDefault->iVersion < 3 ? pDefault->iVersion : 3;
  pqlite_vfs.szOsFile = (int)sizeof(PqliteFile) + pDefault->szOsFile;
  pqlite_vfs.mxPathname = pDefault->mxPathname;
  pqlite_vfs.zName = PQLITE_VFS_NAME;
  pqlite_vfs.xOpen = pqliteOpen;
  pqlite_vfs.xDelete = pqliteDelete;
  pqlite_vfs.xAccess = pqliteAccess;
  pqlite_vfs.xFullPathname = pqliteFullPathname;
  pqlite_vfs.xDlOpen = pDefault->xDlOpen ? pqliteDlOpen : 0;
  pqlite_vfs.xDlError = pDefault->xDlError ? pqliteDlError : 0;
  pqlite_vfs.xDlSym = pDefault->xDlSym ? pqliteDlSym : 0;
  pqlite_vfs.xDlClose = pDefault->xDlClose ? pqliteDlClose : 0;
  pqlite_vfs.xRandomness = pqliteRandomness;
  pqlite_vfs.xSleep = pqliteSleep;
  pqlite_vfs.xCurrentTime = pqliteCurrentTime;
  pqlite_vfs.xGetLastError = pqliteGetLastError;
  if( pqlite_vfs.iVersion>=2 ){
    pqlite_vfs.xCurrentTimeInt64 =
        pDefault->xCurrentTimeInt64 ? pqliteCurrentTimeInt64 : 0;
  }
  if( pqlite_vfs.iVersion>=3 ){
    pqlite_vfs.xSetSystemCall = pDefault->xSetSystemCall ? pqliteSetSystemCall : 0;
    pqlite_vfs.xGetSystemCall = pDefault->xGetSystemCall ? pqliteGetSystemCall : 0;
    pqlite_vfs.xNextSystemCall =
        pDefault->xNextSystemCall ? pqliteNextSystemCall : 0;
  }
  return sqlite3_vfs_register(&pqlite_vfs, 1);
}

#endif /* PQLITE_ENABLE_PQC */

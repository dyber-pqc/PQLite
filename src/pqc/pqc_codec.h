/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** PQLite Encryption Codec
**
** Page-level Transparent Database Encryption (TDE) using a hybrid
** post-quantum + classical key hierarchy:
**
**   Password → PBKDF2-HMAC-SHA-512 → Master Key (32 bytes)
**            → HKDF + ML-KEM KeyGen(d, z) (deterministic) → KEM keypair
**            → ML-KEM encapsulate → KEM Shared Secret + Ciphertext
**   Shared Secret || Master Key → HKDF-SHA-256 → Key-Encryption Key (KEK)
**   KEK → AES-256-GCM wrap → Data-Encryption Key (DEK, random, 32 bytes)
**   DEK → HKDF → Page Key → HKDF(page number) → per-page AES-256-GCM key
**
** Each page write uses a fresh random 96-bit IV, stored with the GCM tag
** in the page's reserved bytes.  The DEK never changes for the life of
** the file, so changing the password only rewraps the DEK in the header.
**
** PQLite is a product of Dyber, Inc.
*/
#ifndef PQLITE_PQC_CODEC_H
#define PQLITE_PQC_CODEC_H

#ifdef PQLITE_ENABLE_PQC

#include "pqc_common.h"
#include "pqc_kem.h"
#include <stdint.h>
#include <stddef.h>

/*
** On-disk file header.
**
** An encrypted PQLite database file starts with a PQLITE_FILE_HDR_SIZE
** byte header; the SQLite database image follows it (the pqlite VFS shim
** in pqc_vfs.c hides the header from the pager).  Layout:
**
**   0    16   magic "PQLite format 1\0"
**   16    4   header format version (big-endian)
**   20    4   flags (big-endian)
**   24   40   reserved (zero)
**   64        key slot 0 (PQLITE_SLOT_SIZE bytes)
**   64+S      key slot 1
**
** Two key slots let the password be changed without ever overwriting the
** only valid copy of the wrapped DEK: a rekey writes the inactive slot
** with a higher sequence number.
**
** Key slot layout (all integers big-endian):
**   0     4   sequence number (0 = empty slot)
**   4     4   KEM algorithm ID
**   8     4   PBKDF2 iterations
**   12   16   PBKDF2 salt
**   28    4   KEM ciphertext length (ct_len)
**   32   ct   ML-KEM ciphertext
**   +0   12   DEK wrap IV
**   +12  32   wrapped DEK (AES-256-GCM ciphertext)
**   +44  16   GCM tag  (AAD = file header bytes 0..63 || slot bytes 0..32+ct)
**
** The GCM tag on the wrapped DEK is the explicit key confirmation: ML-KEM
** decapsulation never reports failure (implicit rejection), so a wrong
** password or tampered header is detected here instead.
*/
#define PQLITE_FILE_MAGIC        "PQLite format 1"   /* 15 chars + NUL */
#define PQLITE_FILE_MAGIC_LEN    16
#define PQLITE_FILE_HDR_SIZE     4096
#define PQLITE_FILE_VERSION      0x00010200
#define PQLITE_FILE_VERSION_OFF  16
#define PQLITE_FILE_FLAGS_OFF    20
#define PQLITE_FILE_AAD_LEN      64
#define PQLITE_SLOT0_OFF         64
#define PQLITE_SLOT_SIZE         2016
#define PQLITE_SLOT_OFF(i)       (PQLITE_SLOT0_OFF + (i)*PQLITE_SLOT_SIZE)

#define PQLITE_SLOT_SEQ_OFF      0
#define PQLITE_SLOT_ALG_OFF      4
#define PQLITE_SLOT_ITER_OFF     8
#define PQLITE_SLOT_SALT_OFF     12
#define PQLITE_SLOT_CTLEN_OFF    28
#define PQLITE_SLOT_CT_OFF       32
#define PQLITE_SLOT_WRAP_LEN     (12 + 32 + 16)

/* Feature flags */
#define PQLITE_FLAG_ENCRYPTED      0x00000001
#define PQLITE_FLAG_HMAC_PAGES     0x00000002
#define PQLITE_FLAG_WAL_SIGNED     0x00000004

/* Default PBKDF2 iterations */
#define PQLITE_DEFAULT_PBKDF2_ITER 256000

/* Length of the KEM key-derivation seed (ML-KEM d || z). */
#define PQLITE_KEM_SEED_LEN        64

/*
** Per-page layout.  Every encrypted page reserves PQLITE_PAGE_RESERVE
** bytes at its end (SQLite header byte 20).  The last PQLITE_PAGE_TRAILER
** bytes hold [12-byte random IV][16-byte GCM tag]; the ciphertext covers
** everything before the trailer.  On page 1 the first 100 bytes (the
** SQLite file header: page size, reserve, change counter, page count)
** stay in plaintext and are authenticated as AAD, so the pager can read
** them before a key is supplied.  The schema and all row data on page 1
** are encrypted.
*/
#define PQLITE_PAGE_RESERVE        32
#define PQLITE_PAGE_TRAILER        28
#define PQLITE_PAGE1_PLAIN         100

/*
** Encryption context — attached to each open database connection.
*/
typedef struct PqcCodec {
  /* State */
  int is_encrypted;              /* Non-zero once keys are established */
  int page_size;                 /* Database page size (e.g., 4096) */

  /* Algorithm / KDF selection for newly written key slots */
  PqcKemAlgorithm kem_alg;
  uint32_t pbkdf2_iter;

  /* Key material (codec struct is in secure memory) */
  uint8_t dek[32];               /* Data-encryption key */
  uint8_t page_key[32];          /* HKDF(DEK) base page encryption key */
  uint8_t hmac_key[32];          /* HKDF(DEK) HMAC key */

  /* On-disk header image and which slot holds the current password */
  uint8_t file_hdr[PQLITE_FILE_HDR_SIZE];
  int active_slot;

  /* Scratch buffers (one page each) */
  uint8_t *scratch;              /* decrypt working copy */
  uint8_t *outbuf;               /* encrypt output (pqc_codec_encrypt_copy) */
} PqcCodec;

/*
** Create a new codec context.
*/
PqcCodec *pqc_codec_new(int page_size, PqcKemAlgorithm kem_alg);

/*
** Set up keys for a NEW encrypted database: random DEK, fresh header with
** slot 0 bound to the password.  Write the header with
** pqc_codec_write_header() before the first page is written.
*/
int pqc_codec_init_new(PqcCodec *codec,
                        const char *password, int pw_len);

/*
** Open an EXISTING encrypted database from its file header.  Tries both
** key slots (newest first).  Returns PQC_DECRYPT_FAIL for a wrong password
** or tampered header, PQC_UNSUPPORTED for an unknown header version.
*/
int pqc_codec_init_existing(PqcCodec *codec,
                              const char *password, int pw_len,
                              const uint8_t *header, int header_len);

/*
** Treat a 32-byte raw key as the password (same key schedule).
*/
int pqc_codec_init_raw_key(PqcCodec *codec,
                             const uint8_t *raw_key, int key_len,
                             const uint8_t *header, int header_len);

/*
** Encrypt page pgno of n bytes from src into a codec-owned buffer, which
** is returned (valid until the next call).  Returns NULL on error, in
** which case nothing must be written.  src is not modified.
*/
const uint8_t *pqc_codec_encrypt_copy(PqcCodec *codec, uint32_t pgno,
                                        const uint8_t *src, int n);

/*
** Encrypt a page in place.  Returns PQC_OK or an error code.
*/
int pqc_codec_encrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n);

/*
** Decrypt a page in place.  An all-zero page (never written / sparse
** region) is returned unchanged.  Returns PQC_DECRYPT_FAIL on tamper.
*/
int pqc_codec_decrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n);

/*
** Copy the current file header image (PQLITE_FILE_HDR_SIZE bytes).
*/
int pqc_codec_write_header(PqcCodec *codec, uint8_t *hdr);

/*
** Change the password: writes a new key slot (sequence + 1) into the
** inactive slot of the header image.  Page keys do not change.  The
** caller must persist the header with pqc_codec_write_header().
*/
int pqc_codec_rekey(PqcCodec *codec,
                      const char *new_password, int new_pw_len);

/*
** Once the header written after pqc_codec_rekey() is durable, clear the
** previous key slot so the old password no longer opens the file, then
** write the header again.
*/
void pqc_codec_rekey_finish(PqcCodec *codec);

/*
** Check whether a buffer starts with the PQLite file magic.
*/
int pqc_codec_is_pqlite(const uint8_t *hdr, int len);

/*
** Free the codec and securely wipe all key material.
*/
void pqc_codec_free(PqcCodec *codec);

/*
** Compute HMAC-SHA-256 for a page (for integrity verification).
*/
int pqc_codec_compute_hmac(PqcCodec *codec, uint32_t pgno,
                             const uint8_t *data, int n,
                             uint8_t *hmac_out);

#endif /* PQLITE_ENABLE_PQC */
#endif /* PQLITE_PQC_CODEC_H */

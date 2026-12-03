/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** Codec unit test: key schedule, file header key slots, page format.
**
** Build:
**   cc -DPQLITE_ENABLE_PQC -Isrc/pqc -o pqc_codec_test \
**      test/pqc/pqc_codec_test.c src/pqc/pqc_codec.c src/pqc/pqc_kem.c \
**      src/pqc/pqc_mem.c src/pqc/pqc_common.c -loqs -lcrypto
**
** PQLite is a product of Dyber, Inc.
*/
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "pqc_codec.h"
#include "pqc_kem.h"

#define PAGE_SIZE 4096
#define PW        "correct horse battery staple"
#define ITER      1000   /* keep the test fast */

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, name) do { \
  if( cond ){ printf("  [PASS] %s\n", name); g_pass++; } \
  else      { printf("  [FAIL] %s\n", name); g_fail++; } \
} while(0)

static PqcCodec *new_codec(void){
  PqcCodec *c = pqc_codec_new(PAGE_SIZE, PQC_KEM_ML_KEM_768);
  if( c ) c->pbkdf2_iter = ITER;
  return c;
}

static int open_with(const uint8_t *hdr, const char *pw){
  PqcCodec *b = new_codec();
  int rc = pqc_codec_init_existing(b, pw, (int)strlen(pw), hdr,
                                   PQLITE_FILE_HDR_SIZE);
  pqc_codec_free(b);
  return rc;
}

int main(void){
  static uint8_t hdr[PQLITE_FILE_HDR_SIZE], t[PQLITE_FILE_HDR_SIZE];
  static uint8_t orig[PAGE_SIZE], ct1[PAGE_SIZE], ct2[PAGE_SIZE], work[PAGE_SIZE];
  static uint8_t page1[PAGE_SIZE];
  const uint8_t *enc;
  PqcCodec *a, *b;
  int rc, i;

  printf("PQLite codec tests\n");
  if( pqc_init() != PQC_OK ){ printf("  [FAIL] pqc_init\n"); return 1; }

  a = new_codec();
  CHECK(a != NULL, "codec allocation");
  if( a == NULL ) return 1;
  rc = pqc_codec_init_new(a, PW, (int)strlen(PW));
  CHECK(rc == PQC_OK, "init_new succeeds");
  rc = pqc_codec_write_header(a, hdr);
  CHECK(rc == PQC_OK && pqc_codec_is_pqlite(hdr, sizeof(hdr)),
        "header carries PQLite magic");

  /* ---- page format ---- */
  for(i = 0; i < PAGE_SIZE; i++) orig[i] = (uint8_t)(i * 7 + 3);
  memset(orig + PAGE_SIZE - PQLITE_PAGE_RESERVE, 0, PQLITE_PAGE_RESERVE);
  enc = pqc_codec_encrypt_copy(a, 2, orig, PAGE_SIZE);
  CHECK(enc != NULL, "encrypt page 2");
  memcpy(ct1, enc, PAGE_SIZE);
  enc = pqc_codec_encrypt_copy(a, 2, orig, PAGE_SIZE);
  memcpy(ct2, enc, PAGE_SIZE);
  CHECK(memcmp(ct1, ct2, PAGE_SIZE - 16) != 0 &&
        memcmp(ct1 + PAGE_SIZE - PQLITE_PAGE_TRAILER,
               ct2 + PAGE_SIZE - PQLITE_PAGE_TRAILER, 12) != 0,
        "rewriting the same page uses a fresh IV (no nonce reuse)");
  CHECK(memcmp(ct1, orig, PAGE_SIZE - PQLITE_PAGE_TRAILER) != 0,
        "page body is not plaintext");

  /* Re-open from the header: same data key, page written earlier decrypts */
  b = new_codec();
  rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), hdr, sizeof(hdr));
  CHECK(rc == PQC_OK, "init_existing with correct password");
  CHECK(rc == PQC_OK && memcmp(a->page_key, b->page_key, 32) == 0,
        "re-opened page key matches original");
  memcpy(work, ct1, PAGE_SIZE);
  rc = pqc_codec_decrypt_page(b, 2, work, PAGE_SIZE);
  CHECK(rc == PQC_OK && memcmp(work, orig, PAGE_SIZE) == 0,
        "page written in session 1 decrypts in session 2 (all bytes intact)");

  memcpy(work, ct1, PAGE_SIZE);
  work[1234] ^= 0x01;
  CHECK(pqc_codec_decrypt_page(b, 2, work, PAGE_SIZE) == PQC_DECRYPT_FAIL,
        "tampered page body rejected");
  memcpy(work, ct1, PAGE_SIZE);
  CHECK(pqc_codec_decrypt_page(b, 3, work, PAGE_SIZE) == PQC_DECRYPT_FAIL,
        "page moved to another page number rejected");
  memset(work, 0, PAGE_SIZE);
  CHECK(pqc_codec_decrypt_page(b, 5, work, PAGE_SIZE) == PQC_OK,
        "all-zero (never written) page passes through");

  /* Page 1: SQLite header stays readable, is authenticated */
  memcpy(page1, orig, PAGE_SIZE);
  memcpy(page1, "SQLite format 3", 16);
  page1[20] = 10;   /* reserve too small for IV + tag */
  CHECK(pqc_codec_encrypt_copy(a, 1, page1, PAGE_SIZE) == NULL,
        "page 1 with too few reserved bytes is refused");
  page1[20] = PQLITE_PAGE_RESERVE;
  enc = pqc_codec_encrypt_copy(a, 1, page1, PAGE_SIZE);
  CHECK(enc != NULL && memcmp(enc, page1, PQLITE_PAGE1_PLAIN) == 0 &&
        memcmp(enc + 100, page1 + 100, 64) != 0,
        "page 1 header plaintext, schema area encrypted");
  memcpy(work, enc, PAGE_SIZE);
  CHECK(pqc_codec_decrypt_page(b, 1, work, PAGE_SIZE) == PQC_OK &&
        memcmp(work, page1, PAGE_SIZE) == 0, "page 1 round-trips");
  memcpy(work, enc, PAGE_SIZE);
  work[28] ^= 0x01;   /* page count field */
  CHECK(pqc_codec_decrypt_page(b, 1, work, PAGE_SIZE) == PQC_DECRYPT_FAIL,
        "tampered plaintext page-1 header rejected");
  pqc_codec_free(b);

  /* ---- header / key slots ---- */
  CHECK(open_with(hdr, "wrong password") == PQC_DECRYPT_FAIL,
        "wrong password rejected");
  b = new_codec();
  pqc_codec_init_existing(b, "wrong password", 14, hdr, sizeof(hdr));
  CHECK(b->is_encrypted == 0, "codec not usable after failure");
  pqc_codec_free(b);

  memcpy(t, hdr, sizeof(t));
  t[PQLITE_SLOT_OFF(0) + PQLITE_SLOT_CT_OFF + 17] ^= 0x01;
  CHECK(open_with(t, PW) == PQC_DECRYPT_FAIL,
        "tampered KEM ciphertext rejected (implicit rejection caught)");
  memcpy(t, hdr, sizeof(t));
  t[PQLITE_FILE_FLAGS_OFF + 3] ^= 0x02;
  CHECK(open_with(t, PW) == PQC_DECRYPT_FAIL, "tampered header flags rejected");
  memcpy(t, hdr, sizeof(t));
  t[PQLITE_FILE_VERSION_OFF + 2] = 0x01;
  CHECK(open_with(t, PW) == PQC_UNSUPPORTED, "unknown header version refused");
  b = new_codec();
  rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), hdr, 1000);
  CHECK(rc == PQC_ERROR, "truncated header rejected");
  pqc_codec_free(b);

  /* ---- rekey ---- */
  rc = pqc_codec_rekey(a, "new password", 12);
  CHECK(rc == PQC_OK, "rekey succeeds");
  pqc_codec_write_header(a, hdr);
  CHECK(open_with(hdr, "new password") == PQC_OK, "new password opens");
  CHECK(open_with(hdr, PW) == PQC_OK,
        "old slot still valid until rekey_finish (crash safety)");
  pqc_codec_rekey_finish(a);
  pqc_codec_write_header(a, hdr);
  CHECK(open_with(hdr, PW) == PQC_DECRYPT_FAIL, "old password rejected after finish");
  b = new_codec();
  rc = pqc_codec_init_existing(b, "new password", 12, hdr, sizeof(hdr));
  memcpy(work, ct1, PAGE_SIZE);
  CHECK(rc == PQC_OK && pqc_codec_decrypt_page(b, 2, work, PAGE_SIZE) == PQC_OK &&
        memcmp(work, orig, PAGE_SIZE) == 0,
        "pages written before rekey still decrypt (data key unchanged)");
  pqc_codec_free(b);

  /* Deterministic keygen: same seed → same keypair */
  {
    PqcKemKeypair k1, k2;
    uint8_t seed[64];
    memset(seed, 0x42, sizeof(seed));
    rc  = pqc_kem_keygen_derand(PQC_KEM_ML_KEM_768, seed, 64, &k1);
    rc |= pqc_kem_keygen_derand(PQC_KEM_ML_KEM_768, seed, 64, &k2);
    CHECK(rc == PQC_OK && k1.sk_len == k2.sk_len &&
          memcmp(k1.secret_key, k2.secret_key, k1.sk_len) == 0,
          "keygen_derand is deterministic");
    pqc_kem_keypair_free(&k1);
    pqc_kem_keypair_free(&k2);
    rc = pqc_kem_keygen_derand(PQC_KEM_ML_KEM_768, seed, 32, &k1);
    CHECK(rc == PQC_ERROR, "keygen_derand rejects wrong seed length");
  }

  pqc_codec_free(a);
  pqc_cleanup();
  printf("\n%d passed, %d failed\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}

/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** Codec key-schedule regression test.
**
** Verifies that the ML-KEM keypair used by the page codec is bound to the
** password (so an existing database can be re-opened), and that a wrong
** password or tampered header is rejected explicitly instead of being
** masked by ML-KEM implicit rejection.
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

int main(void){
  static uint8_t header[PAGE_SIZE];
  static uint8_t page[PAGE_SIZE], orig[PAGE_SIZE], work[PAGE_SIZE];
  PqcCodec *a, *b;
  int rc, i;

  printf("PQLite codec key-schedule tests\n");
  if( pqc_init() != PQC_OK ){
    printf("  [FAIL] pqc_init\n");
    return 1;
  }

  /* Create a "new database" and encrypt a page */
  a = new_codec();
  CHECK(a != NULL, "codec allocation");
  if( a == NULL ) return 1;
  rc = pqc_codec_init_new(a, PW, (int)strlen(PW));
  CHECK(rc == PQC_OK, "init_new succeeds");

  for(i = 0; i < PAGE_SIZE; i++) orig[i] = (uint8_t)(i * 7 + 3);
  memcpy(page, orig, PAGE_SIZE);
  rc = pqc_codec_encrypt_page(a, 2, page, PAGE_SIZE);
  CHECK(rc == PQC_OK, "encrypt page");

  memset(header, 0, sizeof(header));
  rc = pqc_codec_write_header(a, header);
  CHECK(rc == PQC_OK, "write header");

  /* Re-open with the right password: must recover identical keys */
  b = new_codec();
  rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), header, PAGE_SIZE);
  CHECK(rc == PQC_OK, "init_existing with correct password");
  CHECK(rc == PQC_OK && memcmp(a->page_key, b->page_key, 32) == 0,
        "re-opened page key matches original");
  memcpy(work, page, PAGE_SIZE);
  rc = pqc_codec_decrypt_page(b, 2, work, PAGE_SIZE);
  CHECK(rc == PQC_OK && memcmp(work, orig, PAGE_SIZE - 16) == 0,
        "page written in session 1 decrypts in session 2");
  pqc_codec_free(b);

  /* Wrong password: must fail explicitly and leave no key material */
  b = new_codec();
  rc = pqc_codec_init_existing(b, "wrong password", 14, header, PAGE_SIZE);
  CHECK(rc == PQC_DECRYPT_FAIL, "wrong password rejected");
  CHECK(b->is_encrypted == 0, "codec not marked usable after failure");
  pqc_codec_free(b);

  /* Tampered KEM ciphertext: decaps "succeeds" (implicit rejection),
  ** so the key-check value must catch it. */
  {
    uint8_t tampered[PAGE_SIZE];
    memcpy(tampered, header, PAGE_SIZE);
    tampered[PQLITE_HDR_OFFSET + PQLITE_HDR_CT_OFF + 17] ^= 0x01;
    b = new_codec();
    rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), tampered, PAGE_SIZE);
    CHECK(rc == PQC_DECRYPT_FAIL, "tampered KEM ciphertext rejected");
    pqc_codec_free(b);
  }

  /* Tampered key-check value */
  {
    uint8_t tampered[PAGE_SIZE];
    memcpy(tampered, header, PAGE_SIZE);
    tampered[PQLITE_HDR_OFFSET + PQLITE_HDR_CT_OFF + a->kem_ct_len] ^= 0x80;
    b = new_codec();
    rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), tampered, PAGE_SIZE);
    CHECK(rc == PQC_DECRYPT_FAIL, "tampered key-check value rejected");
    pqc_codec_free(b);
  }

  /* Truncated header must not be read out of bounds */
  b = new_codec();
  rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), header,
                               PQLITE_HDR_OFFSET + PQLITE_HDR_CT_OFF + 100);
  CHECK(rc == PQC_ERROR, "truncated header rejected");
  pqc_codec_free(b);

  /* Legacy 1.0.0 header (unrecoverable KEM key) is refused */
  {
    uint8_t legacy[PAGE_SIZE];
    memcpy(legacy, header, PAGE_SIZE);
    legacy[PQLITE_HDR_OFFSET + PQLITE_HDR_VERSION_OFF + 2] = 0x00;
    b = new_codec();
    rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), legacy, PAGE_SIZE);
    CHECK(rc == PQC_UNSUPPORTED, "legacy 1.0.0 header refused");
    pqc_codec_free(b);
  }

  /* Rekey: new password opens, old password does not */
  rc = pqc_codec_rekey(a, "new password", 12);
  CHECK(rc == PQC_OK, "rekey succeeds");
  memset(header, 0, sizeof(header));
  pqc_codec_write_header(a, header);
  b = new_codec();
  rc = pqc_codec_init_existing(b, "new password", 12, header, PAGE_SIZE);
  CHECK(rc == PQC_OK && memcmp(a->page_key, b->page_key, 32) == 0,
        "new password opens after rekey");
  pqc_codec_free(b);
  b = new_codec();
  rc = pqc_codec_init_existing(b, PW, (int)strlen(PW), header, PAGE_SIZE);
  CHECK(rc == PQC_DECRYPT_FAIL, "old password rejected after rekey");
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

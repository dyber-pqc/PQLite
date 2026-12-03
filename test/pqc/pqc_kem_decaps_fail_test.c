/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** Regression test for the pqc_kem_decapsulate() failure path.
**
** ML-KEM decapsulation in liboqs does not fail for well-formed inputs, so
** this test interposes OQS_KEM_decaps() to force an error and checks that
** the error path wipes the shared-secret buffer without touching the
** already-freed OQS_KEM object.  Run under AddressSanitizer: before the
** fix, the cleanup read kem->length_shared_secret after OQS_KEM_free()
** (heap-use-after-free).
**
** Linux / glibc only (symbol interposition via dlsym(RTLD_NEXT)).
**
** Build:
**   cc -DPQLITE_ENABLE_PQC -fsanitize=address -Isrc/pqc \
**      -o pqc_kem_decaps_fail_test test/pqc/pqc_kem_decaps_fail_test.c \
**      src/pqc/pqc_kem.c src/pqc/pqc_mem.c src/pqc/pqc_common.c \
**      -loqs -lcrypto -ldl
**
** PQLite is a product of Dyber, Inc.
*/
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <oqs/oqs.h>
#include "pqc_kem.h"

static int g_force_fail = 0;

/* Interposes liboqs' OQS_KEM_decaps for calls made from pqc_kem.c */
OQS_STATUS OQS_KEM_decaps(const OQS_KEM *kem, uint8_t *shared_secret,
                          const uint8_t *ciphertext, const uint8_t *secret_key){
  typedef OQS_STATUS (*decaps_fn)(const OQS_KEM*, uint8_t*,
                                  const uint8_t*, const uint8_t*);
  if( g_force_fail ){
    /* Leave something secret-looking behind, then report failure */
    memset(shared_secret, 0xA5, kem->length_shared_secret);
    return OQS_ERROR;
  }
  return ((decaps_fn)dlsym(RTLD_NEXT, "OQS_KEM_decaps"))(
      kem, shared_secret, ciphertext, secret_key);
}

int main(void){
  PqcKemKeypair kp;
  uint8_t ct[2048], ss[32], ss2[32];
  size_t ct_len = 0, ss_len = 0;
  int rc, i, fails = 0;

  if( pqc_init() != PQC_OK ){ printf("[FAIL] pqc_init\n"); return 1; }
  if( pqc_kem_keygen(PQC_KEM_ML_KEM_768, &kp) != PQC_OK ||
      pqc_kem_encapsulate(&kp, ct, &ct_len, ss, &ss_len) != PQC_OK ){
    printf("[FAIL] setup\n");
    return 1;
  }

  rc = pqc_kem_decapsulate(&kp, ct, ct_len, ss2, &ss_len);
  if( rc == PQC_OK && memcmp(ss, ss2, 32) == 0 ){
    printf("  [PASS] normal decapsulation recovers the secret\n");
  }else{ printf("  [FAIL] normal decapsulation\n"); fails++; }

  g_force_fail = 1;
  rc = pqc_kem_decapsulate(&kp, ct, ct_len, ss2, &ss_len);
  g_force_fail = 0;
  for(i = 0; i < 32 && ss2[i] == 0; i++){}
  if( rc == PQC_DECRYPT_FAIL && i == 32 ){
    printf("  [PASS] failed decapsulation returns error and wipes secret\n");
  }else{ printf("  [FAIL] failure path (rc=%d)\n", rc); fails++; }

  pqc_kem_keypair_free(&kp);
  pqc_cleanup();
  printf("\n%s\n", fails ? "FAILED" : "all passed");
  return fails ? 1 : 0;
}

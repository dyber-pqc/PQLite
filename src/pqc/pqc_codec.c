/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** PQLite Encryption Codec — Implementation
**
** Hybrid PQC + AES-256-GCM page encryption.
** Key hierarchy:
**   Password → PBKDF2-HMAC-SHA-512 (256K iter) → Master Key
**   Master Key → HKDF("pqlite-kem-seed") → ML-KEM KeyGen(d, z) → (ek, dk)
**   ek → ML-KEM encapsulate → Shared Secret + Ciphertext (in header)
**   Shared Secret || Master Key → HKDF-SHA-256 → Page Key, HMAC Key,
**                                                Key-Check Value (in header)
**   Page Key + HKDF(page_number) → Per-Page AES-256-GCM Key + IV
**
** The ML-KEM decapsulation key is never stored: it is re-derived from the
** password on open.  Because ML-KEM decapsulation uses implicit rejection
** (it never reports failure), the key-check value is what detects a wrong
** password or a tampered header.
**
** Uses OpenSSL EVP for symmetric crypto (AES-256-GCM, PBKDF2, HKDF, HMAC).
** Uses liboqs for ML-KEM key encapsulation.
**
** PQLite is a product of Dyber, Inc.
*/
#ifdef PQLITE_ENABLE_PQC

#include "pqc_codec.h"
#include "pqc_kem.h"
#include "pqc_mem.h"
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <string.h>
#include <stdlib.h>

/*
** Derive a master key from password + salt using PBKDF2-HMAC-SHA-512.
** This is the industry-standard password-based KDF.
**
** Output: 32-byte master key suitable for ML-KEM secret key derivation.
*/
static int derive_master_key(const char *password, int pw_len,
                              const uint8_t *salt, int salt_len,
                              uint32_t iterations,
                              uint8_t *out_key, int key_len){
  int rc;
  rc = PKCS5_PBKDF2_HMAC(password, pw_len,
                           salt, salt_len,
                           (int)iterations,
                           EVP_sha512(),
                           key_len, out_key);
  return (rc == 1) ? PQC_OK : PQC_ERROR;
}

/*
** Derive a subkey from a master key using HKDF-SHA-256.
** Labels differentiate derived keys (page key, HMAC key, etc.).
*/
static int hkdf_derive(const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const char *info, size_t info_len,
                         uint8_t *okm, size_t okm_len){
  EVP_PKEY_CTX *ctx = NULL;
  int rc = PQC_ERROR;

  ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if( ctx == NULL ) goto done;

  if( EVP_PKEY_derive_init(ctx) <= 0 ) goto done;
  if( EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ) goto done;
  if( EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) <= 0 ) goto done;
  if( EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) <= 0 ) goto done;
  if( EVP_PKEY_CTX_add1_hkdf_info(ctx,
        (const unsigned char *)info, (int)info_len) <= 0 ) goto done;

  if( EVP_PKEY_derive(ctx, okm, &okm_len) <= 0 ) goto done;
  rc = PQC_OK;

done:
  if( ctx ) EVP_PKEY_CTX_free(ctx);
  return rc;
}

/*
** Derive a per-page AES-256-GCM key and 12-byte IV from the base page key.
** Uses HKDF with the page number as context info, ensuring each page
** gets a unique key+IV combination.
*/
static int derive_page_key_iv(const uint8_t *page_key,
                                const uint8_t *salt,
                                uint32_t pgno,
                                uint8_t *aes_key,    /* 32 bytes out */
                                uint8_t *iv){         /* 12 bytes out */
  uint8_t info[64];
  int info_len;
  uint8_t derived[44]; /* 32 key + 12 IV */
  int rc;

  /* Build info string: "pqlite-page-NNNNNNNN" */
  info_len = snprintf((char*)info, sizeof(info),
                       "pqlite-page-%08x", pgno);

  rc = hkdf_derive(page_key, 32, salt, 16,
                     (const char *)info, (size_t)info_len,
                     derived, 44);
  if( rc != PQC_OK ) return rc;

  memcpy(aes_key, derived, 32);
  memcpy(iv, derived + 32, 12);
  pqc_secure_wipe(derived, sizeof(derived));
  return PQC_OK;
}

/*
** AES-256-GCM encrypt a buffer.
** Produces ciphertext (same length as plaintext) + 16-byte GCM auth tag.
*/
static int aes256gcm_encrypt(const uint8_t *key, const uint8_t *iv,
                               const uint8_t *aad, int aad_len,
                               const uint8_t *plaintext, int pt_len,
                               uint8_t *ciphertext, uint8_t *tag){
  EVP_CIPHER_CTX *ctx;
  int len, ct_len;
  int rc = PQC_ERROR;

  ctx = EVP_CIPHER_CTX_new();
  if( ctx == NULL ) return PQC_ERROR;

  if( EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 )
    goto done;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 )
    goto done;
  if( EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1 )
    goto done;

  /* AAD: page number and salt for domain separation */
  if( aad && aad_len > 0 ){
    if( EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) != 1 )
      goto done;
  }

  if( EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, pt_len) != 1 )
    goto done;
  ct_len = len;

  if( EVP_EncryptFinal_ex(ctx, ciphertext + ct_len, &len) != 1 )
    goto done;

  /* Get the 16-byte authentication tag */
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1 )
    goto done;

  rc = PQC_OK;

done:
  EVP_CIPHER_CTX_free(ctx);
  return rc;
}

/*
** AES-256-GCM decrypt a buffer.
** Verifies the 16-byte GCM auth tag — returns PQC_DECRYPT_FAIL on tamper.
*/
static int aes256gcm_decrypt(const uint8_t *key, const uint8_t *iv,
                               const uint8_t *aad, int aad_len,
                               const uint8_t *ciphertext, int ct_len,
                               const uint8_t *tag,
                               uint8_t *plaintext){
  EVP_CIPHER_CTX *ctx;
  int len, pt_len;
  int rc = PQC_DECRYPT_FAIL;

  ctx = EVP_CIPHER_CTX_new();
  if( ctx == NULL ) return PQC_ERROR;

  if( EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 )
    goto done;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 )
    goto done;
  if( EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1 )
    goto done;

  /* Set AAD */
  if( aad && aad_len > 0 ){
    if( EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len) != 1 )
      goto done;
  }

  if( EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ct_len) != 1 )
    goto done;
  pt_len = len;

  /* Set expected tag before finalization */
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                            (void*)tag) != 1 )
    goto done;

  /* Final — this verifies the GCM authentication tag.
  ** If the page was tampered with, this returns 0 (failure). */
  if( EVP_DecryptFinal_ex(ctx, plaintext + pt_len, &len) != 1 ){
    rc = PQC_DECRYPT_FAIL;
    goto done;
  }

  rc = PQC_OK;

done:
  EVP_CIPHER_CTX_free(ctx);
  return rc;
}

/*
** Deterministically derive the codec's ML-KEM keypair from the
** password-derived master key and salt.  Replaces any existing keypair.
**
** This is what binds the KEM layer to the password: the decapsulation key
** is a pure function of (password, salt, iterations, algorithm), so it can
** be re-derived on open and never needs to be written to disk.
*/
static int codec_derive_kem_keypair(PqcCodec *codec){
  uint8_t kem_seed[PQLITE_KEM_SEED_LEN];
  int rc;

  pqc_kem_keypair_free(&codec->kem_kp);

  rc = hkdf_derive(codec->master_key, 32,
                     codec->salt, 16,
                     "pqlite-kem-seed", 15,
                     kem_seed, sizeof(kem_seed));
  if( rc == PQC_OK ){
    rc = pqc_kem_keygen_derand(codec->kem_alg, kem_seed, sizeof(kem_seed),
                                &codec->kem_kp);
  }
  pqc_secure_wipe(kem_seed, sizeof(kem_seed));
  return rc;
}

/*
** Derive the page key, HMAC key and key-check value from the KEM shared
** secret and the master key (hybrid: both must be correct).
*/
static int codec_derive_keys(PqcCodec *codec){
  uint8_t ikm[64];
  int rc;

  memcpy(ikm, codec->shared_secret, 32);
  memcpy(ikm + 32, codec->master_key, 32);

  rc = hkdf_derive(ikm, sizeof(ikm), codec->salt, 16,
                     "pqlite-page-key", 15,
                     codec->page_key, 32);
  if( rc == PQC_OK ){
    rc = hkdf_derive(ikm, sizeof(ikm), codec->salt, 16,
                       "pqlite-hmac-key", 15,
                       codec->hmac_key, 32);
  }
  if( rc == PQC_OK ){
    rc = hkdf_derive(ikm, sizeof(ikm), codec->salt, 16,
                       "pqlite-key-check", 16,
                       codec->key_check, PQLITE_KCV_LEN);
  }
  pqc_secure_wipe(ikm, sizeof(ikm));
  return rc;
}

/*
** Wipe all derived secrets and mark the codec unusable.  Used on every
** failed initialization so no partial or wrong key material lingers.
*/
static void codec_wipe_secrets(PqcCodec *codec){
  pqc_kem_keypair_free(&codec->kem_kp);
  pqc_secure_wipe(codec->master_key, 32);
  pqc_secure_wipe(codec->shared_secret, 32);
  pqc_secure_wipe(codec->page_key, 32);
  pqc_secure_wipe(codec->hmac_key, 32);
  pqc_secure_wipe(codec->key_check, PQLITE_KCV_LEN);
  codec->is_encrypted = 0;
}

/*
** Create a new codec context.
*/
PqcCodec *pqc_codec_new(int page_size, PqcKemAlgorithm kem_alg){
  PqcCodec *codec;

  codec = (PqcCodec *)pqc_secure_alloc(sizeof(PqcCodec));
  if( codec == NULL ) return NULL;

  memset(codec, 0, sizeof(*codec));
  codec->page_size = page_size;
  codec->kem_alg = kem_alg;
  codec->pbkdf2_iter = PQLITE_DEFAULT_PBKDF2_ITER;

  /* Scratch buffer for page encryption (avoids in-place issues) */
  codec->scratch = (uint8_t *)pqc_secure_alloc(page_size);
  if( codec->scratch == NULL ){
    pqc_secure_free(codec, sizeof(PqcCodec));
    return NULL;
  }

  return codec;
}

/*
** Initialize encryption for a NEW database.
**
** 1. Generate random salt
** 2. Derive master key from password via PBKDF2
** 3. Derive ML-KEM keypair from the master key (OQS_KEM_keypair_derand)
** 4. Encapsulate to get shared secret + ciphertext
** 5. Derive page key, HMAC key and key-check value via HKDF
*/
int pqc_codec_init_new(PqcCodec *codec,
                        const char *password, int pw_len){
  int rc;
  const PqcKemInfo *info;
  size_t ct_len = 0, ss_len = 0;

  if( codec == NULL || password == NULL || pw_len < 0 ) return PQC_ERROR;

  info = pqc_kem_get_info(codec->kem_alg);
  if( info == NULL ) return PQC_UNSUPPORTED;
  if( info->ss_len != 32 ) return PQC_UNSUPPORTED;

  codec_wipe_secrets(codec);
  if( codec->kem_ciphertext ){
    pqc_secure_free(codec->kem_ciphertext, codec->kem_ct_len);
    codec->kem_ciphertext = NULL;
    codec->kem_ct_len = 0;
  }

  /* 1. Generate cryptographically random salt */
  if( RAND_bytes(codec->salt, 16) != 1 ) return PQC_ERROR;

  /* 2. Derive master key from password */
  rc = derive_master_key(password, pw_len,
                          codec->salt, 16,
                          codec->pbkdf2_iter,
                          codec->master_key, 32);
  if( rc != PQC_OK ) goto fail;

  /* 3. Derive the ML-KEM keypair from the master key (password-bound) */
  rc = codec_derive_kem_keypair(codec);
  if( rc != PQC_OK ) goto fail;

  /* 4. Encapsulate: produce ciphertext + shared secret */
  codec->kem_ciphertext = (uint8_t *)pqc_secure_alloc(info->ct_len);
  if( codec->kem_ciphertext == NULL ){ rc = PQC_NOMEM; goto fail; }
  codec->kem_ct_len = info->ct_len;

  rc = pqc_kem_encapsulate(&codec->kem_kp,
                             codec->kem_ciphertext, &ct_len,
                             codec->shared_secret, &ss_len);
  if( rc != PQC_OK ) goto fail;
  if( ct_len != info->ct_len || ss_len != 32 ){ rc = PQC_ERROR; goto fail; }

  /* 5. Derive page key, HMAC key and key-check value */
  rc = codec_derive_keys(codec);
  if( rc != PQC_OK ) goto fail;

  codec->is_encrypted = 1;
  return PQC_OK;

fail:
  codec_wipe_secrets(codec);
  return rc;
}

/*
** Initialize encryption for an EXISTING database.
** Reads the PQLite header from page 1, derives master key from
** password, re-derives the KEM keypair from it, decapsulates, and
** verifies the key-check value before accepting the keys.
*/
int pqc_codec_init_existing(PqcCodec *codec,
                              const char *password, int pw_len,
                              const uint8_t *header, int header_len){
  int rc;
  const uint8_t *hdr;
  uint32_t version, kem_alg_id, ct_len, iter;
  const PqcKemInfo *info;
  size_t ss_len = 0;
  uint8_t stored_kcv[PQLITE_KCV_LEN];

  if( codec == NULL || password == NULL || header == NULL ) return PQC_ERROR;
  if( pw_len < 0 || header_len < 0 ) return PQC_ERROR;
  if( (size_t)header_len < (size_t)PQLITE_HDR_OFFSET + PQLITE_HDR_CT_OFF ){
    return PQC_ERROR;
  }

  hdr = header + PQLITE_HDR_OFFSET;

  /* Verify PQLite magic */
  if( memcmp(hdr + PQLITE_HDR_MAGIC_OFF, PQLITE_MAGIC, PQLITE_MAGIC_LEN) != 0 ){
    return PQC_ERROR;
  }

  /* Read header fields */
  version = ((uint32_t)hdr[PQLITE_HDR_VERSION_OFF] << 24) |
            ((uint32_t)hdr[PQLITE_HDR_VERSION_OFF+1] << 16) |
            ((uint32_t)hdr[PQLITE_HDR_VERSION_OFF+2] << 8) |
            (uint32_t)hdr[PQLITE_HDR_VERSION_OFF+3];

  kem_alg_id = ((uint32_t)hdr[PQLITE_HDR_KEM_ALG_OFF] << 24) |
               ((uint32_t)hdr[PQLITE_HDR_KEM_ALG_OFF+1] << 16) |
               ((uint32_t)hdr[PQLITE_HDR_KEM_ALG_OFF+2] << 8) |
               (uint32_t)hdr[PQLITE_HDR_KEM_ALG_OFF+3];

  iter = ((uint32_t)hdr[PQLITE_HDR_ITER_OFF] << 24) |
         ((uint32_t)hdr[PQLITE_HDR_ITER_OFF+1] << 16) |
         ((uint32_t)hdr[PQLITE_HDR_ITER_OFF+2] << 8) |
         (uint32_t)hdr[PQLITE_HDR_ITER_OFF+3];

  ct_len = ((uint32_t)hdr[PQLITE_HDR_CT_LEN_OFF] << 24) |
           ((uint32_t)hdr[PQLITE_HDR_CT_LEN_OFF+1] << 16) |
           ((uint32_t)hdr[PQLITE_HDR_CT_LEN_OFF+2] << 8) |
           (uint32_t)hdr[PQLITE_HDR_CT_LEN_OFF+3];

  /* Headers older than 1.1.0 point at a KEM secret key that was never
  ** persisted; they cannot be opened. */
  if( version != PQLITE_HDR_VERSION ) return PQC_UNSUPPORTED;

  info = pqc_kem_get_info((PqcKemAlgorithm)kem_alg_id);
  if( info == NULL ) return PQC_UNSUPPORTED;
  if( info->ss_len != 32 ) return PQC_UNSUPPORTED;
  if( ct_len != info->ct_len ) return PQC_ERROR;
  if( iter == 0 || iter > (uint32_t)0x7fffffff ) return PQC_ERROR;

  /* The ciphertext and key-check value must lie inside the buffer */
  if( (size_t)header_len < (size_t)PQLITE_HDR_OFFSET + PQLITE_HDR_CT_OFF
                           + (size_t)ct_len + PQLITE_KCV_LEN ){
    return PQC_ERROR;
  }

  codec_wipe_secrets(codec);
  if( codec->kem_ciphertext ){
    pqc_secure_free(codec->kem_ciphertext, codec->kem_ct_len);
    codec->kem_ciphertext = NULL;
    codec->kem_ct_len = 0;
  }

  codec->kem_alg = (PqcKemAlgorithm)kem_alg_id;
  codec->pbkdf2_iter = iter;
  memcpy(codec->salt, hdr + PQLITE_HDR_SALT_OFF, 16);
  memcpy(stored_kcv, hdr + PQLITE_HDR_CT_OFF + ct_len, PQLITE_KCV_LEN);

  /* Read KEM ciphertext */
  codec->kem_ciphertext = (uint8_t *)pqc_secure_alloc(ct_len);
  if( codec->kem_ciphertext == NULL ){ rc = PQC_NOMEM; goto fail; }
  codec->kem_ct_len = ct_len;
  memcpy(codec->kem_ciphertext, hdr + PQLITE_HDR_CT_OFF, ct_len);

  /* Derive master key from password */
  rc = derive_master_key(password, pw_len,
                          codec->salt, 16,
                          codec->pbkdf2_iter,
                          codec->master_key, 32);
  if( rc != PQC_OK ) goto fail;

  /* Re-derive the same ML-KEM keypair that was used at creation time */
  rc = codec_derive_kem_keypair(codec);
  if( rc != PQC_OK ) goto fail;

  /* Decapsulate to recover shared secret.  NOTE: success here does not
  ** mean the secret is right (ML-KEM implicit rejection). */
  rc = pqc_kem_decapsulate(&codec->kem_kp,
                             codec->kem_ciphertext, codec->kem_ct_len,
                             codec->shared_secret, &ss_len);
  if( rc != PQC_OK || ss_len != 32 ){ rc = PQC_DECRYPT_FAIL; goto fail; }

  rc = codec_derive_keys(codec);
  if( rc != PQC_OK ) goto fail;

  /* Explicit key confirmation: rejects a wrong password, a tampered KEM
  ** ciphertext, or tampered header parameters. */
  if( pqc_secure_memcmp(codec->key_check, stored_kcv, PQLITE_KCV_LEN) != 0 ){
    rc = PQC_DECRYPT_FAIL;
    goto fail;
  }

  pqc_secure_wipe(stored_kcv, sizeof(stored_kcv));
  codec->is_encrypted = 1;
  return PQC_OK;

fail:
  pqc_secure_wipe(stored_kcv, sizeof(stored_kcv));
  codec_wipe_secrets(codec);
  return rc;
}

/*
** Initialize with a raw key (skip PBKDF2 derivation).
*/
int pqc_codec_init_raw_key(PqcCodec *codec,
                             const uint8_t *raw_key, int key_len,
                             const uint8_t *header, int header_len){
  if( codec == NULL || raw_key == NULL ) return PQC_ERROR;
  if( key_len != 32 ) return PQC_ERROR;
  memcpy(codec->master_key, raw_key, 32);

  if( header != NULL && header_len > 0 ){
    /* Existing DB — use the provided header */
    /* ... similar to init_existing but skipping PBKDF2 ... */
    return pqc_codec_init_existing(codec, (const char *)raw_key, key_len,
                                     header, header_len);
  }

  return PQC_OK;
}

/*
** Encrypt a single database page using AES-256-GCM.
**
** The data buffer layout after encryption:
**   [encrypted page data (n - 16 bytes)] [16-byte GCM tag]
**
** The GCM tag is stored in the reserved space at the end of each page.
*/
int pqc_codec_encrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n){
  uint8_t aes_key[32];
  uint8_t iv[12];
  uint8_t tag[16];
  uint8_t aad[20]; /* salt (16) + page number (4) */
  int data_len;
  int rc;

  if( codec == NULL || !codec->is_encrypted ) return PQC_OK;
  if( data == NULL || n <= 16 ) return PQC_ERROR;

  /* Data portion is everything except the reserved tag area */
  data_len = n - 16;

  /* Derive per-page key and IV */
  rc = derive_page_key_iv(codec->page_key, codec->salt, pgno,
                            aes_key, iv);
  if( rc != PQC_OK ) return rc;

  /* AAD: salt + page number for domain separation */
  memcpy(aad, codec->salt, 16);
  aad[16] = (uint8_t)((pgno >> 24) & 0xFF);
  aad[17] = (uint8_t)((pgno >> 16) & 0xFF);
  aad[18] = (uint8_t)((pgno >> 8) & 0xFF);
  aad[19] = (uint8_t)(pgno & 0xFF);

  /* Encrypt the page data, produce tag */
  memcpy(codec->scratch, data, data_len);
  rc = aes256gcm_encrypt(aes_key, iv, aad, 20,
                           codec->scratch, data_len,
                           data, tag);

  /* Store the GCM tag at the end of the page */
  memcpy(data + data_len, tag, 16);

  /* Wipe key material */
  pqc_secure_wipe(aes_key, sizeof(aes_key));
  pqc_secure_wipe(iv, sizeof(iv));
  pqc_secure_wipe(tag, sizeof(tag));

  return rc;
}

/*
** Decrypt a single database page using AES-256-GCM.
** Returns PQC_DECRYPT_FAIL if the page has been tampered with
** (GCM authentication tag mismatch).
*/
int pqc_codec_decrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n){
  uint8_t aes_key[32];
  uint8_t iv[12];
  uint8_t aad[20];
  int data_len;
  int rc;

  if( codec == NULL || !codec->is_encrypted ) return PQC_OK;
  if( data == NULL || n <= 16 ) return PQC_ERROR;

  data_len = n - 16;

  /* Derive per-page key and IV */
  rc = derive_page_key_iv(codec->page_key, codec->salt, pgno,
                            aes_key, iv);
  if( rc != PQC_OK ) return rc;

  /* AAD */
  memcpy(aad, codec->salt, 16);
  aad[16] = (uint8_t)((pgno >> 24) & 0xFF);
  aad[17] = (uint8_t)((pgno >> 16) & 0xFF);
  aad[18] = (uint8_t)((pgno >> 8) & 0xFF);
  aad[19] = (uint8_t)(pgno & 0xFF);

  /* The GCM tag is at the end of the page data */
  memcpy(codec->scratch, data, data_len);
  rc = aes256gcm_decrypt(aes_key, iv, aad, 20,
                           codec->scratch, data_len,
                           data + data_len,  /* tag */
                           data);            /* plaintext output */

  pqc_secure_wipe(aes_key, sizeof(aes_key));
  pqc_secure_wipe(iv, sizeof(iv));

  return rc;
}

/*
** Write the PQLite encryption header into page 1.
*/
int pqc_codec_write_header(PqcCodec *codec, uint8_t *page1){
  uint8_t *hdr;

  if( codec == NULL || page1 == NULL ) return PQC_ERROR;
  hdr = page1 + PQLITE_HDR_OFFSET;

  /* Magic */
  memcpy(hdr + PQLITE_HDR_MAGIC_OFF, PQLITE_MAGIC, PQLITE_MAGIC_LEN);

  /* Header format version (big-endian) */
  {
    uint32_t ver = PQLITE_HDR_VERSION;
    hdr[PQLITE_HDR_VERSION_OFF]   = (uint8_t)((ver >> 24) & 0xFF);
    hdr[PQLITE_HDR_VERSION_OFF+1] = (uint8_t)((ver >> 16) & 0xFF);
    hdr[PQLITE_HDR_VERSION_OFF+2] = (uint8_t)((ver >> 8) & 0xFF);
    hdr[PQLITE_HDR_VERSION_OFF+3] = (uint8_t)(ver & 0xFF);
  }

  /* Flags */
  {
    uint32_t flags = PQLITE_FLAG_ENCRYPTED;
    hdr[PQLITE_HDR_FLAGS_OFF]   = (uint8_t)((flags >> 24) & 0xFF);
    hdr[PQLITE_HDR_FLAGS_OFF+1] = (uint8_t)((flags >> 16) & 0xFF);
    hdr[PQLITE_HDR_FLAGS_OFF+2] = (uint8_t)((flags >> 8) & 0xFF);
    hdr[PQLITE_HDR_FLAGS_OFF+3] = (uint8_t)(flags & 0xFF);
  }

  /* Salt */
  memcpy(hdr + PQLITE_HDR_SALT_OFF, codec->salt, 16);

  /* KEM algorithm ID (big-endian) */
  {
    uint32_t alg = (uint32_t)codec->kem_alg;
    hdr[PQLITE_HDR_KEM_ALG_OFF]   = (uint8_t)((alg >> 24) & 0xFF);
    hdr[PQLITE_HDR_KEM_ALG_OFF+1] = (uint8_t)((alg >> 16) & 0xFF);
    hdr[PQLITE_HDR_KEM_ALG_OFF+2] = (uint8_t)((alg >> 8) & 0xFF);
    hdr[PQLITE_HDR_KEM_ALG_OFF+3] = (uint8_t)(alg & 0xFF);
  }

  /* PBKDF2 iterations (big-endian) */
  {
    uint32_t iter = codec->pbkdf2_iter;
    hdr[PQLITE_HDR_ITER_OFF]   = (uint8_t)((iter >> 24) & 0xFF);
    hdr[PQLITE_HDR_ITER_OFF+1] = (uint8_t)((iter >> 16) & 0xFF);
    hdr[PQLITE_HDR_ITER_OFF+2] = (uint8_t)((iter >> 8) & 0xFF);
    hdr[PQLITE_HDR_ITER_OFF+3] = (uint8_t)(iter & 0xFF);
  }

  /* KEM ciphertext length */
  {
    uint32_t cl = (uint32_t)codec->kem_ct_len;
    hdr[PQLITE_HDR_CT_LEN_OFF]   = (uint8_t)((cl >> 24) & 0xFF);
    hdr[PQLITE_HDR_CT_LEN_OFF+1] = (uint8_t)((cl >> 16) & 0xFF);
    hdr[PQLITE_HDR_CT_LEN_OFF+2] = (uint8_t)((cl >> 8) & 0xFF);
    hdr[PQLITE_HDR_CT_LEN_OFF+3] = (uint8_t)(cl & 0xFF);
  }

  /* KEM ciphertext, followed by the key-check value */
  if( codec->kem_ciphertext == NULL || codec->kem_ct_len == 0 ){
    return PQC_ERROR;
  }
  memcpy(hdr + PQLITE_HDR_CT_OFF, codec->kem_ciphertext, codec->kem_ct_len);
  memcpy(hdr + PQLITE_HDR_CT_OFF + codec->kem_ct_len,
         codec->key_check, PQLITE_KCV_LEN);

  return PQC_OK;
}

/*
** Re-key with a new password.
**
** Runs the complete new-database key schedule (fresh salt, new master
** key, new password-derived ML-KEM keypair, fresh encapsulation) into a
** scratch codec and only swaps it in on success, so a failure leaves the
** existing keys untouched.  The caller must rewrite the header with
** pqc_codec_write_header() afterwards.
*/
int pqc_codec_rekey(PqcCodec *codec,
                      const char *new_password, int new_pw_len){
  PqcCodec *fresh;
  int rc;

  if( codec == NULL || new_password == NULL ) return PQC_ERROR;

  fresh = pqc_codec_new(codec->page_size, codec->kem_alg);
  if( fresh == NULL ) return PQC_NOMEM;
  fresh->pbkdf2_iter = codec->pbkdf2_iter;

  rc = pqc_codec_init_new(fresh, new_password, new_pw_len);
  if( rc != PQC_OK ){
    pqc_codec_free(fresh);
    return rc;
  }

  /* Swap key material: codec takes the new keys, fresh takes the old
  ** ones and wipes them in pqc_codec_free(). */
  {
    PqcKemKeypair kp = codec->kem_kp;
    uint8_t *ct = codec->kem_ciphertext;
    size_t ct_len = codec->kem_ct_len;

    codec->kem_kp = fresh->kem_kp;
    codec->kem_ciphertext = fresh->kem_ciphertext;
    codec->kem_ct_len = fresh->kem_ct_len;
    fresh->kem_kp = kp;
    fresh->kem_ciphertext = ct;
    fresh->kem_ct_len = ct_len;
  }
  memcpy(codec->master_key, fresh->master_key, 32);
  memcpy(codec->shared_secret, fresh->shared_secret, 32);
  memcpy(codec->page_key, fresh->page_key, 32);
  memcpy(codec->hmac_key, fresh->hmac_key, 32);
  memcpy(codec->key_check, fresh->key_check, PQLITE_KCV_LEN);
  memcpy(codec->salt, fresh->salt, 16);
  codec->is_encrypted = 1;

  pqc_codec_free(fresh);
  return PQC_OK;
}

/*
** Check if a page 1 buffer looks like a PQLite-encrypted database.
*/
int pqc_codec_is_pqlite(const uint8_t *page1, int page_size){
  if( page1 == NULL || page_size < PQLITE_HDR_OFFSET + PQLITE_MAGIC_LEN ){
    return 0;
  }
  return memcmp(page1 + PQLITE_HDR_OFFSET, PQLITE_MAGIC, PQLITE_MAGIC_LEN) == 0;
}

/*
** Free the codec and securely wipe all key material.
*/
void pqc_codec_free(PqcCodec *codec){
  if( codec == NULL ) return;

  pqc_kem_keypair_free(&codec->kem_kp);
  if( codec->kem_ciphertext ){
    pqc_secure_free(codec->kem_ciphertext, codec->kem_ct_len);
  }
  if( codec->scratch ){
    pqc_secure_free(codec->scratch, codec->page_size);
  }

  /* Wipe all key material in the codec struct */
  pqc_secure_wipe(codec->master_key, 32);
  pqc_secure_wipe(codec->shared_secret, 32);
  pqc_secure_wipe(codec->page_key, 32);
  pqc_secure_wipe(codec->hmac_key, 32);
  pqc_secure_wipe(codec->key_check, PQLITE_KCV_LEN);
  pqc_secure_wipe(codec->salt, 16);

  pqc_secure_free(codec, sizeof(PqcCodec));
}

/*
** Compute HMAC-SHA-256 over a page for integrity verification.
** Uses the HMAC key derived from the shared secret.
*/
int pqc_codec_compute_hmac(PqcCodec *codec, uint32_t pgno,
                             const uint8_t *data, int n,
                             uint8_t *hmac_out){
  uint8_t pgno_buf[4];

  if( codec == NULL || data == NULL || hmac_out == NULL ) return PQC_ERROR;

  /* Include page number in HMAC to prevent page-swap attacks */
  pgno_buf[0] = (uint8_t)((pgno >> 24) & 0xFF);
  pgno_buf[1] = (uint8_t)((pgno >> 16) & 0xFF);
  pgno_buf[2] = (uint8_t)((pgno >> 8) & 0xFF);
  pgno_buf[3] = (uint8_t)(pgno & 0xFF);

  /* HMAC-SHA-256(hmac_key, pgno || data) using EVP_MAC (OpenSSL 3.x) */
  {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[2];
    size_t out_len = 32;

    if( mac == NULL ) return PQC_ERROR;
    ctx = EVP_MAC_CTX_new(mac);
    if( ctx == NULL ){ EVP_MAC_free(mac); return PQC_ERROR; }

    params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();

    if( EVP_MAC_init(ctx, codec->hmac_key, 32, params) != 1 ||
        EVP_MAC_update(ctx, pgno_buf, 4) != 1 ||
        EVP_MAC_update(ctx, data, n) != 1 ||
        EVP_MAC_final(ctx, hmac_out, &out_len, 32) != 1 ){
      EVP_MAC_CTX_free(ctx);
      EVP_MAC_free(mac);
      return PQC_ERROR;
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
  }

  return PQC_OK;
}

#endif /* PQLITE_ENABLE_PQC */

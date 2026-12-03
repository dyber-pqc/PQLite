/*
** PQLite - Post-Quantum SQLite
** Copyright (c) 2025-2026 Dyber, Inc. All rights reserved.
**
** PQLite Encryption Codec — Implementation
**
** Hybrid PQC + AES-256-GCM page encryption.  See pqc_codec.h for the key
** hierarchy, the on-disk file header and the per-page layout.
**
** Summary:
**   - A random 32-byte Data-Encryption Key (DEK) encrypts every page.
**   - The DEK is stored in the file header, wrapped (AES-256-GCM) under a
**     Key-Encryption Key derived from the password-derived master key and
**     an ML-KEM shared secret.  The ML-KEM keypair is derived
**     deterministically from the master key (OQS_KEM_keypair_derand), so
**     the decapsulation key is never stored.
**   - The GCM tag on the wrapped DEK is the key confirmation: ML-KEM
**     decapsulation never reports failure (implicit rejection), so a wrong
**     password or a tampered header is detected there.
**   - Every page write uses a fresh random IV (never derived from the page
**     number), stored with the GCM tag in the page's reserved bytes.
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
#include <stdio.h>
#include <stdlib.h>

static void put32(uint8_t *p, uint32_t v){
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t get32(const uint8_t *p){
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/*
** Derive a master key from password + salt using PBKDF2-HMAC-SHA-512.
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
** HKDF-SHA-256.  salt may be NULL / 0 length.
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
  if( salt && salt_len > 0 ){
    if( EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) <= 0 ) goto done;
  }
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
** AES-256-GCM with a 12-byte IV, a 16-byte tag and AAD given in two
** pieces (either may be empty).
*/
static int gcm_encrypt(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad1, int aad1_len,
                         const uint8_t *aad2, int aad2_len,
                         const uint8_t *pt, int pt_len,
                         uint8_t *ct, uint8_t *tag){
  EVP_CIPHER_CTX *ctx;
  int len, ct_len;
  int rc = PQC_ERROR;

  ctx = EVP_CIPHER_CTX_new();
  if( ctx == NULL ) return PQC_ERROR;
  if( EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ) goto done;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ) goto done;
  if( EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ) goto done;
  if( aad1_len > 0 && EVP_EncryptUpdate(ctx, NULL, &len, aad1, aad1_len) != 1 ) goto done;
  if( aad2_len > 0 && EVP_EncryptUpdate(ctx, NULL, &len, aad2, aad2_len) != 1 ) goto done;
  if( EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1 ) goto done;
  ct_len = len;
  if( EVP_EncryptFinal_ex(ctx, ct + ct_len, &len) != 1 ) goto done;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1 ) goto done;
  rc = PQC_OK;
done:
  EVP_CIPHER_CTX_free(ctx);
  return rc;
}

static int gcm_decrypt(const uint8_t *key, const uint8_t *iv,
                         const uint8_t *aad1, int aad1_len,
                         const uint8_t *aad2, int aad2_len,
                         const uint8_t *ct, int ct_len,
                         const uint8_t *tag, uint8_t *pt){
  EVP_CIPHER_CTX *ctx;
  int len, pt_len;
  int rc = PQC_DECRYPT_FAIL;

  ctx = EVP_CIPHER_CTX_new();
  if( ctx == NULL ) return PQC_ERROR;
  if( EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ) goto done;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ) goto done;
  if( EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ) goto done;
  if( aad1_len > 0 && EVP_DecryptUpdate(ctx, NULL, &len, aad1, aad1_len) != 1 ) goto done;
  if( aad2_len > 0 && EVP_DecryptUpdate(ctx, NULL, &len, aad2, aad2_len) != 1 ) goto done;
  if( EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len) != 1 ) goto done;
  pt_len = len;
  if( EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag) != 1 ) goto done;
  if( EVP_DecryptFinal_ex(ctx, pt + pt_len, &len) != 1 ) goto done;
  rc = PQC_OK;
done:
  EVP_CIPHER_CTX_free(ctx);
  return rc;
}

/*
** Derive the base page key and HMAC key from the DEK.
*/
static int codec_derive_page_keys(PqcCodec *codec){
  int rc = hkdf_derive(codec->dek, 32, NULL, 0,
                         "pqlite-page-key", 15, codec->page_key, 32);
  if( rc == PQC_OK ){
    rc = hkdf_derive(codec->dek, 32, NULL, 0,
                       "pqlite-hmac-key", 15, codec->hmac_key, 32);
  }
  return rc;
}

/*
** Per-page AES key: HKDF(page_key, "pqlite-page-NNNNNNNN").  A distinct
** key per page bounds the number of random-IV encryptions under any one
** key to the number of writes of that single page.
*/
static int derive_page_aes_key(const PqcCodec *codec, uint32_t pgno,
                                 uint8_t *aes_key){
  char info[32];
  int info_len = snprintf(info, sizeof(info), "pqlite-page-%08x", pgno);
  return hkdf_derive(codec->page_key, 32, NULL, 0,
                       info, (size_t)info_len, aes_key, 32);
}

/*
** Derive the KEK for one key slot from a password.  For a new slot
** (ct_in == NULL) the KEM ciphertext is produced into ct_out; for an
** existing slot the stored ciphertext ct_in is decapsulated.
*/
static int slot_derive_kek(PqcKemAlgorithm alg, uint32_t iter,
                             const uint8_t *salt,
                             const char *pw, int pw_len,
                             const uint8_t *ct_in, uint8_t *ct_out,
                             size_t ct_len, uint8_t *kek){
  uint8_t master[32];
  uint8_t seed[PQLITE_KEM_SEED_LEN];
  uint8_t ikm[64];
  size_t got_ct = 0, ss_len = 0;
  PqcKemKeypair kp;
  int rc;

  memset(&kp, 0, sizeof(kp));
  rc = derive_master_key(pw, pw_len, salt, 16, iter, master, 32);
  if( rc != PQC_OK ) goto done;

  /* Password-bound ML-KEM keypair */
  rc = hkdf_derive(master, 32, salt, 16, "pqlite-kem-seed", 15,
                     seed, sizeof(seed));
  if( rc != PQC_OK ) goto done;
  rc = pqc_kem_keygen_derand(alg, seed, sizeof(seed), &kp);
  if( rc != PQC_OK ) goto done;

  if( ct_in == NULL ){
    rc = pqc_kem_encapsulate(&kp, ct_out, &got_ct, ikm, &ss_len);
    if( rc == PQC_OK && got_ct != ct_len ) rc = PQC_ERROR;
  }else{
    /* NOTE: success does not prove the secret is right (implicit
    ** rejection); the DEK unwrap below is the key confirmation. */
    rc = pqc_kem_decapsulate(&kp, ct_in, ct_len, ikm, &ss_len);
  }
  if( rc != PQC_OK ) goto done;
  if( ss_len != 32 ){ rc = PQC_ERROR; goto done; }

  /* KEK = HKDF(shared_secret || master_key) */
  memcpy(ikm + 32, master, 32);
  rc = hkdf_derive(ikm, sizeof(ikm), salt, 16, "pqlite-kek", 10, kek, 32);

done:
  pqc_kem_keypair_free(&kp);
  pqc_secure_wipe(master, sizeof(master));
  pqc_secure_wipe(seed, sizeof(seed));
  pqc_secure_wipe(ikm, sizeof(ikm));
  return rc;
}

/*
** Build key slot idx in codec->file_hdr, wrapping codec->dek under a KEK
** derived from the password.  The slot is only overwritten on success.
*/
static int slot_build(PqcCodec *codec, int idx, uint32_t seq,
                        const char *pw, int pw_len){
  uint8_t slot[PQLITE_SLOT_SIZE];
  uint8_t kek[32];
  uint8_t *wrap;
  const PqcKemInfo *info;
  size_t ct_len;
  int rc;

  info = pqc_kem_get_info(codec->kem_alg);
  if( info == NULL ) return PQC_UNSUPPORTED;
  ct_len = info->ct_len;
  if( info->ss_len != 32 ) return PQC_UNSUPPORTED;
  if( PQLITE_SLOT_CT_OFF + ct_len + PQLITE_SLOT_WRAP_LEN > PQLITE_SLOT_SIZE ){
    return PQC_UNSUPPORTED;
  }
  if( codec->pbkdf2_iter == 0 || codec->pbkdf2_iter > 0x7fffffff ){
    return PQC_ERROR;
  }

  memset(slot, 0, sizeof(slot));
  put32(slot + PQLITE_SLOT_SEQ_OFF, seq);
  put32(slot + PQLITE_SLOT_ALG_OFF, (uint32_t)codec->kem_alg);
  put32(slot + PQLITE_SLOT_ITER_OFF, codec->pbkdf2_iter);
  put32(slot + PQLITE_SLOT_CTLEN_OFF, (uint32_t)ct_len);
  if( RAND_bytes(slot + PQLITE_SLOT_SALT_OFF, 16) != 1 ) return PQC_ERROR;

  rc = slot_derive_kek(codec->kem_alg, codec->pbkdf2_iter,
                        slot + PQLITE_SLOT_SALT_OFF, pw, pw_len,
                        NULL, slot + PQLITE_SLOT_CT_OFF, ct_len, kek);
  if( rc != PQC_OK ) goto done;

  wrap = slot + PQLITE_SLOT_CT_OFF + ct_len;
  if( RAND_bytes(wrap, 12) != 1 ){ rc = PQC_ERROR; goto done; }
  rc = gcm_encrypt(kek, wrap,
                    codec->file_hdr, PQLITE_FILE_AAD_LEN,
                    slot, (int)(PQLITE_SLOT_CT_OFF + ct_len),
                    codec->dek, 32,
                    wrap + 12, wrap + 44);
  if( rc != PQC_OK ) goto done;

  memcpy(codec->file_hdr + PQLITE_SLOT_OFF(idx), slot, PQLITE_SLOT_SIZE);

done:
  pqc_secure_wipe(kek, sizeof(kek));
  pqc_secure_wipe(slot, sizeof(slot));
  return rc;
}

/*
** Try to unlock key slot idx of hdr with a password.  On success the
** unwrapped DEK is written to dek.  Returns PQC_ERROR for an empty or
** malformed slot, PQC_DECRYPT_FAIL for a wrong password / tampering.
*/
static int slot_open(const uint8_t *hdr, int idx,
                       const char *pw, int pw_len, uint8_t *dek){
  const uint8_t *slot = hdr + PQLITE_SLOT_OFF(idx);
  const uint8_t *wrap;
  const PqcKemInfo *info;
  uint32_t alg, iter, ct_len;
  uint8_t kek[32];
  int rc;

  if( get32(slot + PQLITE_SLOT_SEQ_OFF) == 0 ) return PQC_ERROR;
  alg = get32(slot + PQLITE_SLOT_ALG_OFF);
  iter = get32(slot + PQLITE_SLOT_ITER_OFF);
  ct_len = get32(slot + PQLITE_SLOT_CTLEN_OFF);

  info = pqc_kem_get_info((PqcKemAlgorithm)alg);
  if( info == NULL ) return PQC_UNSUPPORTED;
  if( info->ss_len != 32 || ct_len != info->ct_len ) return PQC_ERROR;
  if( PQLITE_SLOT_CT_OFF + (size_t)ct_len + PQLITE_SLOT_WRAP_LEN
        > PQLITE_SLOT_SIZE ) return PQC_ERROR;
  if( iter == 0 || iter > 0x7fffffff ) return PQC_ERROR;

  rc = slot_derive_kek((PqcKemAlgorithm)alg, iter,
                        slot + PQLITE_SLOT_SALT_OFF, pw, pw_len,
                        slot + PQLITE_SLOT_CT_OFF, NULL, ct_len, kek);
  if( rc != PQC_OK ){
    pqc_secure_wipe(kek, sizeof(kek));
    return PQC_DECRYPT_FAIL;
  }

  wrap = slot + PQLITE_SLOT_CT_OFF + ct_len;
  rc = gcm_decrypt(kek, wrap,
                    hdr, PQLITE_FILE_AAD_LEN,
                    slot, (int)(PQLITE_SLOT_CT_OFF + ct_len),
                    wrap + 12, 32, wrap + 44, dek);
  pqc_secure_wipe(kek, sizeof(kek));
  if( rc != PQC_OK ){
    pqc_secure_wipe(dek, 32);
    return PQC_DECRYPT_FAIL;
  }
  return PQC_OK;
}

/*
** Make sure the scratch buffers can hold an n-byte page.
*/
static int codec_ensure_buffers(PqcCodec *codec, int n){
  uint8_t *s, *o;
  if( n <= codec->page_size && codec->scratch && codec->outbuf ) return PQC_OK;
  s = (uint8_t *)pqc_secure_alloc((size_t)n);
  o = (uint8_t *)pqc_secure_alloc((size_t)n);
  if( s == NULL || o == NULL ){
    pqc_secure_free(s, (size_t)n);
    pqc_secure_free(o, (size_t)n);
    return PQC_NOMEM;
  }
  if( codec->scratch ) pqc_secure_free(codec->scratch, (size_t)codec->page_size);
  if( codec->outbuf ) pqc_secure_free(codec->outbuf, (size_t)codec->page_size);
  codec->scratch = s;
  codec->outbuf = o;
  codec->page_size = n;
  return PQC_OK;
}

/*
** Wipe all derived secrets and mark the codec unusable.
*/
static void codec_wipe_secrets(PqcCodec *codec){
  pqc_secure_wipe(codec->dek, 32);
  pqc_secure_wipe(codec->page_key, 32);
  pqc_secure_wipe(codec->hmac_key, 32);
  memset(codec->file_hdr, 0, sizeof(codec->file_hdr));
  codec->active_slot = 0;
  codec->is_encrypted = 0;
}

/*
** Create a new codec context.
*/
PqcCodec *pqc_codec_new(int page_size, PqcKemAlgorithm kem_alg){
  PqcCodec *codec;

  if( page_size < 512 || page_size > 65536 ) return NULL;
  codec = (PqcCodec *)pqc_secure_alloc(sizeof(PqcCodec));
  if( codec == NULL ) return NULL;

  memset(codec, 0, sizeof(*codec));
  codec->kem_alg = kem_alg;
  codec->pbkdf2_iter = PQLITE_DEFAULT_PBKDF2_ITER;
  if( codec_ensure_buffers(codec, page_size) != PQC_OK ){
    pqc_secure_free(codec, sizeof(PqcCodec));
    return NULL;
  }
  return codec;
}

/*
** Initialize encryption for a NEW database.
*/
int pqc_codec_init_new(PqcCodec *codec,
                        const char *password, int pw_len){
  int rc;

  if( codec == NULL || password == NULL || pw_len < 0 ) return PQC_ERROR;
  codec_wipe_secrets(codec);

  /* Header prefix (authenticated as AAD of every key slot) */
  memcpy(codec->file_hdr, PQLITE_FILE_MAGIC, PQLITE_FILE_MAGIC_LEN);
  put32(codec->file_hdr + PQLITE_FILE_VERSION_OFF, PQLITE_FILE_VERSION);
  put32(codec->file_hdr + PQLITE_FILE_FLAGS_OFF, PQLITE_FLAG_ENCRYPTED);

  /* Random data-encryption key */
  if( RAND_bytes(codec->dek, 32) != 1 ){ rc = PQC_ERROR; goto fail; }
  rc = codec_derive_page_keys(codec);
  if( rc != PQC_OK ) goto fail;

  rc = slot_build(codec, 0, 1, password, pw_len);
  if( rc != PQC_OK ) goto fail;

  codec->active_slot = 0;
  codec->is_encrypted = 1;
  return PQC_OK;

fail:
  codec_wipe_secrets(codec);
  return rc;
}

/*
** Initialize encryption for an EXISTING database from its file header.
*/
int pqc_codec_init_existing(PqcCodec *codec,
                              const char *password, int pw_len,
                              const uint8_t *header, int header_len){
  uint32_t seq0, seq1;
  int order[2], i, rc, result = PQC_ERROR;
  uint8_t dek[32];

  if( codec == NULL || password == NULL || header == NULL ) return PQC_ERROR;
  if( pw_len < 0 || header_len < PQLITE_FILE_HDR_SIZE ) return PQC_ERROR;
  if( !pqc_codec_is_pqlite(header, header_len) ) return PQC_ERROR;
  if( get32(header + PQLITE_FILE_VERSION_OFF) != PQLITE_FILE_VERSION ){
    return PQC_UNSUPPORTED;
  }

  codec_wipe_secrets(codec);

  /* Newest slot first */
  seq0 = get32(header + PQLITE_SLOT_OFF(0) + PQLITE_SLOT_SEQ_OFF);
  seq1 = get32(header + PQLITE_SLOT_OFF(1) + PQLITE_SLOT_SEQ_OFF);
  order[0] = (seq1 > seq0) ? 1 : 0;
  order[1] = 1 - order[0];

  for(i = 0; i < 2; i++){
    rc = slot_open(header, order[i], password, pw_len, dek);
    if( rc == PQC_OK ){
      const uint8_t *slot = header + PQLITE_SLOT_OFF(order[i]);
      memcpy(codec->dek, dek, 32);
      pqc_secure_wipe(dek, sizeof(dek));
      memcpy(codec->file_hdr, header, PQLITE_FILE_HDR_SIZE);
      codec->active_slot = order[i];
      codec->kem_alg = (PqcKemAlgorithm)get32(slot + PQLITE_SLOT_ALG_OFF);
      codec->pbkdf2_iter = get32(slot + PQLITE_SLOT_ITER_OFF);
      rc = codec_derive_page_keys(codec);
      if( rc != PQC_OK ){
        codec_wipe_secrets(codec);
        return rc;
      }
      codec->is_encrypted = 1;
      return PQC_OK;
    }
    /* A well-formed slot that did not unlock means "wrong key" */
    if( rc == PQC_DECRYPT_FAIL ) result = PQC_DECRYPT_FAIL;
    else if( rc == PQC_UNSUPPORTED && result == PQC_ERROR ) result = rc;
  }

  pqc_secure_wipe(dek, sizeof(dek));
  codec_wipe_secrets(codec);
  return result;
}

/*
** Initialize with a raw key: the 32 key bytes are used as the password.
*/
int pqc_codec_init_raw_key(PqcCodec *codec,
                             const uint8_t *raw_key, int key_len,
                             const uint8_t *header, int header_len){
  if( codec == NULL || raw_key == NULL ) return PQC_ERROR;
  if( key_len != 32 ) return PQC_ERROR;
  if( header != NULL && header_len > 0 ){
    return pqc_codec_init_existing(codec, (const char *)raw_key, key_len,
                                     header, header_len);
  }
  return pqc_codec_init_new(codec, (const char *)raw_key, key_len);
}

/*
** Encrypt one page into the codec's output buffer.
*/
const uint8_t *pqc_codec_encrypt_copy(PqcCodec *codec, uint32_t pgno,
                                        const uint8_t *src, int n){
  uint8_t aes_key[32];
  uint8_t aad[4];
  uint8_t *out;
  int s, body;
  int rc;

  if( codec == NULL || !codec->is_encrypted || src == NULL ) return NULL;
  if( n < 512 || n > 65536 || pgno == 0 ) return NULL;
  if( codec_ensure_buffers(codec, n) != PQC_OK ) return NULL;

  s = (pgno == 1) ? PQLITE_PAGE1_PLAIN : 0;
  /* Page 1 carries the reserved-bytes count: refuse to write a database
  ** whose pages have no room for the IV + tag, which would otherwise
  ** overwrite b-tree content. */
  if( pgno == 1 && src[20] < PQLITE_PAGE_RESERVE ) return NULL;
  body = n - PQLITE_PAGE_TRAILER - s;

  out = codec->outbuf;
  put32(aad, pgno);
  if( derive_page_aes_key(codec, pgno, aes_key) != PQC_OK ) return NULL;
  if( RAND_bytes(out + n - PQLITE_PAGE_TRAILER, 12) != 1 ){
    pqc_secure_wipe(aes_key, sizeof(aes_key));
    return NULL;
  }
  memcpy(out, src, (size_t)s);
  rc = gcm_encrypt(aes_key, out + n - PQLITE_PAGE_TRAILER,
                    aad, 4, src, s,
                    src + s, body,
                    out + s, out + n - 16);
  pqc_secure_wipe(aes_key, sizeof(aes_key));
  return rc == PQC_OK ? out : NULL;
}

int pqc_codec_encrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n){
  const uint8_t *enc;
  if( codec == NULL || !codec->is_encrypted ) return PQC_OK;
  enc = pqc_codec_encrypt_copy(codec, pgno, data, n);
  if( enc == NULL ) return PQC_ERROR;
  memcpy(data, enc, (size_t)n);
  return PQC_OK;
}

/*
** Decrypt one page in place.
*/
int pqc_codec_decrypt_page(PqcCodec *codec, uint32_t pgno,
                             uint8_t *data, int n){
  uint8_t aes_key[32];
  uint8_t aad[4];
  int s, body, i, rc;
  uint8_t acc = 0;

  if( codec == NULL || !codec->is_encrypted ) return PQC_OK;
  if( data == NULL || n < 512 || n > 65536 || pgno == 0 ) return PQC_ERROR;

  /* A page that was never written (file extended with zeros, short
  ** read past EOF) is all zeros; pass it through unchanged. */
  for(i = 0; i < n; i++) acc |= data[i];
  if( acc == 0 ) return PQC_OK;

  if( codec_ensure_buffers(codec, n) != PQC_OK ) return PQC_NOMEM;
  s = (pgno == 1) ? PQLITE_PAGE1_PLAIN : 0;
  body = n - PQLITE_PAGE_TRAILER - s;

  memcpy(codec->scratch, data, (size_t)n);
  put32(aad, pgno);
  if( derive_page_aes_key(codec, pgno, aes_key) != PQC_OK ) return PQC_ERROR;
  rc = gcm_decrypt(aes_key, codec->scratch + n - PQLITE_PAGE_TRAILER,
                    aad, 4, codec->scratch, s,
                    codec->scratch + s, body,
                    codec->scratch + n - 16,
                    data + s);
  pqc_secure_wipe(aes_key, sizeof(aes_key));
  if( rc != PQC_OK ){
    /* Do not hand partially decrypted bytes to the b-tree layer */
    memcpy(data, codec->scratch, (size_t)n);
    return PQC_DECRYPT_FAIL;
  }
  memset(data + n - PQLITE_PAGE_TRAILER, 0, PQLITE_PAGE_TRAILER);
  return PQC_OK;
}

/*
** Copy out the file header image.
*/
int pqc_codec_write_header(PqcCodec *codec, uint8_t *hdr){
  if( codec == NULL || hdr == NULL || !codec->is_encrypted ) return PQC_ERROR;
  memcpy(hdr, codec->file_hdr, PQLITE_FILE_HDR_SIZE);
  return PQC_OK;
}

/*
** Change the password by writing a new key slot into the inactive slot.
*/
int pqc_codec_rekey(PqcCodec *codec,
                      const char *new_password, int new_pw_len){
  int idx;
  uint32_t seq;
  int rc;

  if( codec == NULL || new_password == NULL || new_pw_len < 0 ) return PQC_ERROR;
  if( !codec->is_encrypted ) return PQC_ERROR;

  idx = 1 - codec->active_slot;
  seq = get32(codec->file_hdr + PQLITE_SLOT_OFF(codec->active_slot)
              + PQLITE_SLOT_SEQ_OFF) + 1;
  if( seq == 0 ) return PQC_ERROR;   /* sequence exhausted */

  rc = slot_build(codec, idx, seq, new_password, new_pw_len);
  if( rc != PQC_OK ) return rc;
  codec->active_slot = idx;
  return PQC_OK;
}

/*
** After the header from pqc_codec_rekey() is durably written, clear the
** previous slot so the old password stops working, then persist again.
*/
void pqc_codec_rekey_finish(PqcCodec *codec){
  if( codec == NULL || !codec->is_encrypted ) return;
  memset(codec->file_hdr + PQLITE_SLOT_OFF(1 - codec->active_slot), 0,
         PQLITE_SLOT_SIZE);
}

/*
** Check for the PQLite file magic.
*/
int pqc_codec_is_pqlite(const uint8_t *hdr, int len){
  if( hdr == NULL || len < PQLITE_FILE_MAGIC_LEN ) return 0;
  return memcmp(hdr, PQLITE_FILE_MAGIC, PQLITE_FILE_MAGIC_LEN) == 0;
}

/*
** Free the codec and securely wipe all key material.
*/
void pqc_codec_free(PqcCodec *codec){
  if( codec == NULL ) return;
  if( codec->scratch ) pqc_secure_free(codec->scratch, (size_t)codec->page_size);
  if( codec->outbuf ) pqc_secure_free(codec->outbuf, (size_t)codec->page_size);
  codec_wipe_secrets(codec);
  pqc_secure_free(codec, sizeof(PqcCodec));
}

/*
** Compute HMAC-SHA-256 over a page for integrity verification.
** Uses the HMAC key derived from the DEK.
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

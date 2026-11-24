#pragma once
/*
 * sha256.h  —  JOCKY standalone SHA-256 (public domain)
 * No dependency on bcrypt.lib or CNG so the same code compiles
 * regardless of Windows SDK version.
 */
#include <windows.h>
#include <stddef.h>

typedef struct {
    BYTE    data[64];
    UINT32  datalen;
    UINT64  bitlen;
    UINT32  h[8];
} SHA256_CTX;

void sha256_init   (SHA256_CTX *ctx);
void sha256_update (SHA256_CTX *ctx, const BYTE *data, DWORD len);
void sha256_final  (SHA256_CTX *ctx, BYTE hash[32]);

/* Convenience: hash a contiguous buffer, write 64-char hex + NUL into out */
void sha256_hex(const BYTE *data, size_t len, char out[65]);
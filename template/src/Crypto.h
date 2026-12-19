#ifndef ZENKAI_CRYPTO_H
#define ZENKAI_CRYPTO_H

#include <windows.h>

// Decrypts the embedded g_PayloadBlob in place using AES-256-CBC via hashed
// advapi32 Crypt* functions (key = SHA-256(g_AesKey), zero IV). Returns a
// malloc'd plaintext buffer (length in *pPlaintextLen); caller must free.
PBYTE CryptoDecryptPayload(OUT PULONG pPlaintextLen);

#endif

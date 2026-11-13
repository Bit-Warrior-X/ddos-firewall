#!/usr/bin/env bash
# Regenerate license/embedded_pubkey.h from license/server_public_key.pem.
# Run this after rotating the license signing key. The private key is never read.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PUB="${ROOT}/server_public_key.pem"
OUT="${ROOT}/embedded_pubkey.h"

if [[ ! -f "${PUB}" ]]; then
  echo "error: missing ${PUB}" >&2
  exit 1
fi
if grep -q "PRIVATE KEY" "${PUB}"; then
  echo "error: ${PUB} contains a private key; refusing to embed it" >&2
  exit 1
fi

python3 - "${PUB}" "${OUT}" <<'PY'
import sys
from pathlib import Path

pem = Path(sys.argv[1]).read_bytes()
if b"PRIVATE" in pem:
    raise SystemExit("refusing to embed a private key")

mask = bytes([
    0x6D, 0xC3, 0x19, 0xA7, 0x52, 0x0E, 0xB4, 0x88,
    0x3F, 0xD1, 0x67, 0x15, 0x9A, 0xE2, 0x4C, 0x70,
])
xored = bytes(b ^ mask[i % len(mask)] for i, b in enumerate(pem))

def c_array(data, name):
    lines = [f"static const unsigned char {name}[] = {{"]
    row = []
    for b in data:
        row.append(f"0x{b:02x}")
        if len(row) == 12:
            lines.append("    " + ", ".join(row) + ",")
            row = []
    if row:
        lines.append("    " + ", ".join(row) + ",")
    lines.append("};")
    return "\n".join(lines)

Path(sys.argv[2]).write_text(f'''#ifndef DORIAN_EMBEDDED_PUBKEY_H
#define DORIAN_EMBEDDED_PUBKEY_H

/*
 * Vendor license public key, baked into sparta, athens, and angelos.
 *
 * DORIAN_LICENSE_KEY_MODE:
 *   embedded — only the compiled-in key (post-cutover)
 *   dual     — embedded, then PUBKEY_PATH file (default grace / rollout)
 *   file     — only PUBKEY_PATH (legacy)
 *
 * Regenerate with license/embed_pubkey.sh after rotating license/server_public_key.pem.
 * Never put the private key in this header.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#ifndef DORIAN_LICENSE_CLOCK_ROLLBACK
#define DORIAN_LICENSE_CLOCK_ROLLBACK (-4)
#endif
#ifndef DORIAN_CLOCK_SKEW_SEC
#define DORIAN_CLOCK_SKEW_SEC 300LL
#endif

{c_array(mask, "dorian_pubkey_mask")}

{c_array(xored, "dorian_pubkey_obf")}

static EVP_PKEY *dorian_load_embedded_pubkey(void)
{{
    unsigned char pem[sizeof(dorian_pubkey_obf) + 1];
    size_t i;
    const size_t mlen = sizeof(dorian_pubkey_mask);
    EVP_PKEY *pk;
    BIO *bio;

    for (i = 0; i < sizeof(dorian_pubkey_obf); i++)
        pem[i] = (unsigned char)(dorian_pubkey_obf[i] ^ dorian_pubkey_mask[i % mlen]);
    pem[sizeof(dorian_pubkey_obf)] = 0;

    bio = BIO_new_mem_buf(pem, (int)sizeof(dorian_pubkey_obf));
    if (!bio) {{
        memset(pem, 0, sizeof(pem));
        return NULL;
    }}
    pk = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    memset(pem, 0, sizeof(pem));
    return pk;
}}

/* 0=embedded, 1=dual (default), 2=file */
static int dorian_pubkey_mode(void)
{{
    const char *m = getenv("DORIAN_LICENSE_KEY_MODE");
    if (!m || !*m || strcmp(m, "dual") == 0)
        return 1;
    if (strcmp(m, "embedded") == 0)
        return 0;
    if (strcmp(m, "file") == 0)
        return 2;
    return 1;
}}

static EVP_PKEY *dorian_load_file_pubkey(void)
{{
    const char *path = getenv("PUBKEY_PATH");
    FILE *f;
    EVP_PKEY *pk;
    if (!path || !*path)
        return NULL;
    f = fopen(path, "rb");
    if (!f)
        return NULL;
    pk = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    fclose(f);
    return pk;
}}

static int dorian_digest_verify(EVP_PKEY *pub, const unsigned char *msg, size_t msg_len,
                               const unsigned char *sig, size_t sig_len)
{{
    int ok = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return 0;
    if (EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pub) != 1)
        goto done;
    if (EVP_DigestVerifyUpdate(ctx, msg, msg_len) != 1)
        goto done;
    ok = (EVP_DigestVerifyFinal(ctx, sig, sig_len) == 1);
done:
    EVP_MD_CTX_free(ctx);
    return ok;
}}

static int dorian_verify_license_signature(const unsigned char *msg, size_t msg_len,
                                          const unsigned char *sig, size_t sig_len)
{{
    int mode = dorian_pubkey_mode();
    EVP_PKEY *pk;
    int ok = 0;

    if (mode == 0 || mode == 1) {{
        pk = dorian_load_embedded_pubkey();
        if (pk) {{
            ok = dorian_digest_verify(pk, msg, msg_len, sig, sig_len);
            EVP_PKEY_free(pk);
            if (ok)
                return 1;
        }}
        if (mode == 0)
            return 0;
    }}

    pk = dorian_load_file_pubkey();
    if (!pk)
        return 0;
    ok = dorian_digest_verify(pk, msg, msg_len, sig, sig_len);
    EVP_PKEY_free(pk);
    return ok;
}}

static void dorian_clock_state_path(char *out, size_t n, const char *lic_path)
{{
    const char *slash;
    size_t dir_len;
    if (!out || n == 0)
        return;
    out[0] = '\\0';
    if (!lic_path || !*lic_path) {{
        snprintf(out, n, "/usr/local/share/dorian/license/edge_clock_state");
        return;
    }}
    slash = strrchr(lic_path, '/');
    if (!slash) {{
        snprintf(out, n, "edge_clock_state");
        return;
    }}
    dir_len = (size_t)(slash - lic_path);
    if (dir_len + 18 >= n) {{
        snprintf(out, n, "/usr/local/share/dorian/license/edge_clock_state");
        return;
    }}
    memcpy(out, lic_path, dir_len);
    out[dir_len] = '\\0';
    snprintf(out + dir_len, n - dir_len, "/edge_clock_state");
}}

static long long dorian_read_max_seen_clock(const char *lic_path)
{{
    char path[512];
    FILE *f;
    long long v = 0;
    dorian_clock_state_path(path, sizeof(path), lic_path);
    f = fopen(path, "r");
    if (!f)
        return 0;
    if (fscanf(f, "%lld", &v) != 1)
        v = 0;
    fclose(f);
    return v;
}}

static void dorian_write_max_seen_clock(const char *lic_path, long long now_ll)
{{
    char path[512];
    FILE *f;
    long long prev;
    if (now_ll <= 0)
        return;
    prev = dorian_read_max_seen_clock(lic_path);
    if (now_ll <= prev)
        return;
    dorian_clock_state_path(path, sizeof(path), lic_path);
    f = fopen(path, "w");
    if (!f)
        return;
    fprintf(f, "%lld\\n", now_ll);
    fclose(f);
}}

/* 1 = clock moved backwards past the last successful check. */
static int dorian_clock_rollback_detected(const char *lic_path, long long now_ll)
{{
    long long max_seen = dorian_read_max_seen_clock(lic_path);
    if (max_seen <= 0 || now_ll <= 0)
        return 0;
    return now_ll + DORIAN_CLOCK_SKEW_SEC < max_seen;
}}

#endif
''')
print(f"wrote {sys.argv[2]} ({len(pem)} pem bytes)")
PY

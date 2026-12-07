#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <ifaddrs.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_packet.h> 

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/sha.h>

#include <bpf/bpf.h>
#include <ebpf_firewall_common.h>
#include <ebpf_firewall_core.h>
#include <ebpf_firewall_log.h>
#include <ebpf_firewall_utils.h>
#include "../../../license/embedded_pubkey.h"

volatile sig_atomic_t license_config_locked = 0;

const char *ebpf_sqlite_db_path(void)
{
    const char *p = getenv(SQLITE_DB_NAME);
    if (p && p[0])
        return p;
    return SQLITE_DB_PATH_DEFAULT;
}

/* Test-only overrides (scratch runs in a netns must not take over the
 * production control socket or talk to the production api_parser). Unset in
 * the systemd unit, so production keeps the compiled-in paths. */
static const char *env_path_or(const char *env, const char *dflt)
{
    const char *p = getenv(env);
    return (p && p[0]) ? p : dflt;
}

const char *ebpf_ctl_sock_path(void)
{
    return env_path_or(SOCK_PATH_ENV, SOCK_PATH);
}

const char *ebpf_api_parser_sock_path(void)
{
    return env_path_or(API_PARSER_SOCK_ENV, API_PARSER_UNIX_DGRAM_PATH);
}

/* Keys 0..n-1 of an ARRAY / PERCPU_ARRAY map in one BPF_MAP_LOOKUP_BATCH instead
 * of n lookups (val_bytes = one key's value as the syscall returns it: per-CPU
 * maps round_up(value_size, 8) * possible CPUs). Returns how many leading keys
 * were read (fewer when an older object's map is shorter; the rest is zeroed).
 * Falls back to per-key lookups if the kernel rejects batch ops. */
int bpf_array_read_n(int fd, __u32 n, void *out, size_t val_bytes)
{
    __u32 keys[64];
    if (fd < 0 || !out || n == 0)
        return 0;
    if (n <= 64) {
        __u32 cnt = n, tok = 0;
        DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, o);
        int err = bpf_map_lookup_batch(fd, NULL, &tok, keys, out, &cnt, &o);
        int eno = err ? (err < 0 ? -err : errno) : 0;
        if (!err || eno == ENOENT) {
            if (cnt > n)
                cnt = n;
            for (__u32 i = 0; i < cnt; i++)
                if (keys[i] != i) { cnt = i; break; }   /* arrays return keys in order */
            if (cnt < n)
                memset((char *)out + (size_t)cnt * val_bytes, 0, (size_t)(n - cnt) * val_bytes);
            return (int)cnt;
        }
    }
    __u32 got = 0;
    for (__u32 k = 0; k < n; k++) {
        void *v = (char *)out + (size_t)k * val_bytes;
        if (bpf_map_lookup_elem(fd, &k, v) != 0) {
            memset(v, 0, (size_t)(n - k) * val_bytes);
            break;
        }
        got++;
    }
    return (int)got;
}

static void trim(char *s) {
    size_t n = strlen(s);
    size_t i = 0, j = n;
    while (i < n && isspace((unsigned char)s[i])) i++;
    while (j > i && isspace((unsigned char)s[j-1])) j--;
    if (i) memmove(s, s+i, j-i);
    s[j-i] = '\0';
}

static char* slurp_first_line(const char* path) {
    FILE* f = fopen(path, "r");
    if (!f) return NULL;
    char* line = NULL;
    size_t cap = 0;
    ssize_t n = getline(&line, &cap, f);
    fclose(f);
    if (n <= 0) { free(line); return NULL; }
    trim(line);
    if (!*line) { free(line); return NULL; }
    return line;
}

static int looks_valid_serial(const char* s) {
    if (!s || !*s) return 0;
    // reject common placeholders
    if (!strcasecmp(s, "None")) return 0;
    if (!strcasecmp(s, "Unknown")) return 0;
    if (!strcasecmp(s, "To Be Filled By O.E.M.") || !strcasecmp(s, "To be filled by O.E.M.")) return 0;
    if (!strcmp(s, "00000000-0000-0000-0000-000000000000")) return 0;
    return 1;
}

static void upper_inplace(char* s) {
    for (; *s; ++s) *s = (char)toupper((unsigned char)*s);
}

/* ---------- board serial (DMI) with fallbacks ---------- */

static char* get_board_serial(void) {
    const char* candidates[] = {
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_asset_tag",
        NULL
    };
    for (int i=0; candidates[i]; i++) {
        char* s = slurp_first_line(candidates[i]);
        if (s && looks_valid_serial(s)) return s;
        free(s);
    }
    // /proc/cpuinfo "Serial" (e.g., Raspberry Pi)
    FILE* f = fopen("/proc/cpuinfo", "r");
    if (f) {
        char *line = NULL; size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            if (!strncasecmp(line, "Serial", 6)) {
                char* colon = strchr(line, ':');
                if (colon) {
                    char* s = strdup(colon+1);
                    if (s) { trim(s); fclose(f); free(line); if (looks_valid_serial(s)) return s; free(s); break; }
                }
            }
        }
        free(line);
        fclose(f);
    }
    return NULL;
}

/* ---------- first physical MAC (non-loopback, non-virtual-ish) ---------- */

static int is_bad_mac(const unsigned char* mac, int len) {
    if (len < 6) return 1;
    int all0 = 1, allF = 1;
    for (int i=0; i<len; i++) {
        if (mac[i] != 0x00) all0 = 0;
        if (mac[i] != 0xFF) allF = 0;
    }
    return all0 || allF;
}

static int looks_virtual_name(const char* name) {
    return !strncmp(name, "lo", 2) ||
           !strncmp(name, "docker", 6) ||
           !strncmp(name, "veth", 4) ||
           !strncmp(name, "br-", 3) ||
           !strncmp(name, "virbr", 5) ||
           !strncmp(name, "tun", 3) ||
           !strncmp(name, "tap", 3);
}

static char* first_physical_mac_hex(void) {
    struct ifaddrs* ifs = NULL;
    if (getifaddrs(&ifs) != 0) return NULL;

    char* out = NULL;
    for (struct ifaddrs* it = ifs; it; it = it->ifa_next) {
        if (!it->ifa_addr) continue;
        if (it->ifa_addr->sa_family != AF_PACKET) continue;
        if (it->ifa_flags & IFF_LOOPBACK) continue;
        const char* name = it->ifa_name ? it->ifa_name : "";
        if (looks_virtual_name(name)) continue;

        struct sockaddr_ll* sll = (struct sockaddr_ll*)it->ifa_addr;
        if (sll->sll_halen < 6) continue;
        if (is_bad_mac(sll->sll_addr, sll->sll_halen)) continue;

        size_t outlen = sll->sll_halen * 2;
        out = (char*)malloc(outlen + 1);
        if (!out) break;
        static const char* hex="0123456789ABCDEF";
        for (int i=0;i<sll->sll_halen;i++){
            out[i*2]   = hex[(sll->sll_addr[i]>>4)&0xF];
            out[i*2+1] = hex[(sll->sll_addr[i])&0xF];
        }
        out[outlen] = '\0';
        break;
    }
    freeifaddrs(ifs);
    return out;
}

/* ---------- root disk serial ---------- */

/* Find the device path that is mounted at "/" from /proc/mounts */
static char* root_mount_device(void) {
    FILE* f = fopen("/proc/mounts", "r");
    if (!f) return NULL;
    char dev[PATH_MAX], mnt[PATH_MAX], fs[64];
    char buf[PATH_MAX*2];
    char* out = NULL;
    while (fgets(buf, sizeof(buf), f)) {
        if (sscanf(buf, "%1023s %1023s %63s", dev, mnt, fs) == 3) {
            if (!strcmp(mnt, "/")) {
                out = strdup(dev);
                break;
            }
        }
    }
    fclose(f);
    return out;
}

/* Reduce a partition name to base disk (sda1 -> sda, nvme0n1p2 -> nvme0n1, mmcblk0p1 -> mmcblk0) */
static void to_base_disk(char* name) {
    size_t n = strlen(name);
    // If nvme...pN or mmcblk...pN -> strip trailing 'p<digits>'
    char* p = NULL;
    if ((p = strrchr(name, 'p'))) {
        int all_digits = 1;
        for (char* q = p+1; *q; q++) if (!isdigit((unsigned char)*q)) { all_digits = 0; break; }
        if (all_digits) *p = '\0';
        return;
    }
    // Else strip trailing digits (sda1 -> sda)
    while (n>0 && isdigit((unsigned char)name[n-1])) name[--n] = '\0';
}

/* Read disk serial from sysfs: /sys/class/block/<base>/device/serial */
static char* disk_serial_from_sys(const char* devpath) {
    // devpath like /dev/sda1, /dev/nvme0n1p2, /dev/mapper/...
    const char* base = strrchr(devpath, '/');
    if (!base) return NULL;
    base++;
    char blk[NAME_MAX+1]; snprintf(blk, sizeof(blk), "%s", base);

    // /dev/mapper/dm-* -> find actual dm name
    if (!strncmp(blk, "mapper/", 7)) {
        // Not typical here; keep as-is.
    }
    // If it's a partition, reduce to base
    to_base_disk(blk);

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/sys/class/block/%s/device/serial", blk);
    char* s = slurp_first_line(path);
    if (s && looks_valid_serial(s)) return s;
    free(s);

    // Try WWID as fallback
    snprintf(path, sizeof(path), "/sys/class/block/%s/device/wwid", blk);
    s = slurp_first_line(path);
    if (s && looks_valid_serial(s)) return s;
    free(s);

    return NULL;
}

/* Fallback: match /dev/disk/by-id symlink pointing to our root dev or its base, use its filename */
static char* disk_serial_from_byid(const char* devpath) {
    char devbase[NAME_MAX+1];
    const char* b = strrchr(devpath, '/'); b = b ? b+1 : devpath;
    snprintf(devbase, sizeof(devbase), "%s", b);
    to_base_disk(devbase);

    DIR* d = opendir("/dev/disk/by-id");
    if (!d) return NULL;
    struct dirent* ent;
    char linkpath[PATH_MAX], target[PATH_MAX];
    char* best = NULL;

    while ((ent = readdir(d))) {
        if (ent->d_name[0] == '.') continue;
        snprintf(linkpath, sizeof(linkpath), "/dev/disk/by-id/%s", ent->d_name);
        ssize_t n = readlink(linkpath, target, sizeof(target)-1);
        if (n <= 0) continue;
        target[n] = '\0';
        const char* tb = strrchr(target, '/');
        tb = tb ? tb+1 : target;

        // If symlink points to this base (or partition), accept
        if (!strncmp(tb, devbase, strlen(devbase))) {
            // Use the by-id filename (often contains model+serial)
            best = strdup(ent->d_name);
            break;
        }
    }
    closedir(d);
    return best;
}

static char* get_root_disk_serial(void) {
    char* dev = root_mount_device();
    if (!dev) return NULL;

    char* s = disk_serial_from_sys(dev);
    if (!s) s = disk_serial_from_byid(dev);
    free(dev);
    return s;
}

/* ---------- SHA-256 hex ---------- */

static char* sha256_hex(const unsigned char* data, size_t len) {
    unsigned char dig[SHA256_DIGEST_LENGTH];
    SHA256(data, len, dig);
    char* out = (char*)malloc(SHA256_DIGEST_LENGTH*2 + 1);
    static const char* hex = "0123456789abcdef";
    for (int i=0;i<SHA256_DIGEST_LENGTH;i++){ out[i*2]=hex[(dig[i]>>4)&0xF]; out[i*2+1]=hex[dig[i]&0xF]; }
    out[SHA256_DIGEST_LENGTH*2] = '\0';
    return out;
}

/* ---------- main ---------- */

int get_machine_id(char * machine_id) {
    if (machine_id == NULL)
        return -1;

    char* board = get_board_serial();            if (board) upper_inplace(board);
    char* mac   = first_physical_mac_hex();      // already uppercase
    char* disk  = get_root_disk_serial();        if (disk) upper_inplace(disk);

#if 0    
    fprintf(stderr, "board_serial = %s\n", board ? board : "(none)");
    fprintf(stderr, "disk_serial  = %s\n",  disk ? disk  : "(none)");
    fprintf(stderr, "mac_address  = %s\n",  mac  ? mac   : "(none)");
#endif

    // Build canonical string (include labels to avoid ambiguity)
    // Use placeholders to keep stability of the format if some fields are missing.
    const char* nb = board ? board : "N/A";
    const char* nd = disk  ? disk  : "N/A";
    const char* nm = mac   ? mac   : "N/A";

    // Concatenate with fixed separators
    char buf[4096];
    int n = snprintf(buf, sizeof(buf), "BOARD:%s|DISK:%s|MAC:%s", nb, nd, nm);
    if (n < 0 || n >= (int)sizeof(buf)) {
        LOG_E("internal error: id concat too long\n");
        free(board); free(mac); free(disk);
        return -1;
    }

    // Produce fixed-length machine_id = SHA-256 hex of the canonical string
    char* id = sha256_hex((const unsigned char*)buf, (size_t)n);
    if (!id) {
        LOG_E("sha256 error\n");
        free(board); free(mac); free(disk);
        return -1;
    }
    LOG_D("Machine id is %s\n", id);
    snprintf(machine_id, 256, "%s", id);

    free(id);
    free(board); free(mac); free(disk);
    return 0;
}

static char* slurp_fd(FILE* f, size_t* out_len) {
    size_t cap = 4096, n = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) return NULL;
    int c;
    while ((c = fgetc(f)) != EOF) {
        if (n+1 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
        }
        buf[n++] = (char)c;
    }
    buf[n] = '\0';
    if (out_len) *out_len = n;
    return buf;
}

static void trim_inplace(char* s) {
    size_t len = strlen(s);
    size_t i=0, j=len;
    while (i<len && isspace((unsigned char)s[i])) i++;
    while (j>i && isspace((unsigned char)s[j-1])) j--;
    size_t newlen = j-i;
    memmove(s, s+i, newlen);
    s[newlen] = '\0';
}

/* ---- Base64 decode using OpenSSL BIO (NO_NL) ---- */
static unsigned char* b64_decode(const char* in, size_t inlen, size_t* outlen) {
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO *bmem = BIO_new_mem_buf(in, (int)inlen);
    if (!b64 || !bmem) { if (b64) BIO_free(b64); if (bmem) BIO_free(bmem); return NULL; }
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *bio = BIO_push(b64, bmem);

    size_t cap = (inlen*3)/4 + 8;
    unsigned char* out = (unsigned char*)malloc(cap);
    if (!out) { BIO_free_all(bio); return NULL; }

    int n = BIO_read(bio, out, (int)cap);
    if (n <= 0) { free(out); BIO_free_all(bio); return NULL; }

    *outlen = (size_t)n;
    BIO_free_all(bio);
    return out;
}

/* ---- Naive JSON helpers (no external lib) ---- */
static char* find_key(char* json, const char* key) {
    size_t klen = strlen(key);
    char* p = json;
    while ((p = strstr(p, key))) {
        /* Ensure it's a JSON key: must be quoted "key" (caller includes quotes) */
        /* And next non-ws char after key should be ':' */
        char* q = p + klen;
        while (*q && isspace((unsigned char)*q)) q++;
        if (*q == ':') return q+1;
        p = p + 1;
    }
    return NULL;
}

/* Get string value at position (after colon). Returns malloc'd string (unescaped minimal), or NULL */
static char* get_json_string_after_colon(const char* pos) {
    while (*pos && isspace((unsigned char)*pos)) pos++;
    if (*pos != '\"') return NULL;
    pos++;
    size_t cap = 128, n = 0;
    char* out = (char*)malloc(cap);
    if (!out) return NULL;
    int esc = 0;
    for (; *pos; ++pos) {
        char c = *pos;
        if (esc) {
            /* minimal unescape for \" and \\ and \n, \t, \r; ignore \uXXXX for simplicity */
            char v = c;
            if (c=='n') v = '\n'; else if (c=='t') v = '\t'; else if (c=='r') v = '\r';
            if (n+1 >= cap) { cap*=2; char* nb = (char*)realloc(out, cap); if(!nb){ free(out); return NULL; } out=nb; }
            out[n++] = v;
            esc = 0;
        } else if (c == '\\') {
            esc = 1;
        } else if (c == '\"') {
            break;
        } else {
            if (n+1 >= cap) { cap*=2; char* nb = (char*)realloc(out, cap); if(!nb){ free(out); return NULL; } out=nb; }
            out[n++] = c;
        }
    }
    out[n] = '\0';
    return out;
}

/* Get integer value at position (after colon). */
static int get_json_int_after_colon(const char* pos, int* ok) {
    while (*pos && isspace((unsigned char)*pos)) pos++;
    char* endptr = NULL;
    long v = strtol(pos, &endptr, 10);
    if (endptr == pos) { *ok = 0; return 0; }
    *ok = 1;
    return (int)v;
}

/* Extract raw payload JSON substring (including outer { ... }) */
static int extract_payload_raw(const char* lic_json, const char** out_start, size_t* out_len) {
    const char* key = "\"payload\"";
    const char* kpos = strstr(lic_json, key);
    if (!kpos) return 0;
    const char* pos = strchr(kpos, '{');
    if (!pos) return 0;

    const char* p = pos;
    int depth = 0, in_str = 0, esc = 0;
    for (; *p; ++p) {
        char c = *p;
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
        } else {
            if (c == '"') in_str = 1;
            else if (c == '{') { if (depth == 0) *out_start = p; depth++; }
            else if (c == '}') { depth--; if (depth == 0) { *out_len = (size_t)(p - *out_start + 1); return 1; } }
        }
    }
    return 0;
}

static char* extract_signature_b64(char* lic_json) {
    const char* valpos = find_key(lic_json, "\"signature\"");
    if (!valpos) return NULL;
    return get_json_string_after_colon(valpos);
}

static char* extract_algorithm(char* lic_json) {
    const char* valpos = find_key(lic_json, "\"algorithm\"");
    if (!valpos) return NULL;
    return get_json_string_after_colon(valpos);
}

/* Convert struct tm (assumed UTC) to time_t without timegm() and without touching
 * TZ: the old setenv("TZ")/mktime/unsetenv dance raced getenv/localtime_r in the
 * other threads (and in angelos, which builds this file too). Days-from-civil
 * (H. Hinnant); linear in mday/hour/min/sec, so out-of-range values (Feb 31,
 * second 60) normalize exactly as mktime/timegm do. */
static time_t timegm_compat(struct tm *tm_utc) {
    long long y = (long long)tm_utc->tm_year + 1900;
    long long m = tm_utc->tm_mon;               /* 0..11 from strptime */
    y += m / 12;
    m %= 12;
    if (m < 0) { m += 12; y--; }
    m += 1;                                     /* 1..12 */
    y -= m <= 2;
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;                                   /* [0, 399] */
    long long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5;          /* [0, 365] */
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;           /* [0, 146096] */
    long long days = era * 146097 + doe - 719468;   /* 1970-03-01 shift; mday added below */
    days += (long long)tm_utc->tm_mday - 1;
    return (time_t)(((days * 24 + tm_utc->tm_hour) * 60 + tm_utc->tm_min) * 60
                    + tm_utc->tm_sec);
}

/* Parse strict "YYYY-MM-DDTHH:MM:SSZ" (UTC) */
static int parse_iso8601_utc(const char *s, time_t *out) {
    struct tm tm = {0};
    char *end = strptime(s, "%Y-%m-%dT%H:%M:%SZ", &tm);
    if (!end || *end != '\0') return 0;
    tm.tm_isdst = -1;
    *out = timegm_compat(&tm);
    return (*out != (time_t)-1);
}


static int is_supported_license_type(const char *license_type) {
    return license_type &&
           (strcmp(license_type, "l4") == 0 ||
            strcmp(license_type, "l7") == 0 ||
            strcmp(license_type, "trial") == 0 ||
            strcmp(license_type, "unified") == 0);
}

static void fill_license_info(license_info_t *out, int status, int feature,
                              const char *license_type, long long days_left,
                              long long days_overdue) {
    if (!out) {
        return;
    }
    out->status = status;
    out->feature = feature;
    out->days_left = days_left;
    out->days_overdue = days_overdue;
    out->license_type[0] = '\0';
    if (license_type) {
        snprintf(out->license_type, sizeof(out->license_type), "%s", license_type);
    }
}

/*
 * Shared license validation.
 * reject_l7_for_l4_firewall: ebpf/sparta rejects L7-only licenses.
 * require_supported_type: api_parser requires l4/l7/trial/unified.
 */
static int validate_license_common(const char *real_machine_id,
                                   int reject_l7_for_l4_firewall,
                                   int require_supported_type,
                                   license_info_t *out) {
    char* lic_b64 = NULL;
    size_t lic_b64_len = 0;
    char* lic_json = NULL;
    unsigned char* lic_json_bin = NULL;
    char* algo = NULL;
    char* sig_b64 = NULL;
    unsigned char* sig = NULL;
    char* payload_copy = NULL;
    char* machine_id = NULL;
    char* updated_at = NULL;
    char* license_type = NULL;
    int ret = -1;
    int oknum = 0;
    int duration = 0;
    int feature = 0;
    long long days_left = 0;
    long long days_overdue = 0;

    if (out) {
        memset(out, 0, sizeof(*out));
        out->status = -1;
    }

    char* lic_path = getenv(LICENSE_PATH);
    if (!lic_path) {
        LOG_E("ERROR: Failed to read env : %s\n", LICENSE_PATH);
        ret = 1;
        goto cleanup;
    }

    FILE* f = fopen(lic_path, "rb");
    if (!f) {
        LOG_E("Cannot open license file '%s': %s\n", lic_path, strerror(errno));
        if (errno == EMFILE || errno == ENFILE || errno == ENOMEM || errno == EAGAIN) {
            ret = -3;
        } else {
            ret = -1;
        }
        goto cleanup;
    }
    lic_b64 = slurp_fd(f, &lic_b64_len);
    fclose(f);

    if (!lic_b64) {
        LOG_E("Failed to read license file\n");
        ret = -1;
        goto cleanup;
    }
    trim_inplace(lic_b64);

    size_t lic_json_len = 0;
    lic_json_bin = b64_decode(lic_b64, strlen(lic_b64), &lic_json_len);
    if (!lic_json_bin) {
        LOG_E("Base64 decode failed\n");
        ret = -1;
        goto cleanup;
    }

    lic_json = (char*)malloc(lic_json_len + 1);
    if (!lic_json) {
        ret = -1;
        goto cleanup;
    }
    memcpy(lic_json, lic_json_bin, lic_json_len);
    lic_json[lic_json_len] = '\0';

    algo = extract_algorithm(lic_json);
    if (!algo || strcmp(algo, "RSA-SHA256") != 0) {
        LOG_E("Unsupported or missing algorithm (got: %s)\n", algo ? algo : "NULL");
        ret = -1;
        goto cleanup;
    }

    const char* payload_start = NULL;
    size_t payload_len = 0;
    if (!extract_payload_raw(lic_json, &payload_start, &payload_len)) {
        LOG_E("Failed to locate payload JSON\n");
        ret = -1;
        goto cleanup;
    }

    sig_b64 = extract_signature_b64(lic_json);
    if (!sig_b64) {
        LOG_E("Missing signature field\n");
        ret = -1;
        goto cleanup;
    }

    size_t sig_len = 0;
    sig = b64_decode(sig_b64, strlen(sig_b64), &sig_len);
    if (!sig) {
        LOG_E("Signature Base64 decode failed\n");
        ret = -1;
        goto cleanup;
    }

    /* Embedded key, with optional PUBKEY_PATH fallback (DORIAN_LICENSE_KEY_MODE=dual). */
    if (!dorian_verify_license_signature((const unsigned char*)payload_start,
                                         payload_len, sig, sig_len)) {
        LOG_E("Invalid license file\n");
        ret = -1;
        goto cleanup;
    }

    payload_copy = (char*)malloc(payload_len + 1);
    if (!payload_copy) {
        ret = -1;
        goto cleanup;
    }
    memcpy(payload_copy, payload_start, payload_len);
    payload_copy[payload_len] = '\0';

    char* pos;
    pos = find_key(payload_copy, "\"machine_id\"");
    if (pos) machine_id = get_json_string_after_colon(pos);

    pos = find_key(payload_copy, "\"updated_at\"");
    if (pos) updated_at = get_json_string_after_colon(pos);

    pos = find_key(payload_copy, "\"license_type\"");
    if (pos) license_type = get_json_string_after_colon(pos);

    pos = find_key(payload_copy, "\"duration\"");
    if (pos) duration = get_json_int_after_colon(pos, &oknum);

    pos = find_key(payload_copy, "\"feature\"");
    if (pos) feature = get_json_int_after_colon(pos, &oknum);

    LOG_D("  machine_id   : %s\n", machine_id ? machine_id : "(none)");
    LOG_D("  updated_at   : %s\n", updated_at ? updated_at : "(none)");
    LOG_D("  duration     : %d\n", duration);
    LOG_D("  feature      : %d\n", feature);
    LOG_D("  license_type : %s\n", license_type ? license_type : "(none)");

    if (!machine_id || strncmp(real_machine_id, machine_id, strlen(real_machine_id)) != 0) {
        LOG_E("Machine id is different\n");
        ret = -1;
        goto cleanup;
    }

    if (!license_type) {
        ret = -1;
        goto cleanup;
    }

    if (require_supported_type && !is_supported_license_type(license_type)) {
        LOG_E("Unsupported license_type: %s\n", license_type);
        ret = -1;
        goto cleanup;
    }

    LOG_I("License : %s mode\n", license_type);

    if (reject_l7_for_l4_firewall && strcmp(license_type, "l7") == 0) {
        ret = -1;
        LOG_E("License : License is not supported for L4 firewall\n");
        goto cleanup;
    }

    time_t created_utc;
    if (!parse_iso8601_utc(updated_at, &created_utc)) {
        LOG_E("invalid date_string (expect UTC like 2025-09-25T01:36:01Z)\n");
        ret = -1;
        goto cleanup;
    }

    const long long SECS_PER_DAY = 86400LL;
    long long created_ll = (long long)created_utc;
    long long expiry_ll  = created_ll + (long long)duration * SECS_PER_DAY;
    long long now_ll = (long long)time(NULL);

    if (dorian_clock_rollback_detected(lic_path, now_ll)) {
        LOG_E("License : clock rollback detected\n");
        ret = DORIAN_LICENSE_CLOCK_ROLLBACK;
        goto cleanup;
    }

    if (now_ll >= expiry_ll) {
        long long overdue_secs = now_ll - expiry_ll;
        days_overdue = (overdue_secs + SECS_PER_DAY - 1) / SECS_PER_DAY;
        if (days_overdue < 1) {
            days_overdue = 1;
        }
        ret = -2;
        LOG_W("License : Expired (%lld days overdue)\n", days_overdue);
        goto cleanup;
    }

    long long rem_secs = expiry_ll - now_ll;
    days_left = (rem_secs + SECS_PER_DAY - 1) / SECS_PER_DAY;
    if (days_left < 0) {
        days_left = 0;
    }
    LOG_I("License : %lld days left\n", days_left);

    dorian_write_max_seen_clock(lic_path, now_ll);
    ret = 0;

cleanup:
    fill_license_info(out, ret, feature, license_type, days_left, days_overdue);
    free(machine_id);
    free(updated_at);
    free(license_type);
    free(payload_copy);
    free(sig);
    free(sig_b64);
    free(algo);
    free(lic_b64);
    free(lic_json_bin);
    free(lic_json);
    return ret;
}

int get_license_info(license_info_t *out) {
    char real_machine_id[256];

    if (!out) {
        return -1;
    }

    if (get_machine_id(real_machine_id) < 0) {
        LOG_E("Failed to get machine id of this device\n");
        fill_license_info(out, -1, 0, NULL, 0, 0);
        return -1;
    }

    return validate_license_common(real_machine_id, 0, 1, out);
}

int get_license_status() {
    char real_machine_id[256];

    if (get_machine_id(real_machine_id) < 0) {
        LOG_E("Failed to get machine id of this device\n");
        return -1;
    }

    return validate_license_common(real_machine_id, 1, 0, NULL);
}
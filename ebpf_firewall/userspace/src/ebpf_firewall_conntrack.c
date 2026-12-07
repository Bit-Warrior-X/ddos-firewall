/*
 * ebpf_firewall_conntrack.c — v3 complete rewrite
 *
 * Fixes:
 *   1. Skip blocked IPs during conntrack processing — don't insert
 *      blocked IPs into tcp_established_map or count their connections
 *   2. Fix connection counter — read current count before adjusting,
 *      and deduplicate UPDATE events (only increment on first ESTABLISHED)
 *   3. Track inbound (orig) direction only in tcp_established_map (Phase 0 C2:
 *      reply-tuple keys like server:443 let spoofed packets fast-path)
 *   4. Suppress log spam — only log once when connection limit first reached
 *   5. Initial dump uses BPF_NOEXIST to avoid double-counting
 *   6. Require a real SYN-seen handshake (IP_CT_TCP_FLAG_SEEN_SYN) when the
 *      attr is available; with tcp_loose=0, loose pickups are rare (C4)
 */

 #include <ebpf_firewall_common.h>
 #include <fcntl.h>
 #include <ebpf_firewall_conntrack.h>
 #include <ebpf_firewall_log.h>
 #include <ebpf_firewall_config.h>
 #include <ebpf_firewall_core.h>   /* blocked_sweep_hint */
 
 #define MAX_EVENTS 10
 #define MAX_RETRIES 3
 #define RECOVERY_DELAY_US 1000
 #define BUFFER_SIZE        (2 * 1024 * 1024)
 #define BUFFER_SIZE_MAX    (256 * 1024 * 1024)
 /* A full dump of a multi-million-entry table under flood is itself expensive. */
 #define RECOVERY_DUMP_MIN_INTERVAL_S 10
 /*
  * 1 once nf_conntrack_tcp_loose is known to be 0 (read as 0, or set to 0 by
  * enforce_tcp_loose_off). With loose off, conntrack creates TCP entries only
  * from a SYN, so every ESTABLISHED entry went through a real handshake.
  */
 static volatile int tcp_loose_is_off;
 
 static struct nfct_handle *h = NULL;    /* live events (UPDATE + DESTROY, TCP only) */
 static struct nfct_handle *dh = NULL;   /* initial / recovery table dumps */
 extern volatile sig_atomic_t exiting;
 extern struct global_firewall_config global_fw_config;
 
 static int ct_family = AF_INET;
 static size_t current_buf_size = BUFFER_SIZE;
 static int established_map_fd;
 static int connection_map_fd;
/* tcp_connection_map is read-modify-written by the conntrack thread and
 * deleted from by the control/nginx threads when an IP is blocked. */
static pthread_mutex_t conn_count_lock = PTHREAD_MUTEX_INITIALIZER;
 static int block_ips_map_fd;
 
 /* Flag: set to 1 after the initial conntrack dump completes.
  * During the dump, we use BPF_NOEXIST for the connection counter
  * to avoid double-counting entries that appear multiple times. */
 static volatile int initial_dump_complete = 0;
 
 static void set_socket_buffer_size(int fd, size_t size) {
     if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) < 0) {
         LOG_E("setsockopt SO_RCVBUF %s\n", strerror(errno));
 #ifdef SO_RCVBUFFORCE
         if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0) {
             LOG_E("setsockopt SO_RCVBUFFORCE %s\n", strerror(errno));
         }
 #endif
     }
 }
 
 static inline __u64 make_established_key(__u32 ip, __u16 port)
 {
     __u64 key = port;
     key = ((key << 32) | ip);
     return key;
 }
 
 static void established_map_add(__u32 ip, __u16 port)
 {
     __u64 key = make_established_key(ip, port);
     __u8 val = 1;
     bpf_map_update_elem(established_map_fd, &key, &val, BPF_ANY);
 }
 
 static void established_map_del(__u32 ip, __u16 port)
 {
     __u64 key = make_established_key(ip, port);
     bpf_map_delete_elem(established_map_fd, &key);
 }
 
 /*
  * Check if an IP is currently in the blocked_ips BPF map.
  * Returns 1 if blocked, 0 if not.
  */
 static int is_ip_blocked(__u32 ip)
 {
     __u64 expire = 0;
     if (bpf_map_lookup_elem(block_ips_map_fd, &ip, &expire) != 0)
         return 0;  /* not found → not blocked */
 
     /* Check if the block has expired. We use CLOCK_MONOTONIC to match
      * the XDP-side bpf_ktime_get_ns() timescale. */
     if (expire == (__u64)-1)
         return 1;  /* permanent block */
 
     struct timespec ts;
     if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
         return 1;  /* can't check time → assume blocked for safety */
 
     __u64 now = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
     return (now < expire) ? 1 : 0;
 }
 

static int cmp_u32(const void *a, const void *b)
{
    __u32 x = *(const __u32 *)a, y = *(const __u32 *)b;
    return (x > y) - (x < y);
}

#define EST_WALK_BATCH 4096

/*
 * Collect every tcp_established_map key whose IP (low 32 bits, see
 * make_established_key) is in the sorted ips[]. Uses bpf_map_lookup_batch
 * (4096 keys per syscall) and falls back to get_next_key if unsupported.
 * Returns the number of keys stored in *out (caller frees), or 0.
 */
static size_t established_collect_for_ips(int est_fd, const __u32 *ips, size_t n,
                                          __u64 **out)
{
    size_t cap = 1024, cnt = 0;
    __u64 *victims = malloc(cap * sizeof(*victims));
    __u64 *bkeys = malloc(EST_WALK_BATCH * sizeof(*bkeys));
    __u8 *bvals = malloc(EST_WALK_BATCH);   /* value is __u8 */
    *out = NULL;
    if (!victims || !bkeys || !bvals)
        goto done;

    int use_batch = 1;
    __u32 tok = 0;
    int has_tok = 0;
    for (;;) {
        __u32 got = EST_WALK_BATCH;
        __u32 out_tok = 0;
        DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, bopts);
        int err = bpf_map_lookup_batch(est_fd, has_tok ? &tok : NULL, &out_tok,
                                       bkeys, bvals, &got, &bopts);
        int eno = err ? (err < 0 ? -err : errno) : 0;
        if (err && eno != ENOENT) {
            use_batch = 0;
            cnt = 0;   /* restart with the slow walk */
            break;
        }
        for (__u32 i = 0; i < got; i++) {
            __u32 ip = (__u32)bkeys[i];
            if (!bsearch(&ip, ips, n, sizeof(*ips), cmp_u32))
                continue;
            if (cnt == cap) {
                __u64 *grown = realloc(victims, cap * 2 * sizeof(*victims));
                if (!grown)
                    goto done;
                victims = grown;
                cap *= 2;
            }
            victims[cnt++] = bkeys[i];
        }
        if (eno == ENOENT || got == 0)
            break;
        tok = out_tok;
        has_tok = 1;
    }

    if (!use_batch) {
        __u64 key, next_key;
        int has = bpf_map_get_next_key(est_fd, NULL, &next_key) == 0;
        while (has) {
            key = next_key;
            __u32 ip = (__u32)key;
            if (bsearch(&ip, ips, n, sizeof(*ips), cmp_u32)) {
                if (cnt == cap) {
                    __u64 *grown = realloc(victims, cap * 2 * sizeof(*victims));
                    if (!grown)
                        break;
                    victims = grown;
                    cap *= 2;
                }
                victims[cnt++] = key;
            }
            has = bpf_map_get_next_key(est_fd, &key, &next_key) == 0;
        }
    }

done:
    free(bkeys);
    free(bvals);
    if (cnt == 0) {
        free(victims);
        return 0;
    }
    *out = victims;
    return cnt;
}

static void established_remove_for_ips(int est_fd, const __u32 *ips_sorted, size_t n)
{
    if (est_fd < 0 || n == 0)
        return;
    __u64 *victims = NULL;
    size_t cnt = established_collect_for_ips(est_fd, ips_sorted, n, &victims);
    /* Per-key delete: entries may vanish meanwhile (LRU / conntrack DESTROY),
     * and bpf_map_delete_batch aborts at the first missing key. */
    for (size_t i = 0; i < cnt; i++)
        bpf_map_delete_elem(est_fd, &victims[i]);
    free(victims);
}

/*
 * Single-IP blocks (API, nginx, connection limit) are coalesced: the IP is
 * queued and a worker clears tcp_established_map for everything queued in the
 * last ~1 s with one batched walk, instead of one full walk per block.
 * The delay is harmless: XDP checks blocked_ips before the established fast
 * path, and event_cb does not re-add blocked sources.
 */
#define EST_CLEAR_QUEUE_MAX (1U << 20)
static pthread_mutex_t est_clear_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t est_clear_cond = PTHREAD_COND_INITIALIZER;
static __u32 *est_clear_q;
static size_t est_clear_n, est_clear_cap;
static int est_clear_fd = -1;
static int est_clear_started;

static void *est_clear_worker(void *arg)
{
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&est_clear_lock);
        while (est_clear_n == 0)
            pthread_cond_wait(&est_clear_cond, &est_clear_lock);
        pthread_mutex_unlock(&est_clear_lock);

        sleep(1);   /* let a burst of blocks accumulate */

        pthread_mutex_lock(&est_clear_lock);
        __u32 *q = est_clear_q;
        size_t n = est_clear_n;
        int fd = est_clear_fd;
        est_clear_q = NULL;
        est_clear_n = est_clear_cap = 0;
        pthread_mutex_unlock(&est_clear_lock);

        if (q && n) {
            qsort(q, n, sizeof(*q), cmp_u32);
            established_remove_for_ips(fd, q, n);
        }
        free(q);
    }
    return NULL;
}

/* Returns 0 if queued, -1 if the caller must clear synchronously. */
static int est_clear_enqueue(int est_fd, __u32 ip)
{
    int rc = -1;
    pthread_mutex_lock(&est_clear_lock);
    if (!est_clear_started) {
        pthread_t t;
        if (pthread_create(&t, NULL, est_clear_worker, NULL) == 0) {
            pthread_detach(t);
            est_clear_started = 1;
        } else {
            est_clear_started = -1;
        }
    }
    if (est_clear_started == 1 && (est_clear_fd < 0 || est_clear_fd == est_fd)) {
        if (est_clear_n == est_clear_cap && est_clear_cap < EST_CLEAR_QUEUE_MAX) {
            size_t ncap = est_clear_cap ? est_clear_cap * 2 : 256;
            __u32 *g = realloc(est_clear_q, ncap * sizeof(*g));
            if (g) {
                est_clear_q = g;
                est_clear_cap = ncap;
            }
        }
        if (est_clear_n < est_clear_cap) {
            est_clear_fd = est_fd;
            est_clear_q[est_clear_n++] = ip;
            pthread_cond_signal(&est_clear_cond);
            rc = 0;
        }
    }
    pthread_mutex_unlock(&est_clear_lock);
    return rc;
}

void clear_tracked_tcp_state_for_blocked_ip(int tcp_established_fd,
                                            int tcp_connection_map_fd,
                                            __u32 ip_net_order)
{
    if (tcp_established_fd >= 0 &&
        est_clear_enqueue(tcp_established_fd, ip_net_order) != 0)
        established_remove_for_ips(tcp_established_fd, &ip_net_order, 1);

    if (tcp_connection_map_fd >= 0) {
        pthread_mutex_lock(&conn_count_lock);
        bpf_map_delete_elem(tcp_connection_map_fd, &ip_net_order);
        pthread_mutex_unlock(&conn_count_lock);
    }
    /* Conntrack entries of a blocked source are left to time out: XDP drops
     * its packets before the established fast path, and the kernel cannot
     * delete by source address alone (NFCT_Q_DESTROY needs the full tuple). */
}

void clear_tracked_tcp_state_for_blocked_ips(int tcp_established_fd,
                                             int tcp_connection_map_fd,
                                             __u32 *ips_net_order, size_t n)
{
    if (!ips_net_order || n == 0)
        return;

    qsort(ips_net_order, n, sizeof(*ips_net_order), cmp_u32);

    established_remove_for_ips(tcp_established_fd, ips_net_order, n);

    for (size_t i = 0; i < n; i++) {
        if (tcp_connection_map_fd >= 0) {
            pthread_mutex_lock(&conn_count_lock);
            bpf_map_delete_elem(tcp_connection_map_fd, &ips_net_order[i]);
            pthread_mutex_unlock(&conn_count_lock);
        }
    }
}

int reconcile_blocked_ips_tracked_state(struct bpf_object *obj)
{
    int est_fd, conn_fd, blocked_fd;

    est_fd = bpf_object__find_map_fd_by_name(obj, "tcp_established_map");
    conn_fd = bpf_object__find_map_fd_by_name(obj, "tcp_connection_map");
    blocked_fd = bpf_object__find_map_fd_by_name(obj, "blocked_ips");
    if (est_fd < 0 || conn_fd < 0 || blocked_fd < 0) {
        LOG_E("reconcile_blocked_ips: missing BPF map fd\n");
        return -1;
    }

    struct bpf_map_info info = {};
    __u32 len = sizeof(info);
    if (bpf_obj_get_info_by_fd(blocked_fd, &info, &len)) {
        LOG_E("reconcile_blocked_ips: bpf_obj_get_info_by_fd: %s\n", strerror(errno));
        return -1;
    }

    /* Gather every blocked IP, then clear their tracked state with a single
     * walk of tcp_established_map (per-IP walks wedged RELOAD_FW for minutes). */
    size_t cap = 1024, n = 0;
    __u32 *ips = malloc(cap * sizeof(*ips));
    __u32 key, next;
    int has = ips && bpf_map_get_next_key(blocked_fd, NULL, &next) == 0;
    while (has) {
        if (n == cap) {
            __u32 *grown = realloc(ips, cap * 2 * sizeof(*ips));
            if (!grown)
                break;
            ips = grown;
            cap *= 2;
        }
        ips[n++] = next;
        key = next;
        has = bpf_map_get_next_key(blocked_fd, &key, &next) == 0;
    }
    (void)info;
    clear_tracked_tcp_state_for_blocked_ips(est_fd, conn_fd, ips, n);
    free(ips);
    return 0;
}


 /*
  * Adjust the per-IP connection count in tcp_connection_map.
  * Reads the current count, adjusts, writes back.
  * Only blocks the IP if the limit is exceeded AND the count increased.
  */
 static void connection_count_adjust(__u32 sip, int delta)
 {
     if (global_fw_config.g_tcp_connection_config.check == 0)
         return;
 
     __u32 con_count = 0;
     pthread_mutex_lock(&conn_count_lock);
     bpf_map_lookup_elem(connection_map_fd, &sip, &con_count);
 
     __u32 old_count = con_count;
 
     if (delta > 0) {
         con_count += (__u32)delta;
     } else {
         __u32 dec = (__u32)(-delta);
         con_count = (con_count >= dec) ? (con_count - dec) : 0;
     }
 
     bpf_map_update_elem(connection_map_fd, &sip, &con_count, BPF_ANY);
     pthread_mutex_unlock(&conn_count_lock);
 
     /* Only log and block when we CROSS the threshold (not on every increment above it) */
     __u32 limit = global_fw_config.g_tcp_connection_config.limit_cnt;
     if (delta > 0 && con_count >= limit && old_count < limit) {
         struct in_addr in;
         char src_str[INET_ADDRSTRLEN];
         in.s_addr = sip;
         inet_ntop(AF_INET, &in, src_str, sizeof(src_str));
         LOG_C("TCP connection limit reached [%s] -> %u (limit=%u)\n",
               src_str, con_count, limit);
        
        print_firewall_status(NULL, EVENT_TCP_CONNECTION_LIMIT_REACHED, sip, 0);

         struct timespec ts;
         if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
             __u64 now = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
             __u64 expire = now + global_fw_config.g_config.black_ip_duration;
             if (bpf_map_update_elem(block_ips_map_fd, &sip, &expire, BPF_ANY) == 0)
                 blocked_sweep_hint(expire);
             clear_tracked_tcp_state_for_blocked_ip(established_map_fd,
                                                    connection_map_fd, sip);
         }
     }
 }
 
 
 /*
  * 1 if this ESTABLISHED entry came from a real handshake, not a loose
  * mid-stream pickup. conntrack exports no "saw SYN" bit: the TCP flag attrs
  * are IP_CT_TCP_FLAG_* (0x10 is DATA_UNACKNOWLEDGED, set only while data is
  * in flight), so testing them rejected almost every flow and left
  * tcp_established_map (and the per-source connection count) nearly empty.
  * The reliable signal is nf_conntrack_tcp_loose == 0: then conntrack only
  * creates TCP entries from a SYN, and entries adopted while loose was on
  * were flushed by conntrack_prepare_start().
  */
 static int conntrack_saw_syn(const struct nf_conntrack *ct)
 {
     (void)ct;
     return tcp_loose_is_off;
 }

 /*
  * UDP NAT reply mirror. Replies to container (source-NATed) UDP flows reach XDP
  * before conntrack undoes the NAT and the receiving socket is in the container
  * netns, so in mode >= DROP_INVALID a reply from a reflection port (DNS :53,
  * NTP :123, ...) was dropped. Mirror the reply tuple of every source-NATed UDP
  * conntrack entry into udp_nat_reply; XDP passes an exact 4-tuple match.
  * Fed by its own event socket (NEW + DESTROY, kernel-filtered to UDP from
  * private source ranges) and by the existing full dumps.
  */
 static struct nfct_handle *uh = NULL;   /* UDP NEW + DESTROY, private sources */
 static int udp_nat_fd = -1;
 static int udp_nat_active_fd = -1;     /* .data.udpnat: XDP skips the lookup while 0 */
 static int udp_nat_active_set;

 void conntrack_set_udp_nat_map(int fd, int active_fd)
 {
     udp_nat_fd = fd;
     udp_nat_active_fd = active_fd;
 }

 static int udp_nat_cb(enum nf_conntrack_msg_type type, struct nf_conntrack *ct, void *data)
 {
     (void)data;
     if (udp_nat_fd < 0 ||
         nfct_get_attr_u8(ct, ATTR_ORIG_L3PROTO) != AF_INET ||
         nfct_get_attr_u8(ct, ATTR_ORIG_L4PROTO) != IPPROTO_UDP)
         return NFCT_CB_CONTINUE;
     __u32 orig_sip = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC);
     struct udp_nat_key k = {
         .saddr = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC),
         .daddr = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_DST),
         .sport = nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC),
         .dport = nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST),
     };
     if (k.daddr == orig_sip)
         return NFCT_CB_CONTINUE;    /* not source-NATed: a host socket gets the reply */
     if (type == NFCT_T_DESTROY) {
         bpf_map_delete_elem(udp_nat_fd, &k);
         return NFCT_CB_CONTINUE;
     }
     if (!udp_nat_active_set) {
         __u32 zero = 0, one = 1;
         /* Without the hint XDP would never look; stay off rather than half on. */
         if (udp_nat_active_fd < 0 ||
             bpf_map_update_elem(udp_nat_active_fd, &zero, &one, BPF_ANY) != 0)
             return NFCT_CB_CONTINUE;
         udp_nat_active_set = 1;
     }
     bpf_map_update_elem(udp_nat_fd, &k, &(__u8){1}, BPF_ANY);
     return NFCT_CB_CONTINUE;
 }

 static void udp_nat_open(void)
 {
     if (udp_nat_fd < 0 || udp_nat_active_fd < 0) {
         LOG_I("UDP NAT reply mirror off (kernel object has no udp_nat_reply)\n");
         return;
     }
     uh = nfct_open(CONNTRACK, NF_NETLINK_CONNTRACK_NEW | NF_NETLINK_CONNTRACK_DESTROY);
     if (!uh) {
         LOG_W("UDP NAT reply mirror off: nfct_open %s\n", strerror(errno));
         return;
     }
     /* Only UDP flows started by private (container / NAT) sources: a spoofed
      * flood from public sources never generates events here. */
     static const struct { __u32 addr, mask; } priv[] = {
         { 0x0A000000, 0xFF000000 },   /* 10.0.0.0/8 */
         { 0xAC100000, 0xFFF00000 },   /* 172.16.0.0/12 (docker0 default pools) */
         { 0xC0A80000, 0xFFFF0000 },   /* 192.168.0.0/16 */
         { 0x64400000, 0xFFC00000 },   /* 100.64.0.0/10 */
     };
     struct nfct_filter *flt = nfct_filter_create();
     int ok = flt != NULL;
     if (flt) {
         nfct_filter_add_attr_u32(flt, NFCT_FILTER_L4PROTO, IPPROTO_UDP);
         for (size_t i = 0; i < sizeof(priv) / sizeof(priv[0]); i++) {
             struct nfct_filter_ipv4 f = { .addr = priv[i].addr, .mask = priv[i].mask };
             nfct_filter_add_attr(flt, NFCT_FILTER_SRC_IPV4, &f);
         }
         ok = nfct_filter_attach(nfct_fd(uh), flt) == 0;
         nfct_filter_destroy(flt);
     }
     if (!ok || nfct_callback_register(uh, NFCT_T_ALL, udp_nat_cb, NULL) < 0) {
         /* Unfiltered it would see every UDP flow: rather stay off. */
         LOG_W("UDP NAT reply mirror off: filter/callback setup failed: %s\n", strerror(errno));
         nfct_close(uh);
         uh = NULL;
         return;
     }
     set_socket_buffer_size(nfct_fd(uh), BUFFER_SIZE);
     LOG_I("UDP NAT reply mirror on\n");
 }

 /* Connection event callback */
 static int event_cb(enum nf_conntrack_msg_type type,
                     struct nf_conntrack *ct,
                     void *data)
 {
     uint8_t proto = nfct_get_attr_u8(ct, ATTR_ORIG_L4PROTO);
     if (proto == IPPROTO_UDP)   /* only the unfiltered dumps deliver UDP here */
         return udp_nat_cb(type, ct, data);
     if (proto != IPPROTO_TCP)
         return NFCT_CB_CONTINUE;
 
     uint8_t state = nfct_get_attr_u8(ct, ATTR_TCP_STATE);
 
     /* NEW/UPDATE: ESTABLISHED adds the flow. An UPDATE into a closing state
      * releases it at once: waiting for DESTROY kept every closed connection
      * tracked (and counted toward tcp_connection_limit_cnt) through the
      * 120 s TIME_WAIT. The later DESTROY then finds nothing to release. */
     int closing = 0;
     if ((type == NFCT_T_NEW || type == NFCT_T_UPDATE) &&
         state != TCP_CONNTRACK_ESTABLISHED) {
         if (type != NFCT_T_UPDATE)
             return NFCT_CB_CONTINUE;
         switch (state) {
         case TCP_CONNTRACK_FIN_WAIT:
         case TCP_CONNTRACK_CLOSE_WAIT:
         case TCP_CONNTRACK_LAST_ACK:
         case TCP_CONNTRACK_TIME_WAIT:
         case TCP_CONNTRACK_CLOSE:
             closing = 1;
             break;
         default:
             return NFCT_CB_CONTINUE;
         }
     }
 
     /* Get both directions */
     uint32_t orig_sip   = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC);
     uint32_t orig_dip   = nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST);
     uint16_t orig_sport = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC);
     uint16_t orig_dport = nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST);
 
     uint32_t repl_sip   = nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC);
     uint16_t repl_sport = nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC);
 
     /*
      * FIX #1: Skip blocked IPs entirely.
      * If either the original source or the reply source is blocked,
      * do NOT add them to tcp_established_map and do NOT count their connections.
      * This prevents blocked IPs from getting established-connection fast-path
      * treatment in the XDP handlers.
      */
     if ((type == NFCT_T_NEW || type == NFCT_T_UPDATE) && !closing) {
         /* nf_conntrack_tcp_loose picks up a raw PSH+ACK as ESTABLISHED.
          * xdp_main would then skip STOMP/HANDSHAKE for that flow, so the
          * attack counter stays far below the PSH+ACK flag count.
          * Checked before is_ip_blocked: it only reads attrs already parsed,
          * while is_ip_blocked costs two bpf() syscalls; both just return. */
         if (!conntrack_saw_syn(ct))
             return NFCT_CB_CONTINUE;
         if (is_ip_blocked(orig_sip) || is_ip_blocked(repl_sip))
             return NFCT_CB_CONTINUE;

         /*
          * FIX #2: Deduplicate established map insertions.
          * During the initial dump, the same connection may appear multiple times.
          * Use BPF_NOEXIST during the dump to avoid re-counting.
          * After the dump, use BPF_ANY (idempotent — value is always 1).
          */
         /* Phase 0 C2: insert only the inbound (orig) 4-tuple endpoint.
          * Reply keys such as (server_ip, 443) let any spoof from that tuple
          * skip flood checks toward any destination. */
         __u8 val = 1;
         __u64 key_orig = make_established_key(orig_sip, orig_sport);
 
         if (!initial_dump_complete) {
             int orig_new = (bpf_map_update_elem(established_map_fd, &key_orig, &val, BPF_NOEXIST) == 0);
             if (orig_new)
                 connection_count_adjust(orig_sip, +1);
         } else {
             int is_new = (bpf_map_update_elem(established_map_fd, &key_orig, &val, BPF_NOEXIST) == 0);
             if (is_new)
                 connection_count_adjust(orig_sip, +1);
         }
     }
 
     if (type == NFCT_T_DESTROY || closing) {
         if (is_ip_blocked(orig_sip) || is_ip_blocked(repl_sip)) {
             /* Blocked: clean up stale map entries, do not touch the counter. */
             established_map_del(orig_sip, orig_sport);
             established_map_del(repl_sip, repl_sport);
             return NFCT_CB_CONTINUE;
         }
         __u64 key_orig = make_established_key(orig_sip, orig_sport);
         __u8 val;
         int was_tracked = (bpf_map_lookup_elem(established_map_fd, &key_orig, &val) == 0);
 
         established_map_del(orig_sip, orig_sport);
         /* Drop any legacy reply-tuple entries left from older builds. */
         established_map_del(repl_sip, repl_sport);
 
         if (was_tracked)
             connection_count_adjust(orig_sip, -1);
     }
 
     return NFCT_CB_CONTINUE;
 }
 
 
 static void set_nonblock(int fd, int on)
 {
     int fl = fcntl(fd, F_GETFL);
     if (fl < 0)
         return;
     fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
     if (fcntl(fd, F_SETFL, fl) < 0)
         LOG_W("fcntl(O_NONBLOCK=%d): %s\n", on, strerror(errno));
 }

 static void *conntrack_thread(void *arg) {
     struct nfct_handle *handle = (struct nfct_handle *)arg;
     int epoll_fd, nfctfd;
     struct epoll_event ev, events[MAX_EVENTS];
 
     nfctfd = nfct_fd(handle);
 
     epoll_fd = epoll_create1(0);
     if (epoll_fd < 0) {
         LOG_E("epoll_create1 %s\n", strerror(errno));
         return NULL;
     }
     ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
     ev.data.fd = nfctfd;
     if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, nfctfd, &ev) < 0) {
         LOG_E("epoll_ctl %s\n", strerror(errno));
         close(epoll_fd);
         return NULL;
     }
     int udpfd = uh ? nfct_fd(uh) : -1;
     if (udpfd >= 0) {
         struct epoll_event uev = { .events = EPOLLIN | EPOLLERR | EPOLLHUP, .data.fd = udpfd };
         if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, udpfd, &uev) < 0) {
             LOG_W("UDP NAT reply mirror off: epoll_ctl %s\n", strerror(errno));
             udpfd = -1;
         }
     }
 
     /*
      * nfct_catch() loops on recv() until an error or NFCT_CB_STOP, so on a
      * blocking socket it never returns: the thread stayed inside whichever
      * handle fired first and the other one was never read again (no TCP
      * UPDATE/DESTROY, or no UDP NAT mirror inserts). Non-blocking, it drains
      * what is queued and returns -1/EAGAIN, so epoll serves both handles.
      */
     set_nonblock(nfctfd, 1);
     if (udpfd >= 0)
         set_nonblock(udpfd, 1);

     time_t last_recovery_dump = 0;
     unsigned long overflows_suppressed = 0;

     while (!exiting) {
         int n = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
         if (n < 0) {
             if (errno == EINTR) continue;
             LOG_E("epoll_wait %s\n", strerror(errno));
             break;
         }
         for (int i = 0; i < n; i++) {
             if (udpfd >= 0 && events[i].data.fd == udpfd) {
                 /* Lost events (ENOBUFS): the next full dump (TCP overflow
                  * recovery) re-adds live entries; a stale key only lets that
                  * exact 4-tuple through until LRU eviction. */
                 if (nfct_catch(uh) < 0 && errno != ENOBUFS && errno != EINTR &&
                     errno != EAGAIN && errno != EWOULDBLOCK) {
                     LOG_W("UDP NAT reply mirror stopped: nfct_catch %s\n", strerror(errno));
                     epoll_ctl(epoll_fd, EPOLL_CTL_DEL, udpfd, NULL);
                     udpfd = -1;
                 }
                 continue;
             }
             if (events[i].data.fd == nfctfd) {
                 int ret = nfct_catch(handle);
                 if (ret < 0 && errno == ENOBUFS) {
                     time_t now = time(NULL);
                     if (now - last_recovery_dump < RECOVERY_DUMP_MIN_INTERVAL_S) {
                         overflows_suppressed++;
                         continue;
                     }
                     LOG_W("Conntrack buffer overflow, recovering... (suppressed=%lu)\n",
                           overflows_suppressed);
                     overflows_suppressed = 0;
                     last_recovery_dump = now;
                     usleep(RECOVERY_DELAY_US);
                     if (current_buf_size < BUFFER_SIZE_MAX) {
                         current_buf_size *= 2;
                         set_socket_buffer_size(nfctfd, current_buf_size);
                     }
                     /* A dump reads its reply with nfct_catch semantics: it
                      * needs a blocking socket (the event socket has none of
                      * its own when the separate dump handle failed to open). */
                     if (!dh)
                         set_nonblock(nfctfd, 0);
                     if (nfct_query(dh ? dh : handle, NFCT_Q_DUMP, &ct_family) < 0) {
                         LOG_E("Recovery dump failed: %s\n", strerror(errno));
                     } else {
                         LOG_D("Recovery sync successful\n");
                     }
                     if (!dh)
                         set_nonblock(nfctfd, 1);
                     continue;
                 } else if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                     continue;   /* drained */
                 } else if (ret < 0) {
                     LOG_E("nfct_catch: %s\n", strerror(errno));
                     exiting = 1;
                     break;
                 }
             }
         }
     }
 
     close(epoll_fd);
     return NULL;
 }
 
 
 
/*
 * Flush ALL TCP conntrack entries.
 * Call this right before bpf_xdp_attach() to ensure the conntrack
 * table is clean when XDP starts and the dump has no stale entries.
 */
int flush_all_tcp_conntrack(void)
{
    struct nfct_handle *fh = nfct_open(CONNTRACK, 0);
    if (!fh) {
        LOG_E("nfct_open for flush_all: %s\n", strerror(errno));
        return -1;
    }

    struct nf_conntrack *ct = nfct_new();
    if (!ct) {
        LOG_E("nfct_new: %s\n", strerror(errno));
        nfct_close(fh);
        return -1;
    }

    /* Filter: only TCP, IPv4 */
    nfct_set_attr_u8(ct, ATTR_L3PROTO, AF_INET);
    nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_TCP);

    int ret = nfct_query(fh, NFCT_Q_FLUSH, ct);
    if (ret < 0 && errno != ENOENT) {
        LOG_W("nfct_query(FLUSH) for TCP: %s\n", strerror(errno));
        /* Non-fatal — fall back to per-IP purge or let is_ip_blocked() handle it */
    } else {
        LOG_I("Flushed all TCP conntrack entries\n");
    }

    nfct_destroy(ct);
    nfct_close(fh);
    return 0;
}

/*
 * tcp_loose=1 lets conntrack adopt every mid-stream ACK/PSH+ACK that reaches the
 * stack as a new ESTABLISHED entry (one NEW event per spoofed packet). sysctl.d
 * cannot set it if nf_conntrack loads after boot-time sysctl, so enforce it here,
 * after nfct_open has the module loaded.
 */
/* Returns the value found before enforcing (0/1), or -1 if it can't be read. */
static int enforce_tcp_loose_off(void)
{
    const char *path = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose";
    int cur = -1;
    FILE *f = fopen(path, "r");
    if (!f) {
        LOG_W("%s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fscanf(f, "%d", &cur) != 1)
        cur = -1;
    fclose(f);
    if (cur == 0) {
        tcp_loose_is_off = 1;
        return 0;
    }

    f = fopen(path, "w");
    if (!f || fputs("0\n", f) < 0 || fclose(f) != 0) {
        LOG_W("set %s=0 failed: %s\n", path, strerror(errno));
        tcp_loose_is_off = 0;
        return cur;
    }
    tcp_loose_is_off = 1;
    LOG_I("nf_conntrack_tcp_loose %d -> 0\n", cur);
    return cur;
}

/*
 * Before XDP attach. While tcp_loose was on, conntrack adopted mid-stream
 * packets (possibly spoofed) as ESTABLISHED; mirrored, those would get the
 * established fast path, so flush them. With tcp_loose already off every entry
 * came from a real handshake, and blocked sources are skipped by event_cb, so
 * a flush would only kill live NAT/forwarded sessions on every (re)start.
 */
void conntrack_prepare_start(void)
{
    /* nfct_open loads nf_conntrack, so the sysctl exists before it is read. */
    struct nfct_handle *fh = nfct_open(CONNTRACK, 0);
    int was = enforce_tcp_loose_off();
    if (fh)
        nfct_close(fh);
    if (was != 0)
        flush_all_tcp_conntrack();
    else
        LOG_I("nf_conntrack_tcp_loose already 0, keeping existing conntrack entries\n");
}

 int init_conntrack(int tcp_established_fd, int tcp_connection_fd, int block_ips_fd) {
     pthread_t ct_thread;
 
     LOG_D("Initializing conntrack map(%d,%d,%d)\n",
           tcp_established_fd, tcp_connection_fd, block_ips_fd);
 
     /* Events: no NEW group. event_cb only acts on ESTABLISHED (reached by an
      * UPDATE after the handshake; a NEW carrying ESTABLISHED is a loose
      * mid-stream pickup, which conntrack_saw_syn rejects) and on DESTROY.
      * Without a NEW listener ctnetlink does not even build those messages. */
     h = nfct_open(CONNTRACK, NF_NETLINK_CONNTRACK_UPDATE | NF_NETLINK_CONNTRACK_DESTROY);
     if (!h) {
         LOG_E("nfct_open %s\n", strerror(errno));
         return -1;
     }
     enforce_tcp_loose_off();

     /* Kernel-side socket filter: drop non-TCP events before they are queued
      * to us. Events are one message per skb, so the filter (which inspects
      * the first message) is exact for them. Dumps pack many entries per skb
      * and would be filtered wrongly, so they use a separate unfiltered handle. */
     {
         struct nfct_filter *flt = nfct_filter_create();
         if (flt) {
             nfct_filter_add_attr_u32(flt, NFCT_FILTER_L4PROTO, IPPROTO_TCP);
             if (nfct_filter_attach(nfct_fd(h), flt) < 0)
                 LOG_W("nfct_filter_attach (TCP only) failed: %s\n", strerror(errno));
             nfct_filter_destroy(flt);
         }
     }
     dh = nfct_open(CONNTRACK, 0);
     if (!dh)
         LOG_W("nfct_open (dump handle) %s, dumping on the event socket\n", strerror(errno));
 
     set_socket_buffer_size(nfct_fd(h), current_buf_size);
     if (dh)
         set_socket_buffer_size(nfct_fd(dh), current_buf_size);
     established_map_fd = tcp_established_fd;
     connection_map_fd  = tcp_connection_fd;
     block_ips_map_fd   = block_ips_fd;
 
     if (nfct_callback_register(h, NFCT_T_ALL, event_cb, NULL) < 0 ||
         (dh && nfct_callback_register(dh, NFCT_T_ALL, event_cb, NULL) < 0)) {
         LOG_E("nfct_callback_register %s\n", strerror(errno));
         if (dh) { nfct_close(dh); dh = NULL; }
         nfct_close(h);
         return -1;
     }
     struct nfct_handle *qh = dh ? dh : h;
     udp_nat_open();   /* before the dump: no window where a new flow is missed */
 
     LOG_D("Loading existing connections...\n");
 
     /* Mark that we're in the initial dump phase.
      * During this phase, event_cb uses BPF_NOEXIST to avoid double-counting. */
     initial_dump_complete = 0;
 
     int retry = 0;
     while (retry < MAX_RETRIES) {
         if (nfct_query(qh, NFCT_Q_DUMP, &ct_family) < 0) {
             if (errno == ENOBUFS) {
                 LOG_W("WARNING: Initial dump buffer overflow (attempt %d/%d)\n",
                       retry + 1, MAX_RETRIES);
                 retry++;
                 usleep(RECOVERY_DELAY_US);
                 current_buf_size *= 2;
                 set_socket_buffer_size(nfct_fd(qh), current_buf_size);
                 continue;
             }
             LOG_E("nfct_query %s\n", strerror(errno));
             if (dh) { nfct_close(dh); dh = NULL; }
             nfct_close(h);
             return -1;
         }
         break;
     }
 
     /* Initial dump complete — switch to normal mode */
     initial_dump_complete = 1;
     LOG_I("Conntrack initial dump complete, now monitoring live events\n");
 
     if (pthread_create(&ct_thread, NULL, conntrack_thread, h) != 0) {
         LOG_E("pthread_create %s\n", strerror(errno));
         if (dh) { nfct_close(dh); dh = NULL; }
         nfct_close(h);
         return -1;
     }
 
     return 0;
 }
 
 void close_conntrack() {
     if (uh) { nfct_close(uh); uh = NULL; }
     if (dh) { nfct_close(dh); dh = NULL; }
     if (h) nfct_close(h);
 }
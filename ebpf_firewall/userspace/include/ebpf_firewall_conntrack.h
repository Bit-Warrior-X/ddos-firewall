#ifndef EBPF_FIREWALL_CONNTRACK_H
#define EBPF_FIREWALL_CONNTRACK_H

#include <linux/types.h>

struct bpf_object;

int init_conntrack(int tcp_established_fd, int tcp_connection_map_fd, int block_ips_map_fd);
int flush_all_tcp_conntrack(void);
void conntrack_prepare_start(void);
/* udp_nat_reply map fd (or -1 when the kernel object lacks it); call before init_conntrack. */
void conntrack_set_udp_nat_map(int fd, int active_fd);

/*
 * When an IP is added to blocked_ips: drop its TCP conntrack entries in the
 * kernel, remove all tcp_established_map keys for that IP, and delete its
 * tcp_connection_map counter. Safe if map fds are negative (no-op for BPF maps).
 */
void clear_tracked_tcp_state_for_blocked_ip(int tcp_established_fd,
                                            int tcp_connection_map_fd,
                                            __u32 ip_net_order);

/*
 * Same as clear_tracked_tcp_state_for_blocked_ip for many IPs, with a single
 * pass over tcp_established_map. Sorts ips_net_order in place.
 */
void clear_tracked_tcp_state_for_blocked_ips(int tcp_established_fd,
                                             int tcp_connection_map_fd,
                                             __u32 *ips_net_order, size_t n);

/* After reloading blocked_ips from DB into the BPF map, sync kernel + BPF maps. */
int reconcile_blocked_ips_tracked_state(struct bpf_object *obj);

void close_conntrack();

#endif
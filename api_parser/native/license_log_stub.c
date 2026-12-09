#include <stdarg.h>
#include <ebpf_firewall_log.h>

/* ebpf_firewall_log.h declares the log threshold; Sparta defines it in
 * ebpf_firewall_log.c, which is not linked here. 0 drops every LOG_* line
 * before formatting, so the license module stays silent. Without this
 * definition _license_native fails to load (undefined symbol g_log_level). */
int g_log_level = 0;

/* Silence ebpf_firewall_utils LOG_* output when linked into api_parser. */
void func_print(int id, const char* fmt, ...)
{
    (void)id;
    (void)fmt;
    va_list args;
    va_start(args, fmt);
    va_end(args);
}

#include <compiler.h>
#include <kpmodule.h>
#include <linux/kallsyms.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <hook.h>

KPM_NAME("nethide");
KPM_VERSION("1.0.1");
KPM_LICENSE("GPL");
KPM_AUTHOR("noah");
KPM_DESCRIPTION("Kernel-level TCP/TCP6/UDP/UDP6 port and UNIX domain socket cloaker");

#define HIDE_UID_MIN 10000U
#define DBG_LIMIT 50
#define MAX_CUSTOM_PATTERNS 32
#define MAX_PAT_LEN 64

struct kp_seq_file {
	char *buf;
	unsigned long size;
	unsigned long from;
	unsigned long count;
};

/* Freestanding spinlock protecting custom_patterns across CTL0 and seq_show */
static volatile int g_lock = 0;

static inline void nethide_lock(void)
{
	while (__atomic_test_and_set(&g_lock, __ATOMIC_ACQUIRE)) {
		__asm__ volatile("yield" ::: "memory");
	}
}

static inline void nethide_unlock(void)
{
	__atomic_clear(&g_lock, __ATOMIC_RELEASE);
}

/* Built-in hidden TCP/UDP ports (host byte order) */
static const unsigned short default_ports[] = {
	27042, /* 0x69A2 - Frida Server */
	23946, /* 0x5D8A - IDA Pro */
	5555,  /* 0x15B3 - ADB over Wi-Fi (fixed from 0x13BA = 5050) */
	8080,  /* 0x1F90 - Local HTTP Proxy */
	8888,  /* 0x22B8 - Local Burp / Charles Proxy */
	0,
};

/* Built-in hidden UNIX domain socket Path keywords (case-insensitive) */
static const char *default_unix_patterns[] = {
	"frida",
	"magisk",
	"zygisk",
	"zn_zygote",
	"lspd",
	"riru",
	"xposed",
	"/data/adb/",
	NULL,
};

static char custom_patterns[MAX_CUSTOM_PATTERNS][MAX_PAT_LEN];
static unsigned short custom_ports[MAX_CUSTOM_PATTERNS]; /* >0 if pattern is a port rule */
static int custom_patterns_count = 0;
static int dbg_left = DBG_LIMIT;

static unsigned long sym_tcp4_seq_show;
static unsigned long sym_tcp6_seq_show;
static unsigned long sym_udp4_seq_show;
static unsigned long sym_udp6_seq_show;
static unsigned long sym_unix_seq_show;

/* ============================================================================
 * Freestanding string & parsing helpers
 * ============================================================================ */

static inline unsigned long my_strlen(const char *s)
{
	const char *p = s;
	if (!s)
		return 0;
	while (*p)
		p++;
	return (unsigned long)(p - s);
}

static inline int my_strcmp(const char *s1, const char *s2)
{
	while (*s1 && *s1 == *s2) {
		s1++;
		s2++;
	}
	return (unsigned char)*s1 - (unsigned char)*s2;
}

static inline int my_strncmp(const char *s1, const char *s2, unsigned long n)
{
	unsigned long i;
	for (i = 0; i < n; i++) {
		if (s1[i] != s2[i] || !s1[i] || !s2[i])
			return (unsigned char)s1[i] - (unsigned char)s2[i];
	}
	return 0;
}

static inline void my_strncpy(char *dst, const char *src, unsigned long n)
{
	unsigned long i;
	if (!dst || !src || !n)
		return;
	for (i = 0; i < n - 1 && src[i]; i++)
		dst[i] = src[i];
	dst[i] = 0;
}

static inline int is_space_ch(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline char to_lower_ch(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static int has_substr_ci(const char *s, unsigned long slen, const char *pat)
{
	unsigned long plen, i, j;

	if (!s || !pat)
		return 0;
	plen = my_strlen(pat);
	if (!plen || slen < plen)
		return 0;

	for (i = 0; i + plen <= slen; i++) {
		for (j = 0; j < plen; j++) {
			if (to_lower_ch(s[i + j]) != to_lower_ch(pat[j]))
				break;
		}
		if (j == plen)
			return 1;
	}
	return 0;
}

/* Parse ":XXXX", "0xXXXX", or decimal port ("28000") into 1..65535; returns 0 on failure */
static unsigned short parse_port_pattern(const char *s)
{
	unsigned int val = 0;
	unsigned long digits = 0;

	if (!s || !s[0])
		return 0;

	if (s[0] == ':' || (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))) {
		const char *p = (s[0] == ':') ? (s + 1) : (s + 2);
		if (!p[0])
			return 0;
		while (*p) {
			int hv = hex_val(*p++);
			if (hv < 0 || digits >= 4)
				return 0;
			val = (val << 4) | (unsigned int)hv;
			digits++;
		}
		return (val > 0 && val <= 65535U) ? (unsigned short)val : 0;
	}

	if (s[0] < '0' || s[0] > '9')
		return 0;
	while (*s) {
		if (*s < '0' || *s > '9')
			return 0;
		val = val * 10U + (unsigned int)(*s - '0');
		if (val > 65535U)
			return 0;
		s++;
	}
	return (val > 0) ? (unsigned short)val : 0;
}

/* ============================================================================
 * Clang LTO / CFI compatible kernel symbol lookup (Android 13-17, Linux 4.14-6.6)
 * Matches exact name, ".llvm.<digits/hex>", ".cfi", "$<hex>", ".<hex>"
 * Strictly rejects ".cfi_jt" jump-table stubs.
 * ============================================================================ */

struct sym_search_ctx {
	const char *target;
	unsigned long target_len;
	unsigned long found_addr;
};

static int is_hex_hash_tail(const char *s)
{
	unsigned long n = 0;
	while (s[n]) {
		if (hex_val(s[n]) >= 0) {
			n++;
			continue;
		}
		if (n >= 8 && my_strcmp(s + n, ".cfi") == 0)
			return 1;
		return 0;
	}
	return (n >= 8) ? 1 : 0;
}

static int is_llvm_tail(const char *tail)
{
	const char *p;
	unsigned long n = 0;
	if (my_strncmp(tail, ".llvm.", 6) != 0)
		return 0;
	p = tail + 6;
	while (p[n]) {
		if (hex_val(p[n]) >= 0) {
			n++;
			continue;
		}
		if (n > 0 && my_strcmp(p + n, ".cfi") == 0)
			return 1;
		return 0;
	}
	return (n > 0) ? 1 : 0;
}

static int sym_match_cb(void *data, const char *name, struct module *mod, unsigned long addr)
{
	struct sym_search_ctx *ctx = (struct sym_search_ctx *)data;
	const char *tail;
	(void)mod;

	if (!name || !addr)
		return 0;
	if (my_strncmp(name, ctx->target, ctx->target_len) != 0)
		return 0;

	tail = name + ctx->target_len;
	if (tail[0] == '\0' ||
	    is_llvm_tail(tail) ||
	    my_strcmp(tail, ".cfi") == 0 ||
	    ((tail[0] == '$' || tail[0] == '.') && is_hex_hash_tail(tail + 1))) {
		ctx->found_addr = addr;
		return 1;
	}
	return 0;
}

static unsigned long nethide_lookup_sym(const char *name)
{
	unsigned long addr;
	struct sym_search_ctx ctx;

	if (!name || !name[0])
		return 0;

	addr = kallsyms_lookup_name(name);
	if (addr)
		return addr;

	ctx.target = name;
	ctx.target_len = my_strlen(name);
	ctx.found_addr = 0;
	kallsyms_on_each_symbol(sym_match_cb, &ctx);
	return ctx.found_addr;
}

/* ============================================================================
 * Structured /proc/net/{tcp,tcp6,udp,udp6,unix} matching (zero false positives)
 * ============================================================================ */

static int port_is_hidden(unsigned short port)
{
	int i;
	int hit = 0;

	if (port == 0)
		return 0;

	for (i = 0; default_ports[i]; i++) {
		if (default_ports[i] == port)
			return 1;
	}

	nethide_lock();
	for (i = 0; i < custom_patterns_count; i++) {
		if (custom_ports[i] == port) {
			hit = 1;
			break;
		}
	}
	nethide_unlock();
	return hit;
}

static int unix_path_is_hidden(const char *path, unsigned long plen)
{
	int i;
	int hit = 0;

	if (!path || plen == 0)
		return 0;

	for (i = 0; default_unix_patterns[i]; i++) {
		if (has_substr_ci(path, plen, default_unix_patterns[i]))
			return 1;
	}

	nethide_lock();
	for (i = 0; i < custom_patterns_count; i++) {
		if (custom_ports[i] == 0 && has_substr_ci(path, plen, custom_patterns[i])) {
			hit = 1;
			break;
		}
	}
	nethide_unlock();
	return hit;
}

static int parse_proc_addr_port(const char *tok, unsigned long len,
				const char **ip_out, unsigned long *ip_len_out,
				unsigned short *port_out)
{
	unsigned long colon = 0;
	unsigned short port = 0;
	unsigned long i;

	while (colon < len && tok[colon] != ':')
		colon++;
	if (colon >= len || (colon != 8 && colon != 32))
		return -1;
	if (len - colon - 1 != 4)
		return -1;

	for (i = 0; i < 4; i++) {
		int hv = hex_val(tok[colon + 1 + i]);
		if (hv < 0)
			return -1;
		port = (unsigned short)((port << 4) | (unsigned short)hv);
	}

	*ip_out = tok;
	*ip_len_out = colon;
	*port_out = port;
	return 0;
}

static int is_proc_loopback_ip(const char *ip, unsigned long ip_len)
{
	unsigned long i;
	if (ip_len == 8) {
		/* Little-endian %08X IPv4 127.x.x.x -> trailing byte 0x7F */
		return (hex_val(ip[6]) == 7 && hex_val(ip[7]) == 15) ? 1 : 0;
	}
	if (ip_len == 32) {
		static const char v6_lo[] = "00000000000000000000000001000000";
		int is_v6 = 1;
		for (i = 0; i < 32; i++) {
			if (ip[i] != v6_lo[i]) {
				is_v6 = 0;
				break;
			}
		}
		if (is_v6)
			return 1;

		/* ::ffff:127.x.x.x */
		for (i = 0; i < 16; i++)
			if (ip[i] != '0')
				return 0;
		for (i = 16; i < 20; i++)
			if (hex_val(ip[i]) != 15)
				return 0;
		for (i = 20; i < 24; i++)
			if (ip[i] != '0')
				return 0;
		return (hex_val(ip[30]) == 7 && hex_val(ip[31]) == 15) ? 1 : 0;
	}
	return 0;
}

static int inet_line_is_sus(const char *line, unsigned long len)
{
	unsigned long i = 0;
	unsigned long f1_start, f2_start, f3_start;
	const char *lip = NULL, *rip = NULL;
	unsigned long lip_len = 0, rip_len = 0;
	unsigned short lport = 0, rport = 0;

	while (i < len && (line[i] == ' ' || line[i] == '\t'))
		i++;

	/* Field 1: "<sl>:" (skip header line) */
	f1_start = i;
	while (i < len && !is_space_ch(line[i]))
		i++;
	if (i <= f1_start || line[i - 1] != ':')
		return 0;

	/* Field 2: local_address -> always match hidden ports */
	while (i < len && (line[i] == ' ' || line[i] == '\t'))
		i++;
	f2_start = i;
	while (i < len && !is_space_ch(line[i]))
		i++;
	if (parse_proc_addr_port(line + f2_start, i - f2_start, &lip, &lip_len, &lport) != 0)
		return 0;
	if (port_is_hidden(lport))
		return 1;

	/* Field 3: rem_address -> match hidden port ONLY on loopback connections */
	while (i < len && (line[i] == ' ' || line[i] == '\t'))
		i++;
	f3_start = i;
	while (i < len && !is_space_ch(line[i]))
		i++;
	if (parse_proc_addr_port(line + f3_start, i - f3_start, &rip, &rip_len, &rport) == 0) {
		if (rport != 0 && is_proc_loopback_ip(rip, rip_len) && port_is_hidden(rport))
			return 1;
	}

	return 0;
}

static int unix_line_is_sus(const char *line, unsigned long len)
{
	unsigned long i = 0;
	unsigned long f1_start, end;
	int col;

	while (i < len && (line[i] == ' ' || line[i] == '\t'))
		i++;

	/* Field 1: "<hex_ptr>:" (skip header "Num RefCount ...") */
	f1_start = i;
	while (i < len && !is_space_ch(line[i]))
		i++;
	if (i <= f1_start || line[i - 1] != ':')
		return 0;

	/* Skip 6 fixed columns: RefCount Protocol Flags Type St Inode */
	for (col = 0; col < 6; col++) {
		while (i < len && (line[i] == ' ' || line[i] == '\t'))
			i++;
		if (i >= len || line[i] == '\n' || line[i] == '\r')
			return 0;
		while (i < len && !is_space_ch(line[i]))
			i++;
	}

	/* Field 8 (optional): Path */
	while (i < len && (line[i] == ' ' || line[i] == '\t'))
		i++;
	end = len;
	while (end > i && is_space_ch(line[end - 1]))
		end--;
	if (end <= i)
		return 0;

	return unix_path_is_hidden(line + i, end - i);
}

static void filter_net_seq_line(struct kp_seq_file *m, int is_unix)
{
	unsigned long start, end;
	int sus;

	/* Guard against seq_file overflow (m->count >= m->size means overflowed buffer) */
	if (!m || !m->buf || m->size == 0 || m->count < 2 || m->count >= m->size)
		return;

	end = m->count;
	if (m->buf[end - 1] == '\n')
		end--;
	start = end;
	while (start > 0 && m->buf[start - 1] != '\n')
		start--;

	if (start >= end)
		return;

	sus = is_unix ? unix_line_is_sus(m->buf + start, end - start)
		      : inet_line_is_sus(m->buf + start, end - start);
	if (!sus)
		return;

	m->count = start;

	if (dbg_left > 0) {
		dbg_left--;
		printk("nethide: CLOAKED_%s uid=%u len=%lu\n",
		       is_unix ? "UNIX" : "INET",
		       (unsigned int)current_uid(), end - start);
	}
}

static void before_net_show(hook_fargs2_t *args, void *udata)
{
	(void)args;
	(void)udata;
}

static void after_net_show(hook_fargs2_t *args, void *udata)
{
	unsigned int app_id = (unsigned int)current_uid() % 100000U;
	if (app_id < HIDE_UID_MIN)
		return;
	filter_net_seq_line((struct kp_seq_file *)args->arg0, udata != NULL ? 1 : 0);
}

static void reply_to_user(char *__user out_msg, int outlen, const char *msg)
{
	unsigned long len;
	if (!out_msg || outlen <= 0 || !msg)
		return;
	len = my_strlen(msg) + 1;
	if (len > (unsigned long)outlen)
		len = (unsigned long)outlen;
	compat_copy_to_user(out_msg, msg, (int)len);
}

static long nethide_ctl0(const char *args, char *__user out_msg, int outlen)
{
	char reply[128];
	reply[0] = 0;

	if (!args)
		return -1;

	if (my_strncmp(args, "add ", 4) == 0) {
		const char *p = args + 4;
		unsigned long len, copy_len, i;
		char clean[MAX_PAT_LEN];
		unsigned short port;
		int rc = -1;

		while (*p == ' ' || *p == '\t')
			p++;

		len = my_strlen(p);
		while (len > 0 && is_space_ch(p[len - 1]))
			len--;

		if (len > 0) {
			copy_len = len < (MAX_PAT_LEN - 1) ? len : (MAX_PAT_LEN - 1);
			for (i = 0; i < copy_len; i++)
				clean[i] = p[i];
			clean[copy_len] = 0;
			port = parse_port_pattern(clean);

			nethide_lock();
			/* Avoid duplicates */
			for (i = 0; i < (unsigned long)custom_patterns_count; i++) {
				if ((port > 0 && custom_ports[i] == port) ||
				    (port == 0 && custom_ports[i] == 0 && my_strcmp(custom_patterns[i], clean) == 0)) {
					rc = 0;
					break;
				}
			}
			if (rc != 0 && custom_patterns_count < MAX_CUSTOM_PATTERNS) {
				my_strncpy(custom_patterns[custom_patterns_count], clean, MAX_PAT_LEN);
				custom_ports[custom_patterns_count] = port;
				printk("nethide: [CTL] added pattern [%d]: '%s' (port=%u)\n",
				       custom_patterns_count, custom_patterns[custom_patterns_count],
				       (unsigned int)port);
				custom_patterns_count++;
				rc = 0;
			}
			nethide_unlock();

			if (rc == 0) {
				my_strncpy(reply, "SUCCESS: added net pattern\n", sizeof(reply));
				reply_to_user(out_msg, outlen, reply);
				return 0;
			}
		}
		return -1;
	} else if (my_strncmp(args, "clear", 5) == 0) {
		nethide_lock();
		custom_patterns_count = 0;
		nethide_unlock();
		printk("nethide: [CTL] cleared all custom net patterns\n");
		my_strncpy(reply, "SUCCESS: cleared net patterns\n", sizeof(reply));
		reply_to_user(out_msg, outlen, reply);
		return 0;
	} else if (my_strncmp(args, "list", 4) == 0) {
		int i;
		nethide_lock();
		printk("nethide: [CTL] active custom net patterns (%d):\n", custom_patterns_count);
		for (i = 0; i < custom_patterns_count; i++) {
			printk("nethide:   [%d] '%s' (port=%u)\n",
			       i, custom_patterns[i], (unsigned int)custom_ports[i]);
		}
		nethide_unlock();
		my_strncpy(reply, "SUCCESS: net patterns logged to dmesg\n", sizeof(reply));
		reply_to_user(out_msg, outlen, reply);
		return 0;
	}

	return -1;
}

static long nethide_init(const char *args, const char *event, void *__user reserved)
{
	(void)args;
	(void)reserved;
	printk("nethide: init v1.0.1 event=%s\n", event ? event : "null");

	sym_tcp4_seq_show = nethide_lookup_sym("tcp4_seq_show");
	sym_tcp6_seq_show = nethide_lookup_sym("tcp6_seq_show");
	sym_udp4_seq_show = nethide_lookup_sym("udp4_seq_show");
	sym_udp6_seq_show = nethide_lookup_sym("udp6_seq_show");
	sym_unix_seq_show = nethide_lookup_sym("unix_seq_show");

	if (sym_tcp4_seq_show && hook_wrap2((void *)sym_tcp4_seq_show, before_net_show, after_net_show, NULL) == HOOK_NO_ERR)
		printk("nethide: hooked tcp4_seq_show\n");
	else
		sym_tcp4_seq_show = 0;

	if (sym_tcp6_seq_show && hook_wrap2((void *)sym_tcp6_seq_show, before_net_show, after_net_show, NULL) == HOOK_NO_ERR)
		printk("nethide: hooked tcp6_seq_show\n");
	else
		sym_tcp6_seq_show = 0;

	if (sym_udp4_seq_show && hook_wrap2((void *)sym_udp4_seq_show, before_net_show, after_net_show, NULL) == HOOK_NO_ERR)
		printk("nethide: hooked udp4_seq_show\n");
	else
		sym_udp4_seq_show = 0;

	if (sym_udp6_seq_show && hook_wrap2((void *)sym_udp6_seq_show, before_net_show, after_net_show, NULL) == HOOK_NO_ERR)
		printk("nethide: hooked udp6_seq_show\n");
	else
		sym_udp6_seq_show = 0;

	if (sym_unix_seq_show && hook_wrap2((void *)sym_unix_seq_show, before_net_show, after_net_show, (void *)1) == HOOK_NO_ERR)
		printk("nethide: hooked unix_seq_show\n");
	else
		sym_unix_seq_show = 0;

	printk("nethide: init done (tcp4=%d tcp6=%d udp4=%d udp6=%d unix=%d)\n",
	       sym_tcp4_seq_show != 0, sym_tcp6_seq_show != 0,
	       sym_udp4_seq_show != 0, sym_udp6_seq_show != 0,
	       sym_unix_seq_show != 0);
	return 0;
}

static long nethide_exit(void *__user reserved)
{
	(void)reserved;
	printk("nethide: exit - unhooking net wrappers\n");

	if (sym_tcp4_seq_show) {
		hook_unwrap((void *)sym_tcp4_seq_show, before_net_show, after_net_show);
		sym_tcp4_seq_show = 0;
	}
	if (sym_tcp6_seq_show) {
		hook_unwrap((void *)sym_tcp6_seq_show, before_net_show, after_net_show);
		sym_tcp6_seq_show = 0;
	}
	if (sym_udp4_seq_show) {
		hook_unwrap((void *)sym_udp4_seq_show, before_net_show, after_net_show);
		sym_udp4_seq_show = 0;
	}
	if (sym_udp6_seq_show) {
		hook_unwrap((void *)sym_udp6_seq_show, before_net_show, after_net_show);
		sym_udp6_seq_show = 0;
	}
	if (sym_unix_seq_show) {
		hook_unwrap((void *)sym_unix_seq_show, before_net_show, after_net_show);
		sym_unix_seq_show = 0;
	}

	printk("nethide: exit done\n");
	return 0;
}

KPM_INIT(nethide_init);
KPM_CTL0(nethide_ctl0);
KPM_EXIT(nethide_exit);

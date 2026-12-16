#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <hook.h>

KPM_NAME("nethide");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("noah");
KPM_DESCRIPTION("Kernel-level TCP/TCP6 port and UNIX domain socket cloaker");

#define HIDE_UID_MIN 10000
#define DBG_LIMIT 50
#define MAX_CUSTOM_PATTERNS 32
#define MAX_PAT_LEN 64

struct kp_seq_file {
	char *buf;
	unsigned long size;
	unsigned long from;
	unsigned long count;
};

static const char *default_net_patterns[] = {
	":69A2", // Port 27042 (Frida)
	":5D8A", // Port 23946 (IDA Pro)
	":13BA", // Port 5555 (ADB over Wi-Fi)
	":1F90", // Port 8080 (Proxy)
	":22B8", // Port 8888 (Proxy)
	"frida",
	"magisk",
	"zygisk",
	"lspd",
	"riru",
	"xposed",
	NULL,
};

static char custom_patterns[MAX_CUSTOM_PATTERNS][MAX_PAT_LEN];
static int custom_patterns_count = 0;
static int dbg_left = DBG_LIMIT;

static unsigned long sym_tcp4_seq_show;
static unsigned long sym_tcp6_seq_show;
static unsigned long sym_unix_seq_show;

static inline unsigned long my_strlen(const char *s)
{
	volatile const char *p = s;
	unsigned long len = 0;
	if (!s)
		return 0;
	while (*p++)
		len++;
	return len;
}

static inline int my_strncmp(const char *s1, const char *s2, unsigned long n)
{
	volatile const char *p1 = s1;
	volatile const char *p2 = s2;
	unsigned long i;
	for (i = 0; i < n; i++) {
		if (p1[i] != p2[i] || !p1[i] || !p2[i])
			return (unsigned char)p1[i] - (unsigned char)p2[i];
	}
	return 0;
}

static inline void my_strncpy(char *dst, const char *src, unsigned long n)
{
	volatile char *d = dst;
	volatile const char *s = src;
	unsigned long i;
	if (!dst || !src || !n)
		return;
	for (i = 0; i < n - 1 && s[i]; i++)
		d[i] = s[i];
	d[i] = 0;
}

static int has_substr(const char *s, unsigned long slen, const char *pat)
{
	unsigned long plen, i, j;

	if (!s || !pat)
		return 0;
	plen = my_strlen(pat);
	if (!plen || slen < plen)
		return 0;

	for (i = 0; i + plen <= slen; i++) {
		for (j = 0; j < plen; j++) {
			if (s[i + j] != pat[j])
				break;
		}
		if (j == plen)
			return 1;
	}
	return 0;
}

static int net_line_is_sus(const char *s, unsigned long len)
{
	int i;

	for (i = 0; default_net_patterns[i]; i++) {
		if (has_substr(s, len, default_net_patterns[i]))
			return 1;
	}

	for (i = 0; i < custom_patterns_count; i++) {
		if (has_substr(s, len, custom_patterns[i]))
			return 1;
	}

	return 0;
}

static void filter_net_seq_line(struct kp_seq_file *m)
{
	unsigned long start, end;

	if (!m || !m->buf || m->count < 2)
		return;

	end = m->count;
	if (m->buf[end - 1] == 0x0a)
		end--;
	start = end;
	while (start > 0 && m->buf[start - 1] != 0x0a)
		start--;

	if (start >= end)
		return;

	if (!net_line_is_sus(m->buf + start, end - start))
		return;

	m->count = start;

	if (dbg_left > 0) {
		dbg_left--;
		printk("nethide: CLOAKED_NET uid=%u len=%lu\n",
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
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	filter_net_seq_line((struct kp_seq_file *)args->arg0);
}

static long nethide_ctl0(const char *args, char *__user out_msg, int outlen)
{
	char reply[128];
	reply[0] = 0;

	if (!args)
		return -1;

	if (my_strncmp(args, "add ", 4) == 0) {
		const char *p = args + 4;
		unsigned long len;
		unsigned long i;

		while (*p == 0x20 || *p == 0x09)
			p++;

		len = my_strlen(p);
		while (len > 0 && (p[len - 1] == 0x20 || p[len - 1] == 0x0a || p[len - 1] == 0x0d || p[len - 1] == 0x09))
			len--;

		if (len > 0 && custom_patterns_count < MAX_CUSTOM_PATTERNS) {
			unsigned long copy_len = len < (MAX_PAT_LEN - 1) ? len : (MAX_PAT_LEN - 1);
			for (i = 0; i < copy_len; i++)
				custom_patterns[custom_patterns_count][i] = p[i];
			custom_patterns[custom_patterns_count][copy_len] = 0;

			printk("nethide: [CTL] added pattern [%d]: '%s'\n",
			       custom_patterns_count, custom_patterns[custom_patterns_count]);
			custom_patterns_count++;

			if (out_msg && outlen > 0) {
				my_strncpy(reply, "SUCCESS: added net pattern\n", sizeof(reply));
				compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
			}
			return 0;
		}
		return -1;
	} else if (my_strncmp(args, "clear", 5) == 0) {
		custom_patterns_count = 0;
		printk("nethide: [CTL] cleared all custom net patterns\n");
		if (out_msg && outlen > 0) {
			my_strncpy(reply, "SUCCESS: cleared net patterns\n", sizeof(reply));
			compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
		}
		return 0;
	} else if (my_strncmp(args, "list", 4) == 0) {
		int i;
		printk("nethide: [CTL] active custom net patterns (%d):\n", custom_patterns_count);
		for (i = 0; i < custom_patterns_count; i++) {
			printk("nethide:   [%d] '%s'\n", i, custom_patterns[i]);
		}
		if (out_msg && outlen > 0) {
			my_strncpy(reply, "SUCCESS: net patterns logged to dmesg\n", sizeof(reply));
			compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
		}
		return 0;
	}

	return -1;
}

static long nethide_init(const char *args, const char *event, void *__user reserved)
{
	printk("nethide: init v1.0.0 event=%s\n", event ? event : "null");

	sym_tcp4_seq_show = kallsyms_lookup_name("tcp4_seq_show");
	sym_tcp6_seq_show = kallsyms_lookup_name("tcp6_seq_show");
	sym_unix_seq_show = kallsyms_lookup_name("unix_seq_show");

	if (sym_tcp4_seq_show) {
		hook_wrap2((void *)sym_tcp4_seq_show, (void *)before_net_show, (void *)after_net_show, NULL);
		printk("nethide: hooked tcp4_seq_show\n");
	}
	if (sym_tcp6_seq_show) {
		hook_wrap2((void *)sym_tcp6_seq_show, (void *)before_net_show, (void *)after_net_show, NULL);
		printk("nethide: hooked tcp6_seq_show\n");
	}
	if (sym_unix_seq_show) {
		hook_wrap2((void *)sym_unix_seq_show, (void *)before_net_show, (void *)after_net_show, NULL);
		printk("nethide: hooked unix_seq_show\n");
	}

	printk("nethide: init done (ports & sockets cloaking active)\n");
	return 0;
}

static long nethide_exit(void *__user reserved)
{
	printk("nethide: exit - unhooking net wrappers\n");

	if (sym_tcp4_seq_show)
		hook_unwrap((void *)sym_tcp4_seq_show, (void *)before_net_show, (void *)after_net_show);
	if (sym_tcp6_seq_show)
		hook_unwrap((void *)sym_tcp6_seq_show, (void *)before_net_show, (void *)after_net_show);
	if (sym_unix_seq_show)
		hook_unwrap((void *)sym_unix_seq_show, (void *)before_net_show, (void *)after_net_show);

	printk("nethide: exit done\n");
	return 0;
}

KPM_INIT(nethide_init);
KPM_CTL0(nethide_ctl0);
KPM_EXIT(nethide_exit);

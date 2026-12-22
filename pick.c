// pick.c — Nextin 入口自动优选 (pure C, no SDK headers; injected into Nextin by TrollFools)
//
// On app start: wait a little, read Documents/nextin-pick.json, scan own memory for candidate
// IPv4:144xx / entry domains / provider DoH URL, resolve domains via public DNS and private DoH,
// TCP-probe the sample ports, pick the fastest entry, optionally update the Gist, write
// Documents/nextin-pick-result.json and show a UIAlert with the result.
//
// Manual run: drop an empty file Documents/nextin-pick.once (it is consumed once).

typedef unsigned char      uint8_t;
typedef unsigned short     uint16_t;
typedef unsigned int       uint32_t;
typedef unsigned long      uintptr_t;
typedef unsigned long      size_t;
typedef long long          int64_t;
typedef unsigned long long uint64_t;
typedef signed char        BOOL;
typedef int                kern_return_t;
typedef unsigned int       mach_port_t;
typedef unsigned long long mach_vm_address_t;
typedef unsigned long long mach_vm_size_t;
typedef unsigned int       vm_prot_t;
typedef int                vm_region_flavor_t;
typedef int                mach_msg_type_number_t;

#define KERN_SUCCESS 0
#define VM_PROT_READ 1
#define VM_REGION_BASIC_INFO_64 9
#define VM_REGION_BASIC_INFO_COUNT_64 9
#define MACH_PORT_NULL 0

typedef struct {
    vm_prot_t   protection;
    vm_prot_t   max_protection;
    unsigned int inheritance;
    int         shared;
    int         reserved;
    unsigned long long offset;
    int         behavior;
    unsigned short user_wired_count;
} vm_region_basic_info_64;

// ---- libSystem ----
extern mach_port_t mach_task_self_;
extern kern_return_t mach_vm_region(mach_port_t, mach_vm_address_t *, mach_vm_size_t *,
                                    vm_region_flavor_t, void *, mach_msg_type_number_t *,
                                    mach_port_t *);
extern kern_return_t mach_vm_read_overwrite(mach_port_t, mach_vm_address_t, mach_vm_size_t,
                                            mach_vm_address_t, mach_vm_size_t *);
extern kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);

extern int    open(const char *, int, ...);
extern int    close(int);
extern long   read(int, void *, size_t);
extern long   write(int, const void *, size_t);
extern int    unlink(const char *);
extern int    access(const char *, int);
extern char  *getenv(const char *);
extern unsigned int sleep(unsigned int);
extern void  *memmem(const void *, size_t, const void *, size_t);
extern size_t strlen(const char *);
extern void  *malloc(size_t);
extern void   free(void *);
extern int    snprintf(char *, size_t, const char *, ...);
extern int    pthread_create(unsigned long *, const void *, void *(*)(void *), void *);
extern int    pthread_detach(unsigned long);
extern int    getpid(void);
extern long   time(long *);
extern int    memcmp(const void *, const void *, size_t);
extern int    strcmp(const char *, const char *);
extern void  *memcpy(void *, const void *, size_t);
extern void  *memmove(void *, const void *, size_t);
extern void  *memset(void *, int, size_t);
extern int   *__error(void);

struct pk_sockaddr_in { uint8_t sin_len; uint8_t sin_family; uint16_t sin_port; uint32_t sin_addr; char sin_zero[8]; };
struct pk_pollfd { int fd; short events; short revents; };
struct pk_timespec { long tv_sec; long tv_nsec; };
extern int      socket(int, int, int);
extern int      connect(int, const void *, unsigned int);
extern int      sendto(int, const void *, size_t, int, const void *, unsigned int);
extern long     recvfrom(int, void *, size_t, int, void *, unsigned int *);
extern int      poll(struct pk_pollfd *, unsigned int, int);
extern int      getsockopt(int, int, int, void *, unsigned int *);
extern int      fcntl(int, int, ...);
extern int      clock_gettime(int, struct pk_timespec *);
extern uint16_t htons(uint16_t);

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define F_SETFL 4
#define O_NONBLOCK 4
#define POLLIN 1
#define POLLOUT 4
#define POLLERR 8
#define POLLHUP 16
#define SOL_SOCKET 0xffff
#define SO_ERROR 0x1007
#define CLOCK_MONOTONIC 6
#define EINPROGRESS 36

#define PK_O_RDONLY 0
#define PK_O_WRONLY 1
#define PK_O_CREAT 512
#define PK_O_APPEND 8
#define PK_O_TRUNC 0x400

// ---- objc runtime / Foundation / UIKit / libdispatch ----
typedef void *pk_id;
typedef void *pk_sel;
extern pk_id objc_getClass(const char *);
extern pk_sel sel_registerName(const char *);
extern void *objc_msgSend(void);
extern signed char class_addMethod(void *, void *, void *, const char *);
typedef void (*pk_dispatch_async_f_t)(void *, void *, void (*)(void *));
typedef void *(*pk_dispatch_get_main_queue_t)(void);
extern void *dlsym(void *, const char *);
extern void *dlopen(const char *, int);
#define PK_RTLD_DEFAULT ((void *)-2)
#define PK_RTLD_NOW 2
#define PK_RTLD_GLOBAL 8

// ---- limits ----
#define PK_MAX_CAND 128
#define PK_MAX_DOM 20
#define PK_MAX_PORTS 8
#define PK_MAX_DOH 4
#define PK_SAMPLES 4

typedef struct {
    char ip[24];
    int  hits;
    int  from_mem;
    int  from_dns;
    int  valid;
    int  lat[PK_MAX_PORTS];
    int  score;
} PkCand;

static PkCand g_cands[PK_MAX_CAND];
static int g_ncand;
static char g_doms[PK_MAX_DOM][128];
static int  g_domhits[PK_MAX_DOM];
static int g_ndom;
static char g_doh[PK_MAX_DOH][320];
static int g_ndoh;

static char g_home[700];
static char g_token[200];
static char g_gist[128];
static char g_gistfile[96];
static int  g_ports[PK_MAX_PORTS] = {14433, 14442, 14452};
static int  g_nports = 3;
static int  g_timeout_ms = 1500;
static int  g_samples = 3;
static int  g_interval_min = 30;
static int  g_gist_busy = 0;
static long g_last_dur = 0;
static int  g_do_scan = 1;   /* 本轮是否扫内存 */
static int  g_do_dns = 1;    /* 本轮是否做 DNS 解析 */
static int  g_test_all_ports = 1;
static int  g_progress = 0;
static int  g_auto = 1;
static int  g_dodoh = 1;

static char g_msg[900];
static char g_result[16000];
static char g_status[256] = "就绪";
static char g_detail[6000];
static char g_best_ip[24];
static volatile int g_running = 0;
static void pk_request_refresh(void);
static char g_gist_status[48] = "skip";

// ---- log ----
static void pk_log(const char *line) {
    char path[900];
    if (!g_home[0]) return;
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick.log", g_home);
    int fd = open(path, PK_O_WRONLY | PK_O_CREAT | PK_O_APPEND, 0600);
    if (fd < 0) return;
    char buf[1400];
    int n = snprintf(buf, sizeof(buf), "[%ld] %s\n", time(0), line);
    if (n > 0) write(fd, buf, (size_t)n);
    close(fd);
}

static int pk_read_file(const char *path, char *buf, int cap) {
    int fd = open(path, PK_O_RDONLY, 0);
    if (fd < 0) return -1;
    int total = 0;
    while (total < cap - 1) {
        long n = read(fd, buf + total, (size_t)(cap - 1 - total));
        if (n <= 0) break;
        total += (int)n;
    }
    close(fd);
    buf[total] = 0;
    return total;
}

static void pk_write_file(const char *name, const char *data, int len) {
    char path[900];
    snprintf(path, sizeof(path), "%s/Documents/%s", g_home, name);
    int fd = open(path, PK_O_WRONLY | PK_O_CREAT | PK_O_TRUNC, 0600);
    if (fd < 0) return;
    int off = 0;
    while (off < len) {
        long n = write(fd, data + off, (size_t)(len - off));
        if (n <= 0) break;
        off += (int)n;
    }
    close(fd);
}

// ---- tiny flat JSON helpers ----
static const char *pk_find_key(const char *buf, const char *key) {
    size_t bl = strlen(buf);
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    size_t pl = strlen(pat);
    size_t pos = 0;
    while (pos + pl <= bl) {
        const char *p = (const char *)memmem(buf + pos, bl - pos, pat, pl);
        if (!p) return 0;
        const char *q = p + pl;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        if (*q == ':') {
            q++;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
            return q;
        }
        pos = (size_t)(p - buf) + pl;
    }
    return 0;
}

static int pk_json_str(const char *buf, const char *key, char *out, int cap) {
    const char *q = pk_find_key(buf, key);
    if (!q || *q != '"') return 0;
    q++;
    int n = 0;
    while (*q && *q != '"') {
        if (*q == '\\' && q[1]) q++;
        if (n < cap - 1) out[n++] = *q;
        q++;
    }
    out[n] = 0;
    return 1;
}

static int pk_json_int(const char *buf, const char *key, int def) {
    const char *q = pk_find_key(buf, key);
    if (!q) return def;
    int neg = 0, v = 0, any = 0;
    if (*q == '-') { neg = 1; q++; }
    while (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; any = 1; }
    if (!any) return def;
    return neg ? -v : v;
}

static long pk_json_long(const char *buf, const char *key, long def) {
    const char *q = pk_find_key(buf, key);
    if (!q) return def;
    int neg = 0; long v = 0; int any = 0;
    if (*q == '-') { neg = 1; q++; }
    while (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; any = 1; }
    if (!any) return def;
    return neg ? -v : v;
}

static int pk_json_bool(const char *buf, const char *key, int def) {
    const char *q = pk_find_key(buf, key);
    if (!q) return def;
    if (q[0] == 't') return 1;
    if (q[0] == 'f') return 0;
    return def;
}

static void pk_parse_ports(const char *buf) {
    const char *q = pk_find_key(buf, "ports");
    if (!q || *q != '[') return;
    q++;
    int n = 0;
    while (*q && *q != ']' && n < PK_MAX_PORTS) {
        while (*q == ' ' || *q == ',' || *q == '\r' || *q == '\n' || *q == '\t') q++;
        if (*q < '0' || *q > '9') break;
        int v = 0;
        while (*q >= '0' && *q <= '9') { v = v * 10 + (*q - '0'); q++; }
        if (v > 0 && v < 65536) g_ports[n++] = v;
    }
    if (n > 0) g_nports = n;
}

// ---- address helpers ----
static int pk_parse_ip(const char *ip, unsigned o[4]) {
    int k = 0; unsigned cur = 0; int dig = 0;
    for (const char *p = ip; ; p++) {
        char c = *p;
        if (c >= '0' && c <= '9') { cur = cur * 10 + (unsigned)(c - '0'); dig++; if (cur > 255 || dig > 3) return 0; }
        else if (c == '.' || c == 0) {
            if (dig == 0 || k > 3) return 0;
            o[k++] = cur; cur = 0; dig = 0;
            if (c == 0) break;
        } else return 0;
    }
    return k == 4;
}

static int pk_valid_public_ip(const unsigned o[4]) {
    unsigned a = o[0], b = o[1];
    if (a == 0 || a >= 224) return 0;
    if (a == 10 || a == 127) return 0;
    if (a == 192 && b == 168) return 0;
    if (a == 172 && b >= 16 && b <= 31) return 0;
    if (a == 169 && b == 254) return 0;
    if (a == 198 && (b == 18 || b == 19)) return 0;
    if (a == 100 && b >= 64 && b <= 127) return 0;
    return 1;
}

// ---- candidate / domain / doh lists ----
static int pk_add_cand(const char *ip) {
    for (int i = 0; i < g_ncand; i++) if (!strcmp(g_cands[i].ip, ip)) return i;
    if (g_ncand >= PK_MAX_CAND) return -1;
    PkCand *c = &g_cands[g_ncand];
    memset(c, 0, sizeof(*c));
    snprintf(c->ip, sizeof(c->ip), "%s", ip);
    for (int p = 0; p < PK_MAX_PORTS; p++) c->lat[p] = -1;
    c->score = -1;
    return g_ncand++;
}

static void pk_add_dns_ip(const char *ip, int from_mem) {
    unsigned o[4];
    if (!pk_parse_ip(ip, o) || !pk_valid_public_ip(o)) return;
    int idx = pk_add_cand(ip);
    if (idx < 0) return;
    if (from_mem) g_cands[idx].from_mem = 1; else g_cands[idx].from_dns = 1;
}

static void pk_add_domain(const char *dom) {
    int l = (int)strlen(dom);
    if (l < 8 || l > 120) return;
    for (int i = 0; i < l; i++) {
        char c = dom[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return;
    }
    if (!memmem(dom, (size_t)l, ".llguanglisf.com", 16) && !memmem(dom, (size_t)l, ".ytcloud01.cc", 13)) return;
    for (int i = 0; i < g_ndom; i++) if (!strcmp(g_doms[i], dom)) { g_domhits[i]++; return; }
    if (g_ndom < PK_MAX_DOM) { snprintf(g_doms[g_ndom], sizeof(g_doms[0]), "%s", dom); g_domhits[g_ndom++] = 1; }
}

static void pk_add_doh(const char *url) {
    int l = (int)strlen(url);
    if (l < 24 || l > 300) return;
    if (!memmem(url, (size_t)l, "/api-v2/", 8) && !memmem(url, (size_t)l, "/dns-query", 10)) return;
    for (int i = 0; i < g_ndoh; i++) if (!strcmp(g_doh[i], url)) return;
    if (g_ndoh < PK_MAX_DOH) snprintf(g_doh[g_ndoh++], sizeof(g_doh[0]), "%s", url);
}

// ---- DNS ----
static int pk_dns_build(const char *name, int qtype, uint8_t *pkt) {
    int id = (int)((time(0) ^ getpid()) & 0xffff);
    memset(pkt, 0, 12);
    pkt[0] = (uint8_t)(id >> 8); pkt[1] = (uint8_t)id;
    pkt[2] = 0x01; pkt[3] = 0x00; pkt[5] = 1;
    int o = 12;
    const char *p = name;
    while (*p) {
        const char *d = p;
        while (*d && *d != '.') d++;
        int len = (int)(d - p);
        if (len <= 0 || len > 63 || o + len + 8 > 500) return -1;
        pkt[o++] = (uint8_t)len;
        memcpy(pkt + o, p, (size_t)len);
        o += len;
        p = (*d == '.') ? d + 1 : d;
    }
    pkt[o++] = 0;
    pkt[o++] = (uint8_t)(qtype >> 8); pkt[o++] = (uint8_t)qtype;
    pkt[o++] = 0; pkt[o++] = 1;
    return o;
}

static int pk_dns_skipname(const uint8_t *d, int len, int o) {
    int guard = 0;
    while (o >= 0 && o < len && guard++ < 256) {
        uint8_t l = d[o];
        if (l == 0) return o + 1;
        if ((l & 0xc0) == 0xc0) return o + 2;
        o += 1 + l;
    }
    return -1;
}

static int pk_dns_decode_name(const uint8_t *d, int len, int o, char *out, int cap) {
    int tl = 0, jumped = 0, guard = 0, endpos = -1;
    while (o >= 0 && o < len && guard++ < 128) {
        uint8_t l = d[o];
        if (l == 0) { if (!jumped) endpos = o + 1; break; }
        if ((l & 0xc0) == 0xc0) {
            if (o + 1 >= len) return -1;
            if (!jumped) endpos = o + 2;
            jumped = 1;
            o = ((l & 0x3f) << 8) | d[o + 1];
            continue;
        }
        if (tl + l + 2 >= cap) return -1;
        if (tl > 0) out[tl++] = '.';
        memcpy(out + tl, d + o + 1, l);
        tl += l;
        o += 1 + l;
    }
    out[tl] = 0;
    return tl > 0 ? (jumped ? endpos : o) : -1;
}

// parse answer section; returns #A records, fills cname if present (first CNAME target)
static int pk_dns_parse(const uint8_t *d, int len, char ipout[][24], int maxout, char *cname, int ccap) {
    int n = 0;
    if (len < 12) return 0;
    if (cname && ccap > 0) cname[0] = 0;
    int an = (d[6] << 8) | d[7];
    int qd = (d[4] << 8) | d[5];
    int o = 12;
    for (int i = 0; i < qd; i++) {
        o = pk_dns_skipname(d, len, o);
        if (o < 0 || o + 4 > len) return 0;
        o += 4;
    }
    for (int i = 0; i < an && o >= 0 && o + 10 <= len; i++) {
        int no = pk_dns_skipname(d, len, o);
        if (no < 0 || no + 10 > len) break;
        int type = (d[no] << 8) | d[no + 1];
        int rdl = (d[no + 8] << 8) | d[no + 9];
        int rdo = no + 10;
        if (rdo + rdl > len) break;
        if (type == 1 && rdl == 4 && n < maxout) {
            snprintf(ipout[n], 24, "%u.%u.%u.%u", d[rdo], d[rdo + 1], d[rdo + 2], d[rdo + 3]);
            n++;
        } else if (type == 5 && cname && ccap > 0 && cname[0] == 0) {
            pk_dns_decode_name(d, len, rdo, cname, ccap);
        }
        o = rdo + rdl;
    }
    return n;
}

static int pk_public_dns(const char *name, int depth) {
    if (depth > 3) return 0;
    static const char *srvs[2] = {"223.5.5.5", "119.29.29.29"};
    int total = 0;
    for (int s = 0; s < 2 && total == 0; s++) {
        uint8_t pkt[512];
        int pl = pk_dns_build(name, 1, pkt);
        if (pl < 0) return 0;
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) continue;
        struct pk_sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_len = sizeof(sa); sa.sin_family = AF_INET; sa.sin_port = htons(53);
        unsigned o[4];
        if (!pk_parse_ip(srvs[s], o)) { close(fd); continue; }
        sa.sin_addr = o[0] | (o[1] << 8) | (o[2] << 16) | (o[3] << 24);
        sendto(fd, pkt, (size_t)pl, 0, &sa, sizeof(sa));
        struct pk_pollfd pf;
        pf.fd = fd; pf.events = POLLIN; pf.revents = 0;
        uint8_t rbuf[1024];
        if (poll(&pf, 1, 2500) > 0) {
            long n = recvfrom(fd, rbuf, sizeof(rbuf), 0, 0, 0);
            if (n > 12) {
                char ips[8][24]; char cname[128];
                int got = pk_dns_parse(rbuf, (int)n, ips, 8, cname, sizeof(cname));
                for (int i = 0; i < got; i++) { pk_add_dns_ip(ips[i], 0); total++; }
                if (got == 0 && cname[0] && depth < 3) {
                    close(fd); fd = -1;
                    total += pk_public_dns(cname, depth + 1);
                }
            }
        }
        if (fd >= 0) close(fd);
    }
    return total;
}

// ---- memory scan ----
static void pk_scan_ipv4(const uint8_t *b, size_t n) {
    for (size_t i = 0; i + 12 < n; i++) {
        uint8_t c = b[i];
        if (c < '0' || c > '9') continue;
        if (i > 0) {
            uint8_t p = b[i - 1];
            if ((p >= '0' && p <= '9') || p == '.' || p == '-') continue;
        }
        size_t pos = i; unsigned oct[4]; int ok = 0;
        for (int k = 0; k < 4; k++) {
            unsigned val = 0; int dig = 0;
            while (pos < n && b[pos] >= '0' && b[pos] <= '9' && dig < 3) { val = val * 10 + (unsigned)(b[pos] - '0'); pos++; dig++; }
            if (dig == 0 || val > 255) break;
            if (pos < n && b[pos] >= '0' && b[pos] <= '9') break;
            oct[k] = val;
            if (k < 3) { if (pos < n && b[pos] == '.') pos++; else break; }
            else ok = 1;
        }
        if (!ok) continue;
        if (pos >= n || b[pos] != ':') continue;
        pos++;
        int port = 0, dig = 0;
        while (pos < n && b[pos] >= '0' && b[pos] <= '9' && dig < 6) { port = port * 10 + (b[pos] - '0'); pos++; dig++; }
        if (dig < 4 || dig > 5) continue;
        if (pos < n && b[pos] >= '0' && b[pos] <= '9') continue;
        if (port < 14400 || port > 14499) continue;
        if (!pk_valid_public_ip(oct)) continue;
        char ip[24];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", oct[0], oct[1], oct[2], oct[3]);
        int idx = pk_add_cand(ip);
        if (idx >= 0) { g_cands[idx].hits++; g_cands[idx].from_mem = 1; }
        i = pos;
    }
}

static void pk_scan_text(const uint8_t *b, size_t n) {
    char tmp[160];
    static const char k1[] = "\"server\":\"";
    size_t kl = sizeof(k1) - 1;
    const uint8_t *p = b; size_t rem = n;
    while (rem > kl + 8) {
        const uint8_t *f = (const uint8_t *)memmem(p, rem, k1, kl);
        if (!f) break;
        const uint8_t *q = f + kl; size_t l = 0;
        while ((size_t)(q + l - b) < n && q[l] != '"' && l < 120) l++;
        if ((size_t)(q + l - b) < n && q[l] == '"' && l < sizeof(tmp)) { memcpy(tmp, q, l); tmp[l] = 0; pk_add_domain(tmp); }
        size_t adv = (size_t)(q - p) + 1; p += adv; rem -= adv;
    }
    static const char k2[] = "server: ";
    size_t kl2 = sizeof(k2) - 1;
    p = b; rem = n;
    while (rem > kl2 + 8) {
        const uint8_t *f = (const uint8_t *)memmem(p, rem, k2, kl2);
        if (!f) break;
        const uint8_t *q = f + kl2;
        if (*q == '"') q++;
        size_t l = 0;
        while ((size_t)(q + l - b) < n && l < 120) {
            uint8_t c = q[l];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) break;
            l++;
        }
        if (l > 8 && l < sizeof(tmp)) { memcpy(tmp, q, l); tmp[l] = 0; pk_add_domain(tmp); }
        size_t adv = (size_t)(q - p) + 1; if (adv > rem) break; p += adv; rem -= adv;
    }
    static const char k3[] = "https://";
    size_t kl3 = sizeof(k3) - 1;
    p = b; rem = n;
    while (rem > kl3 + 24) {
        const uint8_t *f = (const uint8_t *)memmem(p, rem, k3, kl3);
        if (!f) break;
        size_t l = 0; size_t maxl = rem - (size_t)(f - p);
        if (maxl > 300) maxl = 300;
        while (l < maxl) {
            uint8_t c = f[l];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '/' || c == ':' || c == '?' || c == '=')) break;
            l++;
        }
        if (l > 24 && l < 300) {
            char url[320];
            memcpy(url, f, l); url[l] = 0;
            if (memmem(url, l, "ak005.com", 9) || memmem(url, l, "llguangli", 9)) pk_add_doh(url);
        }
        size_t adv = (size_t)(f - p) + kl3; p += adv; rem -= adv;
    }
}

static size_t pk_scan_memory(void) {
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    size_t scanned = 0;
    const size_t chunk = 1u << 20;
    uint8_t *buf = (uint8_t *)malloc(chunk);
    if (!buf) return 0;
    size_t next_report = (64u << 20);
    for (int guard = 0; guard < 400000; guard++) {
        vm_region_basic_info_64 info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_vm_region(mach_task_self_, &addr, &size, VM_REGION_BASIC_INFO_64, (void *)&info, &cnt, &obj);
        if (kr != KERN_SUCCESS) break;
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self_, obj);
        if ((info.protection & VM_PROT_READ) && size > 0 && size < (512ull << 20)) {
            mach_vm_address_t p = addr, end = addr + size;
            while (p < end) {
                size_t want = (size_t)((end - p > (mach_vm_address_t)chunk) ? chunk : (end - p));
                mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(mach_task_self_, p, want, (mach_vm_address_t)buf, &got) == KERN_SUCCESS && got > 0) {
                    scanned += (size_t)got;
                    pk_scan_ipv4(buf, (size_t)got);
                    pk_scan_text(buf, (size_t)got);
                    g_progress = (int)(scanned >> 20);
                    if (scanned >= next_report) {
                        next_report = scanned + (64u << 20);
                        snprintf(g_status, sizeof(g_status), "正在扫描内存…已扫 %lu MB，候选 %d 个", (unsigned long)(scanned >> 20), g_ncand);
                        pk_request_refresh();
                    }
                }
                p += (got > 0) ? (mach_vm_address_t)got : (mach_vm_address_t)want;
            }
        }
        addr += size;
    }
    free(buf);
    return scanned;
}

// ---- latency ----
static long pk_now_ms(void) {
    struct pk_timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static int pk_tcp_probe(const char *ip, int port, int timeout_ms) {
    unsigned o[4];
    if (!pk_parse_ip(ip, o)) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    struct pk_sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_len = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr = o[0] | (o[1] << 8) | (o[2] << 16) | (o[3] << 24);
    long t0 = pk_now_ms();
    int r = connect(fd, &sa, sizeof(sa));
    int ms = -1;
    if (r == 0) {
        ms = (int)(pk_now_ms() - t0);
    } else if (*__error() == EINPROGRESS) {
        struct pk_pollfd pf;
        pf.fd = fd; pf.events = POLLOUT; pf.revents = 0;
        int pr = poll(&pf, 1, timeout_ms);
        if (pr > 0 && !(pf.revents & (POLLERR | POLLHUP))) {
            int soerr = 0; unsigned int sl = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) ms = (int)(pk_now_ms() - t0);
        }
    }
    close(fd);
    return ms;
}

static void pk_test_candidates(void) {
    int n = g_samples;
    if (n < 1) n = 1;
    if (n > PK_SAMPLES) n = PK_SAMPLES;
    for (int i = 0; i < g_ncand; i++) {
        PkCand *c = &g_cands[i];
        int total = 0, all_ok = 1;
        for (int p = 0; p < g_nports; p++) {
            int vals[PK_SAMPLES]; int okc = 0;
            for (int s = 0; s < n; s++) {
                int ms = pk_tcp_probe(c->ip, g_ports[p], g_timeout_ms);
                if (ms >= 0) vals[okc++] = ms;
            }
            if (okc == 0) { c->lat[p] = -1; all_ok = 0; continue; }
            for (int a = 0; a < okc; a++) for (int b = a + 1; b < okc; b++) if (vals[b] < vals[a]) { int t = vals[a]; vals[a] = vals[b]; vals[b] = t; }
            int med = vals[okc / 2];
            c->lat[p] = med;
            total += med;
        }
        c->valid = all_ok;
        c->score = all_ok ? total : -1;
    }
}

// ---- Foundation helpers ----
static pk_id pk_nsstr(const char *s) {
    return ((pk_id(*)(pk_id, pk_sel, const char *))(objc_msgSend))((pk_id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static pk_id pk_nsdata(const void *b, unsigned long len) {
    return ((pk_id(*)(pk_id, pk_sel, const void *, unsigned long))(objc_msgSend))((pk_id)objc_getClass("NSData"), sel_registerName("dataWithBytes:length:"), b, len);
}

static int pk_http_len(const char *method, const char *url, const char *body, unsigned long bodylen,
                   const char *bearer, const char *ctype, char *resp, int respcap, int *outlen) {
    pk_id nsurl = ((pk_id(*)(pk_id, pk_sel, pk_id))(objc_msgSend))((pk_id)objc_getClass("NSURL"), sel_registerName("URLWithString:"), pk_nsstr(url));
    if (!nsurl) return -1;
    pk_id req = ((pk_id(*)(pk_id, pk_sel, pk_id))(objc_msgSend))((pk_id)objc_getClass("NSMutableURLRequest"), sel_registerName("requestWithURL:"), nsurl);
    if (!req) return -1;
    ((void(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(req, sel_registerName("setHTTPMethod:"), pk_nsstr(method));
    ((void(*)(pk_id, pk_sel, double))(objc_msgSend))(req, sel_registerName("setTimeoutInterval:"), 6.0);
    ((void(*)(pk_id, pk_sel, pk_id, pk_id))(objc_msgSend))(req, sel_registerName("setValue:forHTTPHeaderField:"), pk_nsstr("application/vnd.github+json"), pk_nsstr("Accept"));
    ((void(*)(pk_id, pk_sel, pk_id, pk_id))(objc_msgSend))(req, sel_registerName("setValue:forHTTPHeaderField:"), pk_nsstr("NextinPick/1.0"), pk_nsstr("User-Agent"));
    if (bearer && bearer[0]) {
        char h[260];
        snprintf(h, sizeof(h), "Bearer %s", bearer);
        ((void(*)(pk_id, pk_sel, pk_id, pk_id))(objc_msgSend))(req, sel_registerName("setValue:forHTTPHeaderField:"), pk_nsstr(h), pk_nsstr("Authorization"));
    }
    if (body && bodylen > 0) {
        if (ctype) ((void(*)(pk_id, pk_sel, pk_id, pk_id))(objc_msgSend))(req, sel_registerName("setValue:forHTTPHeaderField:"), pk_nsstr(ctype), pk_nsstr("Content-Type"));
        ((void(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(req, sel_registerName("setHTTPBody:"), pk_nsdata(body, bodylen));
    }
    pk_id respObj = 0, errObj = 0;
    pk_id data = ((pk_id(*)(pk_id, pk_sel, pk_id, pk_id *, pk_id *))(objc_msgSend))((pk_id)objc_getClass("NSURLConnection"), sel_registerName("sendSynchronousRequest:returningResponse:error:"), req, &respObj, &errObj);
    if (!data) return -2;
    long status = 0;
    if (respObj) {
        BOOL isHttp = ((BOOL(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(respObj, sel_registerName("isKindOfClass:"), (pk_id)objc_getClass("NSHTTPURLResponse"));
        if (isHttp) status = ((long(*)(pk_id, pk_sel))(objc_msgSend))(respObj, sel_registerName("statusCode"));
    }
    const void *bytes = ((const void *(*)(pk_id, pk_sel))(objc_msgSend))(data, sel_registerName("bytes"));
    unsigned long len = ((unsigned long(*)(pk_id, pk_sel))(objc_msgSend))(data, sel_registerName("length"));
    if (bytes && len > 0 && resp && respcap > 1) {
        unsigned long cp = len < (unsigned long)(respcap - 1) ? len : (unsigned long)(respcap - 1);
        memcpy(resp, bytes, (size_t)cp);
        resp[cp] = 0;
        if (outlen) *outlen = (int)cp;
    } else if (outlen) *outlen = 0;
    return (int)status;
}

// ---- Gist ----
static int pk_json_unescape(const char *in, int inlen, char *out, int outcap) {
    int o = 0;
    for (int i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == '\\' && i + 1 < inlen) {
            char e = in[++i];
            if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else if (e == '/') c = '/';
            else if (e == '\\') c = '\\';
            else if (e == '"') c = '"';
            else c = e;
        }
        if (o < outcap - 1) out[o++] = c;
    }
    out[o] = 0;
    return o;
}

static int pk_json_escape(const char *in, int inlen, char *out, int outcap) {
    int o = 0;
    for (int i = 0; i < inlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') { if (o < outcap - 2) { out[o++] = '\\'; out[o++] = (char)c; } }
        else if (c == '\n') { if (o < outcap - 2) { out[o++] = '\\'; out[o++] = 'n'; } }
        else if (c == '\r') { if (o < outcap - 2) { out[o++] = '\\'; out[o++] = 'r'; } }
        else if (c == '\t') { if (o < outcap - 2) { out[o++] = '\\'; out[o++] = 't'; } }
        else { if (o < outcap - 1) out[o++] = (char)c; }
    }
    out[o] = 0;
    return o;
}

static int pk_replace_hosts(const char *content, int clen, const char *newip, char *out, int outcap) {
    int o = 0, changed = 0, i = 0;
    while (i < clen) {
        int ls = i;
        while (i < clen && content[i] != '\n') i++;
        int le = i;
        if (i < clen) i++;
        int lineend = i;
        int body_end = (le > ls && content[le - 1] == '\r') ? le - 1 : le;
        if (body_end - ls >= 7 && !memcmp(content + ls, "anytls=", 7)) {
            int hs = ls + 7, colon = -1;
            for (int k = hs; k < body_end; k++) { if (content[k] == ':') { colon = k; break; } if (content[k] == ',' || content[k] == ' ') break; }
            if (colon > hs) {
                int nl = (int)strlen(newip);
                if (o + (hs - ls) + nl + (lineend - colon) + 1 >= outcap) return -1;
                memcpy(out + o, content + ls, (size_t)(hs - ls)); o += hs - ls;
                memcpy(out + o, newip, (size_t)nl); o += nl;
                memcpy(out + o, content + colon, (size_t)(lineend - colon)); o += lineend - colon;
                changed++;
                continue;
            }
        }
        if (o + (lineend - ls) >= outcap) return -1;
        memcpy(out + o, content + ls, (size_t)(lineend - ls)); o += lineend - ls;
    }
    out[o] = 0;
    return changed;
}

static int pk_gist_update(const char *newip) {
    static char resp[65536];
    static char content[16384];
    static char newc[16384];
    static char esc[32768];
    static char body[40000];
    static char url[256];
    if (!g_token[0] || !g_gist[0]) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 未配置 token"); return 0; }
    snprintf(url, sizeof(url), "https://api.github.com/gists/%s", g_gist);
    int status = pk_http_len("GET", url, 0, 0, g_token, 0, resp, sizeof(resp), 0);
    if (status != 200) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(%d)", status); return 0; }
    char fpat[160];
    snprintf(fpat, sizeof(fpat), "\"%s\"", g_gistfile);
    const char *fp = (const char *)memmem(resp, strlen(resp), fpat, strlen(fpat));
    if (!fp) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(无文件)"); return 0; }
    const char *cp = (const char *)memmem(fp, strlen(fp), "\"content\":\"", 11);
    if (!cp) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(无content)"); return 0; }
    cp += 11;
    int rawlen = 0;
    const char *e = cp;
    while (*e) {
        if (*e == '\\' && e[1]) {
            if (rawlen + 2 >= (int)sizeof(content)) break;
            e += 2; rawlen += 2; continue;
        }
        if (*e == '"') break;
        if (rawlen >= (int)sizeof(content) - 2) break;
        e++; rawlen++;
    }
    int clen = pk_json_unescape(cp, rawlen, content, sizeof(content));
    if (clen <= 0) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(空)"); return 0; }
    int changed = pk_replace_hosts(content, clen, newip, newc, sizeof(newc));
    if (changed <= 0) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(无anytls行)"); return 0; }
    int elen = pk_json_escape(newc, (int)strlen(newc), esc, sizeof(esc));
    (void)elen;
    snprintf(body, sizeof(body), "{\"files\":{\"%s\":{\"content\":\"%s\"}}}", g_gistfile, esc);
    int status2 = pk_http_len("PATCH", url, body, (unsigned long)strlen(body), g_token, "application/json", resp, sizeof(resp), 0);
    if (status2 != 200) { snprintf(g_gist_status, sizeof(g_gist_status), "Gist 更新失败(%d)", status2); return 0; }
    snprintf(g_gist_status, sizeof(g_gist_status), "Gist 已更新(%d行)", changed);
    return 1;
}

// ============================================================
//  Interactive UI v8: two separate windows (floating button window + panel window)
//  Pure ObjC runtime calls. Avoid resizing the button window (that broke taps on iOS).
// ============================================================

typedef struct { double x, y, w, h; } PKRect;
typedef void (*PKImp)(void);

static pk_id g_fab_win = 0, g_fab_root = 0, g_fab_view = 0, g_fab = 0;
static pk_id g_pan_win = 0, g_pan_root = 0, g_pan_view = 0, g_dim = 0;
static pk_id g_panel = 0, g_lbl_status = 0, g_tv = 0;
static double g_fab_x = 0, g_fab_y = 0;
static const double kFabSize = 58.0;
static double g_panel_w = 0, g_panel_h = 0;
static int g_panel_visible = 0;

static pk_id pk_cls(const char *name) { return (pk_id)objc_getClass(name); }

static pk_id pk_send0(pk_id o, const char *s) {
    return ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(o, sel_registerName(s));
}
static pk_id pk_send1(pk_id o, const char *s, pk_id a) {
    return ((pk_id(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(o, sel_registerName(s), a);
}
static pk_id pk_send1d(pk_id o, const char *s, double d) {
    return ((pk_id(*)(pk_id, pk_sel, double))(objc_msgSend))(o, sel_registerName(s), d);
}
static pk_id pk_color_rgba(double r, double g, double b, double a) {
    return ((pk_id(*)(pk_id, pk_sel, double, double, double, double))(objc_msgSend))(pk_cls("UIColor"), sel_registerName("colorWithRed:green:blue:alpha:"), r, g, b, a);
}
static pk_id pk_color_wa(double w, double a) {
    return ((pk_id(*)(pk_id, pk_sel, double, double))(objc_msgSend))(pk_cls("UIColor"), sel_registerName("colorWithWhite:alpha:"), w, a);
}
static void pk_call0(pk_id o, const char *s) {
    ((void(*)(pk_id, pk_sel))(objc_msgSend))(o, sel_registerName(s));
}
static void pk_call1(pk_id o, const char *s, pk_id a) {
    ((void(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(o, sel_registerName(s), a);
}
static void pk_call1b(pk_id o, const char *s, BOOL b) {
    ((void(*)(pk_id, pk_sel, BOOL))(objc_msgSend))(o, sel_registerName(s), b);
}
static void pk_call1d(pk_id o, const char *s, double d) {
    ((void(*)(pk_id, pk_sel, double))(objc_msgSend))(o, sel_registerName(s), d);
}
static void pk_call_rect(pk_id o, const char *s, PKRect r) {
    ((void(*)(pk_id, pk_sel, PKRect))(objc_msgSend))(o, sel_registerName(s), r);
}
static void pk_set_title(pk_id btn, const char *title, unsigned long state) {
    ((void(*)(pk_id, pk_sel, pk_id, unsigned long))(objc_msgSend))(btn, sel_registerName("setTitle:forState:"), pk_nsstr(title), state);
}
static void pk_set_title_color(pk_id btn, pk_id color, unsigned long state) {
    ((void(*)(pk_id, pk_sel, pk_id, unsigned long))(objc_msgSend))(btn, sel_registerName("setTitleColor:forState:"), color, state);
}
static pk_id pk_make_label(PKRect r, const char *text, double font, pk_id color, BOOL bold);
static void pk_add_target(pk_id btn, const char *action) {
    /* target must be the shared application INSTANCE (methods are registered on the UIApplication class) */
    pk_id app = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))((pk_id)objc_getClass("UIApplication"), sel_registerName("sharedApplication"));
    if (!app) { pk_log("add_target: no sharedApplication"); return; }
    ((void(*)(pk_id, pk_sel, pk_id, pk_sel, unsigned long))(objc_msgSend))(btn, sel_registerName("addTarget:action:forControlEvents:"), app, sel_registerName(action), 64);
}

static PKRect pk_screen_rect(void) {
    pk_id scr = pk_send0(pk_cls("UIScreen"), "mainScreen");
    return ((PKRect(*)(pk_id, pk_sel))(objc_msgSend))(scr, sel_registerName("bounds"));
}

static pk_id pk_alloc_init_rect(const char *cls, PKRect r) {
    pk_id o = pk_send0(pk_cls(cls), "alloc");
    return ((pk_id(*)(pk_id, pk_sel, PKRect))(objc_msgSend))(o, sel_registerName("initWithFrame:"), r);
}

static pk_id pk_active_scene(void) {
    pk_id app = pk_send0(pk_cls("UIApplication"), "sharedApplication");
    if (!app) return 0;
    pk_id scenes = pk_send0(app, "connectedScenes");
    if (!scenes) return 0;
    pk_id all = pk_send0(scenes, "allObjects");
    if (!all) return 0;
    unsigned long cnt = ((unsigned long(*)(pk_id, pk_sel))(objc_msgSend))(all, sel_registerName("count"));
    for (unsigned long i = 0; i < cnt; i++) {
        pk_id sc = ((pk_id(*)(pk_id, pk_sel, unsigned long))(objc_msgSend))(all, sel_registerName("objectAtIndex:"), i);
        if (!sc) continue;
        pk_id wcls = pk_cls("UIWindowScene");
        if (wcls && ((BOOL(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(sc, sel_registerName("isKindOfClass:"), wcls)) return sc;
    }
    return 0;
}

static pk_id pk_get_app(void) { return pk_send0(pk_cls("UIApplication"), "sharedApplication"); }

static void pk_perform_main(const char *selname) {
    pk_id app = pk_get_app();
    if (!app) return;
    pk_sel s = sel_registerName(selname);
    BOOL responds = ((BOOL(*)(pk_id, pk_sel, pk_sel))(objc_msgSend))(app, sel_registerName("respondsToSelector:"), s);
    if (!responds) { pk_log("perform: selector not registered"); return; }
    ((void(*)(pk_id, pk_sel, pk_sel, pk_id, BOOL))(objc_msgSend))(app, sel_registerName("performSelectorOnMainThread:withObject:waitUntilDone:"), s, 0, 0);
}
static void pk_request_refresh(void) { pk_perform_main("pkActRefresh:"); }

static void pk_refresh_main_direct(void) {
    if (!g_lbl_status || !g_tv) return;
    pk_call1(g_lbl_status, "setText:", pk_nsstr(g_status));
    const char *body = g_detail[0] ? g_detail : "还没有测速结果。\n点「扫描内存找 IP」「DNS 解析域名」或「一键全流程」开始。";
    pk_call1(g_tv, "setText:", pk_nsstr(body));
}

static pk_id pk_make_button(PKRect r, const char *title, pk_id bg, pk_id fg, const char *action) {
    pk_id b = ((pk_id(*)(pk_id, pk_sel, long))(objc_msgSend))(pk_cls("UIButton"), sel_registerName("buttonWithType:"), 1);
    if (!b) return 0;
    pk_call_rect(b, "setFrame:", r);
    pk_set_title(b, title, 0);
    pk_set_title_color(b, fg, 0);
    pk_call1(b, "setBackgroundColor:", bg);
    pk_id layer = pk_send0(b, "layer");
    if (layer) { pk_call1d(layer, "setCornerRadius:", 10.0); pk_call1b(layer, "setMasksToBounds:", 1); }
    pk_id lbl = pk_send0(b, "titleLabel");
    if (lbl) pk_call1(lbl, "setFont:", pk_send1d(pk_cls("UIFont"), "boldSystemFontOfSize:", 15.0));
    pk_add_target(b, action);
    return b;
}

static void pk_log_ui(const char *s) { pk_log(s); }

static void pk_bootstrap_main(void) {
    if (g_fab_win && g_pan_win) { pk_refresh_main_direct(); return; }
    PKRect scr = pk_screen_rect();
    if (scr.w < 200.0 || scr.h < 300.0) return;
    pk_id scene = pk_active_scene();
    if (!scene) return;
    pk_id clear = pk_send0(pk_cls("UIColor"), "clearColor");
    pk_id white = pk_send0(pk_cls("UIColor"), "whiteColor");
    pk_id black = pk_send0(pk_cls("UIColor"), "blackColor");
    pk_id blue = pk_color_rgba(0.0, 0.478, 1.0, 1.0);
    pk_id light = pk_color_wa(0.92, 1.0);
    pk_id dim = pk_color_rgba(0.0, 0.0, 0.0, 0.38);
    pk_id darkgray = pk_color_wa(0.22, 1.0);

    g_fab_x = scr.w - kFabSize - 8.0;
    g_fab_y = scr.h * 0.56;
    if (g_fab_y < 80.0) g_fab_y = 80.0;
    if (g_fab_y + kFabSize > scr.h - 40.0) g_fab_y = scr.h - 40.0 - kFabSize;

    // ---------- Window 1: floating button (never resized) ----------
    if (!g_fab_win) {
        PKRect fr = { g_fab_x, g_fab_y, kFabSize, kFabSize };
        g_fab_root = pk_send0(pk_send0(pk_cls("UIViewController"), "alloc"), "init");
        g_fab_view = g_fab_root ? pk_send0(g_fab_root, "view") : 0;
        if (!g_fab_view) return;
        pk_call1(g_fab_view, "setBackgroundColor:", clear);
        PKRect local = { 0, 0, kFabSize, kFabSize };
        pk_call_rect(g_fab_view, "setFrame:", local);
        g_fab_win = pk_alloc_init_rect("UIWindow", fr);
        if (!g_fab_win) return;
        pk_call1(g_fab_win, "setWindowScene:", scene);
        pk_call1(g_fab_win, "setRootViewController:", g_fab_root);
        pk_call1d(g_fab_win, "setWindowLevel:", 2020.0);
        pk_call1(g_fab_win, "setBackgroundColor:", clear);
        pk_call1b(g_fab_win, "setHidden:", 0);

        g_fab = pk_make_button(local, "优选", blue, white, "pkActOpen:");
        if (g_fab) {
            pk_id lbl = pk_send0(g_fab, "titleLabel");
            if (lbl) pk_call1(lbl, "setFont:", pk_send1d(pk_cls("UIFont"), "boldSystemFontOfSize:", 14.0));
            pk_id flayer = pk_send0(g_fab, "layer");
            if (flayer) { pk_call1d(flayer, "setCornerRadius:", kFabSize / 2.0); pk_call1b(flayer, "setMasksToBounds:", 1); }
            pk_call1(g_fab_view, "addSubview:", g_fab);
        }
        pk_log("ui fab window ready");
    }

    // ---------- Window 2: full-screen panel window (created once, only hidden/shown) ----------
    if (!g_pan_win) {
        double W = scr.w, H = scr.h;
        g_pan_root = pk_send0(pk_send0(pk_cls("UIViewController"), "alloc"), "init");
        g_pan_view = g_pan_root ? pk_send0(g_pan_root, "view") : 0;
        if (!g_pan_view) return;
        pk_call1(g_pan_view, "setBackgroundColor:", clear);
        pk_call_rect(g_pan_view, "setFrame:", scr);
        g_pan_win = pk_alloc_init_rect("UIWindow", scr);
        if (!g_pan_win) return;
        pk_call1(g_pan_win, "setWindowScene:", scene);
        pk_call1(g_pan_win, "setRootViewController:", g_pan_root);
        pk_call1d(g_pan_win, "setWindowLevel:", 2005.0);
        pk_call1(g_pan_win, "setBackgroundColor:", clear);

        g_dim = pk_alloc_init_rect("UIView", scr);
        pk_call1(g_dim, "setBackgroundColor:", dim);
        pk_call1(g_pan_view, "addSubview:", g_dim);

        double pw = W - 28.0; if (pw > 430.0) pw = 430.0;
        double ph = H - 110.0; if (ph > 680.0) ph = 680.0; if (ph < 500.0) ph = 500.0;
        g_panel_w = pw; g_panel_h = ph;
        double pad = 16.0;
        PKRect pr = { (W - pw) / 2.0, (H - ph) / 2.0, pw, ph };
        g_panel = pk_alloc_init_rect("UIView", pr);
        pk_call1(g_panel, "setBackgroundColor:", white);
        pk_id layer = pk_send0(g_panel, "layer");
        if (layer) { pk_call1d(layer, "setCornerRadius:", 18.0); pk_call1b(layer, "setMasksToBounds:", 1); }
        pk_call1(g_pan_view, "addSubview:", g_panel);

        double innerW = pw - 2.0 * pad;
        PKRect tr = { pad, 14.0, innerW, 24.0 };
        pk_id title = pk_make_label(tr, "Nextin 入口优选", 18.0, black, 1);
        if (title) pk_call1(g_panel, "addSubview:", title);

        PKRect sr = { pad, 41.0, innerW, 18.0 };
        g_lbl_status = pk_make_label(sr, g_status, 12.0, pk_color_wa(0.45, 1.0), 0);
        if (g_lbl_status) pk_call1(g_panel, "addSubview:", g_lbl_status);

        double rowH = 38.0, gap = 10.0;
        double row3Y = ph - 14.0 - rowH;
        double row2Y = row3Y - 8.0 - rowH;
        double row1Y = row2Y - 8.0 - rowH;
        double noteY = row1Y - 22.0;
        double tvY = 66.0;
        double tvH = noteY - 6.0 - tvY;
        PKRect tvr = { pad, tvY, innerW, tvH };
        g_tv = pk_alloc_init_rect("UITextView", tvr);
        if (g_tv) {
            pk_call1b(g_tv, "setEditable:", 0);
            pk_call1b(g_tv, "setScrollEnabled:", 1);
            pk_call1(g_tv, "setFont:", pk_send1d(pk_cls("UIFont"), "systemFontOfSize:", 13.0));
            pk_call1(g_tv, "setTextColor:", darkgray);
            pk_call1(g_tv, "setBackgroundColor:", pk_color_wa(0.96, 1.0));
            pk_id tlayer = pk_send0(g_tv, "layer");
            if (tlayer) { pk_call1d(tlayer, "setCornerRadius:", 10.0); pk_call1b(tlayer, "setMasksToBounds:", 1); }
            pk_call1(g_panel, "addSubview:", g_tv);
        }

        PKRect nr = { pad, noteY, innerW, 16.0 };
        pk_id note = pk_make_label(nr, "总延迟=三端口之和; 可分开执行: 扫内存 / DNS / 一键全流程", 9.5, pk_color_wa(0.5, 1.0), 0);
        if (note) pk_call1(g_panel, "addSubview:", note);

        double bw = (innerW - gap) / 2.0;
        pk_id bScan = pk_make_button((PKRect){ pad, row1Y, bw, rowH }, "扫描内存找 IP", blue, white, "pkActScan:");
        pk_id bDns = pk_make_button((PKRect){ pad + bw + gap, row1Y, bw, rowH }, "DNS 解析域名", blue, white, "pkActDns:");
        pk_id bRun = pk_make_button((PKRect){ pad, row2Y, bw, rowH }, "一键全流程", blue, white, "pkActRun:");
        pk_id bGist = pk_make_button((PKRect){ pad + bw + gap, row2Y, bw, rowH }, "写入 Gist", light, black, "pkActGist:");
        pk_id bCopy = pk_make_button((PKRect){ pad, row3Y, bw, rowH }, "复制最优 IP", light, black, "pkActCopy:");
        pk_id bClose = pk_make_button((PKRect){ pad + bw + gap, row3Y, bw, rowH }, "关闭", light, black, "pkActClose:");
        if (bScan) pk_call1(g_panel, "addSubview:", bScan);
        if (bDns) pk_call1(g_panel, "addSubview:", bDns);
        if (bRun) pk_call1(g_panel, "addSubview:", bRun);
        if (bGist) pk_call1(g_panel, "addSubview:", bGist);
        if (bCopy) pk_call1(g_panel, "addSubview:", bCopy);
        if (bClose) pk_call1(g_panel, "addSubview:", bClose);
        pk_call1b(g_pan_win, "setHidden:", 1);
        pk_log("ui panel window ready");
    }
    pk_refresh_main_direct();
    pk_log("ui bootstrap done");
}

static void pk_show_panel(void) {
    if (!g_fab_win || !g_pan_win) { pk_log("show: ui not ready"); return; }
    g_panel_visible = 1;
    pk_call1b(g_pan_win, "setHidden:", 0);
    pk_refresh_main_direct();
    pk_log("panel shown");
}

static void pk_hide_panel(void) {
    if (!g_pan_win) return;
    g_panel_visible = 0;
    pk_call1b(g_pan_win, "setHidden:", 1);
    pk_log("panel hidden");
}

static pk_id pk_make_label(PKRect r, const char *text, double font, pk_id color, BOOL bold) {
    pk_id l = pk_alloc_init_rect("UILabel", r);
    if (!l) return 0;
    pk_call1(l, "setText:", pk_nsstr(text));
    pk_call1(l, "setFont:", pk_send1d(pk_cls("UIFont"), bold ? "boldSystemFontOfSize:" : "systemFontOfSize:", font));
    pk_call1(l, "setTextColor:", color);
    pk_call1(l, "setBackgroundColor:", pk_send0(pk_cls("UIColor"), "clearColor"));
    return l;
}

// ---- action methods ----
static void pk_act_open(void *self, void *cmd, void *sender) { (void)self; (void)cmd; (void)sender; pk_log("open tapped"); pk_show_panel(); }
static void pk_act_close(void *self, void *cmd, void *sender) { (void)self; (void)cmd; (void)sender; pk_hide_panel(); }
static void pk_act_copy(void *self, void *cmd, void *sender) {
    (void)self; (void)cmd; (void)sender;
    if (!g_best_ip[0]) { snprintf(g_status, sizeof(g_status), "还没有最优 IP，请先测速"); pk_refresh_main_direct(); return; }
    pk_id pb = pk_send0(pk_cls("UIPasteboard"), "generalPasteboard");
    if (pb) pk_call1(pb, "setString:", pk_nsstr(g_best_ip));
    snprintf(g_status, sizeof(g_status), "已复制到剪贴板：%s", g_best_ip);
    pk_refresh_main_direct();
}
static void pk_act_refresh(void *self, void *cmd, void *arg) { (void)self; (void)cmd; (void)arg; pk_refresh_main_direct(); }
static void pk_act_bootstrap(void *self, void *cmd, void *arg) { (void)self; (void)cmd; (void)arg; pk_bootstrap_main(); }

static void *pk_run_thread(void *arg);
static int pk_start_run(int delay_s, int mode, int manual);
static void pk_read_config(void);

static void pk_act_run(void *self, void *cmd, void *sender) {
    (void)self; (void)cmd; (void)sender;
    if (g_running) { snprintf(g_status, sizeof(g_status), "正在运行，请稍候…"); pk_refresh_main_direct(); return; }
    g_detail[0] = 0;
    snprintf(g_status, sizeof(g_status), "正在扫描内存并测速…");
    pk_refresh_main_direct();
    if (!pk_start_run(0, 0, 1)) { snprintf(g_status, sizeof(g_status), "启动失败"); pk_refresh_main_direct(); }
}
static void pk_act_scan(void *self, void *cmd, void *sender) {
    (void)self; (void)cmd; (void)sender;
    if (g_running) { snprintf(g_status, sizeof(g_status), "正在运行，请稍候…"); pk_refresh_main_direct(); return; }
    snprintf(g_status, sizeof(g_status), "正在扫描内存找 IP…");
    pk_refresh_main_direct();
    if (!pk_start_run(0, 1, 1)) { snprintf(g_status, sizeof(g_status), "启动失败"); pk_refresh_main_direct(); }
}
static void pk_act_dns(void *self, void *cmd, void *sender) {
    (void)self; (void)cmd; (void)sender;
    if (g_running) { snprintf(g_status, sizeof(g_status), "正在运行，请稍候…"); pk_refresh_main_direct(); return; }
    snprintf(g_status, sizeof(g_status), "正在做 DNS 解析…");
    pk_refresh_main_direct();
    if (!pk_start_run(0, 2, 1)) { snprintf(g_status, sizeof(g_status), "启动失败"); pk_refresh_main_direct(); }
}

static void *pk_gist_thread(void *arg) {
    (void)arg;
    int ok = pk_gist_update(g_best_ip);
    if (ok) snprintf(g_status, sizeof(g_status), "%s：%s", g_gist_status, g_best_ip);
    else snprintf(g_status, sizeof(g_status), "%s", g_gist_status);
    g_gist_busy = 0;
    { char glb[200]; snprintf(glb, sizeof(glb), "gist update ok=%d status=%s", ok, g_gist_status); pk_log(glb); }
    pk_request_refresh();
    return 0;
}

static void pk_act_gist(void *self, void *cmd, void *sender) {
    (void)self; (void)cmd; (void)sender;
    if (g_gist_busy) return;
    if (g_running) { snprintf(g_status, sizeof(g_status), "正在测速，完成后再写入"); pk_refresh_main_direct(); return; }
    pk_read_config();   /* pick up a token written after launch */
    if (!g_best_ip[0]) { snprintf(g_status, sizeof(g_status), "还没有最优 IP，请先测速"); pk_refresh_main_direct(); return; }
    g_gist_busy = 1;
    snprintf(g_status, sizeof(g_status), "正在写入 Gist…");
    pk_refresh_main_direct();
    unsigned long tid = 0;
    if (pthread_create(&tid, 0, pk_gist_thread, 0) == 0) pthread_detach(tid);
    else { g_gist_busy = 0; snprintf(g_status, sizeof(g_status), "线程创建失败"); pk_refresh_main_direct(); }
}

static void pk_register_actions(void) {
    pk_id cls = pk_cls("UIApplication");
    if (!cls) return;
    class_addMethod(cls, sel_registerName("pkActOpen:"), (void *)pk_act_open, "v@:@");
    class_addMethod(cls, sel_registerName("pkActClose:"), (void *)pk_act_close, "v@:@");
    class_addMethod(cls, sel_registerName("pkActCopy:"), (void *)pk_act_copy, "v@:@");
    class_addMethod(cls, sel_registerName("pkActRun:"), (void *)pk_act_run, "v@:@");
    class_addMethod(cls, sel_registerName("pkActScan:"), (void *)pk_act_scan, "v@:@");
    class_addMethod(cls, sel_registerName("pkActDns:"), (void *)pk_act_dns, "v@:@");
    class_addMethod(cls, sel_registerName("pkActGist:"), (void *)pk_act_gist, "v@:@");
    class_addMethod(cls, sel_registerName("pkActRefresh:"), (void *)pk_act_refresh, "v@:@");
    class_addMethod(cls, sel_registerName("pkActBootstrap:"), (void *)pk_act_bootstrap, "v@:@");
}

// ---- config ----
static void pk_read_config(void) {
    char path[900];
    static char buf[8192];
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick.json", g_home);
    int n = pk_read_file(path, buf, sizeof(buf));
    if (n <= 0) { g_auto = 0; return; }
    g_token[0] = 0; g_gist[0] = 0;
    snprintf(g_gistfile, sizeof(g_gistfile), "gistfile1.txt");
    pk_json_str(buf, "token", g_token, sizeof(g_token));
    pk_json_str(buf, "gist_id", g_gist, sizeof(g_gist));
    pk_json_str(buf, "gist_file", g_gistfile, sizeof(g_gistfile));
    int v;
    v = pk_json_int(buf, "timeout_ms", g_timeout_ms); if (v > 200 && v < 10000) g_timeout_ms = v;
    v = pk_json_int(buf, "samples", g_samples); if (v >= 1 && v <= PK_SAMPLES) g_samples = v;
    v = pk_json_int(buf, "interval_min", g_interval_min); if (v >= 0 && v < 100000) g_interval_min = v;
    g_auto = pk_json_bool(buf, "auto", g_auto);
    g_dodoh = pk_json_bool(buf, "doh", g_dodoh);
    g_do_scan = pk_json_bool(buf, "mem_scan", g_do_scan);
    g_do_dns = pk_json_bool(buf, "dns_lookup", g_do_dns);
    pk_parse_ports(buf);
}

// ---- the actual scan + measure run (background thread) ----
#define PK_MODE_FULL 0
#define PK_MODE_MEM  1
#define PK_MODE_DNS  2

static int pk_start_run(int delay_s, int mode, int manual) {
    if (g_running) return 0;
    g_running = 1;
    long arg = (long)delay_s | ((long)mode << 8) | ((long)manual << 16);
    if (manual) {
        /* a manual run also cancels the auto interval */
        g_progress = 0;
    }
    unsigned long tid = 0;
    if (pthread_create(&tid, 0, pk_run_thread, (void *)arg) != 0) { g_running = 0; return 0; }
    pthread_detach(tid);
    return 1;
}

static void pk_save_known(void) {
    char path[900];
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick-known.txt", g_home);
    static char kb[9000];
    int o = 0; kb[0] = 0;
    for (int i = 0; i < g_ndom && o < (int)sizeof(kb) - 200; i++)
        o += snprintf(kb + o, sizeof(kb) - (size_t)o, "dom %d %s\n", g_domhits[i], g_doms[i]);
    for (int i = 0; i < g_ndoh && o < (int)sizeof(kb) - 340; i++)
        o += snprintf(kb + o, sizeof(kb) - (size_t)o, "doh %s\n", g_doh[i]);
    if (o > 0) pk_write_file("nextin-pick-known.txt", kb, o);
}

static void pk_load_known(void) {
    char path[900];
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick-known.txt", g_home);
    static char kb[9000];
    if (pk_read_file(path, kb, sizeof(kb)) <= 0) return;
    const char *p = kb;
    while (*p && (g_ndom < PK_MAX_DOM || g_ndoh < PK_MAX_DOH)) {
        const char *e = p;
        while (*e && *e != '\n') e++;
        int len = (int)(e - p);
        if (len > 8 && !memcmp(p, "dom ", 4)) {
            int hits = 0; const char *q = p + 4;
            while (*q >= '0' && *q <= '9') { hits = hits * 10 + (*q - '0'); q++; }
            while (*q == ' ') q++;
            int dl = (int)(e - q);
            if (dl > 7 && dl < 120 && g_ndom < PK_MAX_DOM) {
                char tmp[128]; memcpy(tmp, q, (size_t)dl); tmp[dl] = 0;
                pk_add_domain(tmp);
                for (int di = 0; di < g_ndom; di++) if (!strcmp(g_doms[di], tmp)) { g_domhits[di] = hits; break; }
            }
        } else if (len > 8 && !memcmp(p, "doh ", 4) && g_ndoh < PK_MAX_DOH) {
            char tmp[320];
            int dl = (int)(e - (p + 4)); if (dl > 300) dl = 300;
            memcpy(tmp, p + 4, (size_t)dl); tmp[dl] = 0;
            pk_add_doh(tmp);
        }
        p = (*e == '\n') ? e + 1 : e;
    }
}

static void *pk_run_thread(void *arg) {
    long a = (long)arg;
    int delay = (int)(a & 0xff);
    int mode = (int)((a >> 8) & 0xff);
    int manual = (int)((a >> 16) & 0xff);
    if (delay > 0) sleep((unsigned int)delay);
    pk_read_config();
    char lb[900];
    int force = 0;
    char once[900];
    snprintf(once, sizeof(once), "%s/Documents/nextin-pick.once", g_home);
    if (access(once, 0) == 0) { force = 1; unlink(once); }
    if (!manual && !force && !g_auto) { g_running = 0; pk_request_refresh(); return 0; }

    static char res[4000];
    long prev_ts = 0; char prev_ip[24]; prev_ip[0] = 0;
    char rpath[900];
    snprintf(rpath, sizeof(rpath), "%s/Documents/nextin-pick-result.json", g_home);
    if (pk_read_file(rpath, res, sizeof(res)) > 0) {
        prev_ts = pk_json_long(res, "ts", 0);
        pk_json_str(res, "best_ip", prev_ip, sizeof(prev_ip));
    }
    long now = time(0);
    if (!manual && !force && g_interval_min > 0 && prev_ts > 0 && now >= prev_ts && now - prev_ts < (long)g_interval_min * 60) {
        snprintf(lb, sizeof(lb), "skip: last run %ld s ago", now - prev_ts);
        pk_log(lb);
        g_running = 0;
        return 0;
    }

    const char *mode_name = mode == PK_MODE_MEM ? "mem" : (mode == PK_MODE_DNS ? "dns" : "full");
    snprintf(g_status, sizeof(g_status), "%s", mode == PK_MODE_MEM ? "正在扫描内存找 IP…" : (mode == PK_MODE_DNS ? "正在做 DNS 解析…" : "正在扫描内存并测速…"));
    pk_request_refresh();
    long t0 = time(0);
    snprintf(lb, sizeof(lb), "start mode=%s manual=%d force=%d interval_min=%d", mode_name, manual, force, g_interval_min);
    pk_log(lb);

    size_t scanned = 0;
    int real_count = 0;
    int do_scan = (mode == PK_MODE_FULL || mode == PK_MODE_MEM) && g_do_scan;
    int do_dns = (mode == PK_MODE_FULL || mode == PK_MODE_DNS) && g_do_dns;

    if (mode == PK_MODE_DNS) {
        /* DNS only: reuse the domains/DoH remembered by the last memory scan */
        g_ncand = 0; g_ndom = 0; g_ndoh = 0;
        memset(g_domhits, 0, sizeof(g_domhits));
        pk_load_known();
        snprintf(lb, sizeof(lb), "dns-only loaded known dom=%d doh=%d", g_ndom, g_ndoh);
        pk_log(lb);
        if (g_ndom == 0) {
            /* no remembered domains yet: quick memory pass that only harvests domain names */
            snprintf(g_status, sizeof(g_status), "还没记录入口域名，快速扫一遍内存取域名…");
            pk_request_refresh();
            size_t s = pk_scan_memory();
            scanned = s;
            /* keep only domains/DoH, drop the IPv4 candidates found in memory */
            g_ncand = 0;
            snprintf(lb, sizeof(lb), "dns-only quick scan %lu MB dom=%d doh=%d", (unsigned long)(s >> 20), g_ndom, g_ndoh);
            pk_log(lb);
            if (g_ndom > 0 || g_ndoh > 0) pk_save_known();
        }
        /* Always seed the operator's public entry domains (a01..a12); the memory-harvested
           domain usually CNAMEs to a02 which is NXDOMAIN, while a01/a03..a06 still publish A. */
        for (int i = 1; i <= 12; i++) {
            char sd[64];
            snprintf(sd, sizeof(sd), "abappls-a%02d.llguanglisf.com", i);
            pk_add_domain(sd);
        }
        snprintf(lb, sizeof(lb), "dns-only after seed domains=%d", g_ndom);
        pk_log(lb);
    } else if (do_scan) {
        for (int attempt = 0; attempt < 3; attempt++) {
            g_ncand = 0; g_ndom = 0; g_ndoh = 0;
            memset(g_domhits, 0, sizeof(g_domhits));
            if (prev_ip[0]) { int idx = pk_add_cand(prev_ip); if (idx >= 0) g_cands[idx].from_mem = -1; }
            size_t s = pk_scan_memory();
            if (s > scanned) scanned = s;
            real_count = 0;
            for (int i = 0; i < g_ncand; i++) if (g_cands[i].hits > 0 && g_cands[i].from_mem > 0) real_count++;
            snprintf(lb, sizeof(lb), "scanned %lu MB attempt=%d cand=%d real=%d dom=%d doh=%d", (unsigned long)(s >> 20), attempt + 1, g_ncand, real_count, g_ndom, g_ndoh);
            pk_log(lb);
            if (real_count > 0) break;
            if (attempt < 2) sleep(2);
        }
        if (g_ndom > 0 || g_ndoh > 0) pk_save_known();
        if (mode == PK_MODE_MEM) {
            /* drop the cached-only candidate: mem-scan mode reports strictly what was found now */
            int w = 0;
            for (int i = 0; i < g_ncand; i++) {
                if (g_cands[i].from_mem > 0) { if (w != i) g_cands[w] = g_cands[i]; w++; }
            }
            g_ncand = w;
        }
    }

    if (do_dns) {
        {
            int done[PK_MAX_DOM]; memset(done, 0, sizeof(done));
            int maxres = mode == PK_MODE_DNS ? 16 : 3;
            if (maxres > g_ndom) maxres = g_ndom;
            for (int n = 0; n < maxres; n++) {
                int bi = -1;
                for (int i = 0; i < g_ndom; i++) if (!done[i] && (bi < 0 || g_domhits[i] > g_domhits[bi])) bi = i;
                if (bi < 0) break;
                done[bi] = 1;
                snprintf(lb, sizeof(lb), "resolve domain %s hits=%d", g_doms[bi], g_domhits[bi]); pk_log(lb);
                snprintf(g_status, sizeof(g_status), "正在解析域名 %s（公共 DNS）…", g_doms[bi]);
                pk_request_refresh();
                pk_public_dns(g_doms[bi], 0);
            }
            int bd = 0; for (int i = 1; i < g_ndom; i++) if (g_domhits[i] > g_domhits[bd]) bd = i;
            if (g_ndom > 0 && bd != 0) { char t[128]; snprintf(t, sizeof(t), "%s", g_doms[0]); snprintf(g_doms[0], sizeof(g_doms[0]), "%s", g_doms[bd]); snprintf(g_doms[bd], sizeof(g_doms[0]), "%s", t); }
        }
        snprintf(lb, sizeof(lb), "after public dns cand=%d", g_ncand);
        pk_log(lb);

        if (g_dodoh && g_ndoh > 0 && g_ndom > 0) {
            snprintf(g_status, sizeof(g_status), "正在尝试供应商私有 DoH…");
            pk_request_refresh();
            static uint8_t q[512];
            int ql = pk_dns_build(g_doms[0], 1, q);
            if (ql > 0) {
                static char dr[4096]; int dl = 0;
                int st = pk_http_len("POST", g_doh[0], (const char *)q, (unsigned long)ql, 0, "application/dns-message", dr, sizeof(dr), &dl);
                if (st == 200 && dl > 12) {
                    char ips[8][24]; char cn[128];
                    int got = pk_dns_parse((const uint8_t *)dr, dl, ips, 8, cn, sizeof(cn));
                    for (int i = 0; i < got; i++) pk_add_dns_ip(ips[i], 0);
                    snprintf(lb, sizeof(lb), "private doh status=%d got=%d", st, got);
                    pk_log(lb);
                    if (got == 0 && cn[0]) pk_public_dns(cn, 0);
                } else {
                    snprintf(lb, sizeof(lb), "private doh failed status=%d", st);
                    pk_log(lb);
                }
            }
        }
    }

    if (g_ncand == 0 && mode == PK_MODE_DNS) {
        long dur0 = time(0) - t0;
        g_detail[0] = 0;
        snprintf(g_detail, sizeof(g_detail), "DNS 解析没有得到可用 IP。\n用时 %ld 秒；已知域名 %d 个，DoH %d 个。\n\n请先点「扫描内存找 IP」，它会把 Nextin 内存里的入口域名记下来；\n之后单独点「DNS 解析域名」就能直接解析。", dur0, g_ndom, g_ndoh);
        g_best_ip[0] = 0;
        snprintf(g_status, sizeof(g_status), "DNS 解析无结果（%ld 秒）", dur0);
        pk_write_file("nextin-pick-detail.txt", g_detail, (int)strlen(g_detail));
        snprintf(lb, sizeof(lb), "done mode=dns dur=%lds cand=0 dom=%d doh=%d", dur0, g_ndom, g_ndoh);
        pk_log(lb);
        g_running = 0;
        pk_request_refresh();
        return 0;
    }

    if (mode != PK_MODE_DNS || g_ncand > 0) pk_test_candidates();
    int best = -1;
    for (int i = 0; i < g_ncand; i++) if (g_cands[i].valid && (best < 0 || g_cands[i].score < g_cands[best].score)) best = i;
    long dur = time(0) - t0;
    const char *what = mode == PK_MODE_MEM ? "内存扫描+测速" : (mode == PK_MODE_DNS ? "DNS 解析+测速" : "内存扫描+DNS+测速");

    int mo = 0;
    g_detail[0] = 0;
    if (best < 0) {
        mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "没有可用入口：%d 个候选全部失败。\n方式：%s，用时 %ld 秒，扫描 %lu MB。\n", g_ncand, what, dur, (unsigned long)(scanned >> 20));
        if (mode == PK_MODE_MEM) mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "\n本次内存扫描命中真实 IP %d 个。\n", real_count);
        g_best_ip[0] = 0;
        snprintf(g_status, sizeof(g_status), "未找到可用入口（%s · %ld 秒）", what, dur);
    } else {
        PkCand *b = &g_cands[best];
        mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "最优入口：%s\n方式：%s\n总延迟：%d ms（三个端口之和，越小越快）\n用时：%ld 秒\n\n", b->ip, what, b->score, dur);
        for (int p = 0; p < g_nports && mo < (int)sizeof(g_detail) - 80; p++)
            mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "端口 %d：%d ms\n", g_ports[p], b->lat[p]);
        int cached_only = (b->hits == 0 && b->from_mem < 0);
        if (mode == PK_MODE_DNS)
            mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "\n候选 %d 个（%d 个域名，%d 个 DoH）\n", g_ncand, g_ndom, g_ndoh);
        else
            mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "\n候选 %d 个（真实命中 %d 个，扫描 %lu MB，发现域名 %d，DoH %d）\n", g_ncand, real_count, (unsigned long)(scanned >> 20), g_ndom, g_ndoh);
        if (cached_only) mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "注：本次未扫到新的 IP:端口，这是上次缓存的 IP 结果。\n");
        mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "\n全部可用候选（总延迟从低到高）：\n");
        int order[PK_MAX_CAND]; int nvalid = 0;
        for (int i = 0; i < g_ncand; i++) if (g_cands[i].valid) order[nvalid++] = i;
        for (int s1 = 0; s1 < nvalid; s1++) for (int s2 = s1 + 1; s2 < nvalid; s2++) if (g_cands[order[s2]].score < g_cands[order[s1]].score) { int tt = order[s1]; order[s1] = order[s2]; order[s2] = tt; }
        for (int s1 = 0; s1 < nvalid && mo < (int)sizeof(g_detail) - 160; s1++) {
            PkCand *c = &g_cands[order[s1]];
            mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "%s%s  总 %d ms", (c->hits == 0 && c->from_mem < 0) ? "[缓存] " : "", c->ip, c->score);
            for (int p = 0; p < g_nports; p++) mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, " / %d", c->lat[p]);
            mo += snprintf(g_detail + mo, sizeof(g_detail) - (size_t)mo, "\n");
        }
        snprintf(g_best_ip, sizeof(g_best_ip), "%s", b->ip);
        if (cached_only) snprintf(g_status, sizeof(g_status), "仅复用上次缓存 IP（未扫到新候选 · %ld 秒）", dur);
        else snprintf(g_status, sizeof(g_status), "%s完成（%d 个候选 · %ld 秒）", what, g_ncand, dur);
    }
    g_last_dur = dur;

    int o = 0; g_result[0] = 0;
    o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "{\"version\":3,\"mode\":\"%s\",\"ts\":%ld,\"dur_s\":%ld,\"scanned_mb\":%lu,\"real_candidates\":%d,\"domains\":%d,\"doh\":%d,\"best_ip\":\"%s\",\"best_score\":%d,\"ports\":[", mode_name, now, dur, (unsigned long)(scanned >> 20), real_count, g_ndom, g_ndoh, best >= 0 ? g_cands[best].ip : "", best >= 0 ? g_cands[best].score : -1);
    for (int p = 0; p < g_nports; p++) o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s%d", p ? "," : "", g_ports[p]);
    o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "],\"candidates\":[");
    for (int i = 0; i < g_ncand && o < (int)sizeof(g_result) - 500; i++) {
        PkCand *c = &g_cands[i];
        o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s{\"ip\":\"%s\",\"hits\":%d,\"mem\":%d,\"dns\":%d,\"ok\":%d,\"lat\":[", i ? "," : "", c->ip, c->hits, c->from_mem, c->from_dns, c->valid);
        for (int p = 0; p < g_nports; p++) o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s%d", p ? "," : "", c->lat[p]);
        o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "],\"score\":%d}", c->score);
    }
    snprintf(g_result + o, sizeof(g_result) - (size_t)o, "]}\n");
    pk_write_file("nextin-pick-result.json", g_result, (int)strlen(g_result));
    pk_write_file("nextin-pick-detail.txt", g_detail, (int)strlen(g_detail));
    if (force && best < 0) {
        int mfd = open(once, PK_O_WRONLY | PK_O_CREAT | PK_O_TRUNC, 0600);
        if (mfd >= 0) { write(mfd, "retry", 5); close(mfd); }
    }
    snprintf(lb, sizeof(lb), "done mode=%s best=%s score=%d dur=%lds cand=%d real=%d dom=%d doh=%d", mode_name, best >= 0 ? g_cands[best].ip : "none", best >= 0 ? g_cands[best].score : -1, dur, g_ncand, real_count, g_ndom, g_ndoh);
    pk_log(lb);
    g_running = 0;
    pk_request_refresh();
    return 0;
}

// ---- init ----
static void *pk_init_thread(void *arg) {
    (void)arg;
    sleep(3);
    pk_read_config();
    // load last display state
    static char buf[6000];
    char path[900];
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick-detail.txt", g_home);
    if (pk_read_file(path, buf, sizeof(buf)) > 0 && buf[0]) { snprintf(g_detail, sizeof(g_detail), "%s", buf); snprintf(g_status, sizeof(g_status), "上次结果（点「重新测速」刷新）"); }
    snprintf(path, sizeof(path), "%s/Documents/nextin-pick-result.json", g_home);
    if (pk_read_file(path, buf, sizeof(buf)) > 0) pk_json_str(buf, "best_ip", g_best_ip, sizeof(g_best_ip));
    pk_register_actions();
    for (int i = 0; i < 12; i++) {
        pk_perform_main("pkActBootstrap:");
        sleep(1);
        if (g_fab_win && g_pan_win) break;
    }
    pk_log((g_fab_win && g_pan_win) ? "ui ready" : "ui not created");
    sleep(4);
    char once[900];
    snprintf(once, sizeof(once), "%s/Documents/nextin-pick.once", g_home);
    if (g_auto || access(once, 0) == 0) pk_start_run(0, 0, 0);
    return 0;
}

__attribute__((constructor))
static void pk_init(void) {
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    snprintf(g_home, sizeof(g_home), "%s", home);
    unsigned long tid = 0;
    if (pthread_create(&tid, 0, pk_init_thread, 0) == 0) pthread_detach(tid);
}























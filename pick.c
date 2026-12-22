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
#define PK_MAX_DOM 12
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
static int  g_auto = 1;
static int  g_dodoh = 1;

static char g_msg[900];
static char g_result[16000];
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
    ((void(*)(pk_id, pk_sel, double))(objc_msgSend))(req, sel_registerName("setTimeoutInterval:"), 20.0);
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

// ---- alert (main thread) ----
static void pk_show_alert_main(void *ctx) {
    (void)ctx;
    pk_id app = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))((pk_id)objc_getClass("UIApplication"), sel_registerName("sharedApplication"));
    if (!app) { pk_log("alert: no app"); return; }
    pk_id win = 0;
    // iOS 15+: pick the active window from connected scenes
    pk_id scenes = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(app, sel_registerName("connectedScenes"));
    if (scenes) {
        pk_id all = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(scenes, sel_registerName("allObjects"));
        if (all) {
            unsigned long cnt = ((unsigned long(*)(pk_id, pk_sel))(objc_msgSend))(all, sel_registerName("count"));
            for (unsigned long i = 0; i < cnt && !win; i++) {
                pk_id sc = ((pk_id(*)(pk_id, pk_sel, unsigned long))(objc_msgSend))(all, sel_registerName("objectAtIndex:"), i);
                if (!sc) continue;
                pk_id scls = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(sc, sel_registerName("class"));
                pk_id wcls = (pk_id)objc_getClass("UIWindowScene");
                if (wcls && !((BOOL(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(sc, sel_registerName("isKindOfClass:"), wcls)) { (void)scls; continue; }
                pk_id wins = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(sc, sel_registerName("windows"));
                if (!wins) continue;
                unsigned long wc = ((unsigned long(*)(pk_id, pk_sel))(objc_msgSend))(wins, sel_registerName("count"));
                for (unsigned long k = 0; k < wc; k++) {
                    pk_id w = ((pk_id(*)(pk_id, pk_sel, unsigned long))(objc_msgSend))(wins, sel_registerName("objectAtIndex:"), k);
                    if (w && ((BOOL(*)(pk_id, pk_sel))(objc_msgSend))(w, sel_registerName("isKeyWindow"))) { win = w; break; }
                }
                if (!win && wc > 0) win = ((pk_id(*)(pk_id, pk_sel, unsigned long))(objc_msgSend))(wins, sel_registerName("objectAtIndex:"), 0);
            }
        }
    }
    if (!win) win = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(app, sel_registerName("keyWindow"));
    if (!win) {
        pk_id wins = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(app, sel_registerName("windows"));
        if (wins) win = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(wins, sel_registerName("lastObject"));
    }
    if (!win) { pk_log("alert: no window"); return; }
    pk_id root = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(win, sel_registerName("rootViewController"));
    if (!root) { pk_log("alert: no root vc"); return; }
    for (int i = 0; i < 4; i++) {
        pk_id p = ((pk_id(*)(pk_id, pk_sel))(objc_msgSend))(root, sel_registerName("presentedViewController"));
        if (!p) break;
        root = p;
    }
    pk_id alert = ((pk_id(*)(pk_id, pk_sel, pk_id, pk_id, long))(objc_msgSend))((pk_id)objc_getClass("UIAlertController"), sel_registerName("alertControllerWithTitle:message:preferredStyle:"), pk_nsstr("Nextin 入口优选"), pk_nsstr(g_msg), 1);
    if (!alert) { pk_log("alert: no UIAlertController"); return; }
    pk_id ok = ((pk_id(*)(pk_id, pk_sel, pk_id, long, pk_id))(objc_msgSend))((pk_id)objc_getClass("UIAlertAction"), sel_registerName("actionWithTitle:style:handler:"), pk_nsstr("好"), 0, 0);
    if (ok) ((void(*)(pk_id, pk_sel, pk_id))(objc_msgSend))(alert, sel_registerName("addAction:"), ok);
    ((void(*)(pk_id, pk_sel, pk_id, BOOL, pk_id))(objc_msgSend))(root, sel_registerName("presentViewController:animated:completion:"), alert, 1, 0);
    pk_log("alert presented");
}

// ---- alert trampoline for performSelectorOnMainThread ----
static void pk_show_alert_imp(void *self, void *cmd, void *arg) {
    (void)self; (void)cmd; (void)arg;
    pk_show_alert_main(0);
}

static void pk_request_alert(void) {
    void *cls = (void *)objc_getClass("UIApplication");
    if (!cls) { pk_log("alert skipped: no UIApplication"); return; }
    void *sel = (void *)sel_registerName("pkShowAlert:");
    class_addMethod(cls, sel, (void *)pk_show_alert_imp, "v@:@");
    void *app = ((void *(*)(void *, void *))(objc_msgSend))(cls, (void *)sel_registerName("sharedApplication"));
    if (!app) { pk_log("alert skipped: no sharedApplication"); return; }
    ((void (*)(void *, void *, void *, void *, signed char))(objc_msgSend))(app, (void *)sel_registerName("performSelectorOnMainThread:withObject:waitUntilDone:"), sel, 0, 0);
    pk_log("alert requested");
}

// ---- config / worker ----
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
    pk_parse_ports(buf);
}

static void *pk_worker(void *arg) {
    (void)arg;
    sleep(8);
    pk_read_config();
    char lb[600];
    int force = 0;
    char once[900];
    snprintf(once, sizeof(once), "%s/Documents/nextin-pick.once", g_home);
    if (access(once, 0) == 0) { force = 1; unlink(once); }
    if (!force && !g_auto) return 0;

    static char res[3000];
    long prev_ts = 0; char prev_ip[24]; prev_ip[0] = 0;
    char rpath[900];
    snprintf(rpath, sizeof(rpath), "%s/Documents/nextin-pick-result.json", g_home);
    if (pk_read_file(rpath, res, sizeof(res)) > 0) {
        prev_ts = pk_json_long(res, "ts", 0);
        pk_json_str(res, "best_ip", prev_ip, sizeof(prev_ip));
    }
    long now = time(0);
    if (!force && g_interval_min > 0 && prev_ts > 0 && now >= prev_ts && now - prev_ts < (long)g_interval_min * 60) {
        snprintf(lb, sizeof(lb), "skip: last run %ld s ago", now - prev_ts);
        pk_log(lb);
        return 0;
    }

    long t0 = now;
    snprintf(lb, sizeof(lb), "start scan force=%d interval_min=%d", force, g_interval_min);
    pk_log(lb);

    g_ncand = 0; g_ndom = 0; g_ndoh = 0;
    if (prev_ip[0]) { int idx = pk_add_cand(prev_ip); if (idx >= 0) g_cands[idx].from_mem = -1; }
    size_t scanned = pk_scan_memory();
    snprintf(lb, sizeof(lb), "scanned %lu MB cand=%d dom=%d doh=%d", (unsigned long)(scanned >> 20), g_ncand, g_ndom, g_ndoh);
    pk_log(lb);

    {
        int done[PK_MAX_DOM]; memset(done, 0, sizeof(done));
        for (int n = 0; n < 3; n++) {
            int bi = -1;
            for (int i = 0; i < g_ndom; i++) if (!done[i] && (bi < 0 || g_domhits[i] > g_domhits[bi])) bi = i;
            if (bi < 0) break;
            done[bi] = 1;
            snprintf(lb, sizeof(lb), "resolve domain %s hits=%d", g_doms[bi], g_domhits[bi]); pk_log(lb);
            pk_public_dns(g_doms[bi], 0);
        }
        /* remember best domain for private DoH */
        int bd = 0; for (int i = 1; i < g_ndom; i++) if (g_domhits[i] > g_domhits[bd]) bd = i;
        if (g_ndom > 0 && bd != 0) { char t[128]; snprintf(t, sizeof(t), "%s", g_doms[0]); snprintf(g_doms[0], sizeof(g_doms[0]), "%s", g_doms[bd]); snprintf(g_doms[bd], sizeof(g_doms[0]), "%s", t); }
    }
    snprintf(lb, sizeof(lb), "after public dns cand=%d", g_ncand);
    pk_log(lb);

    if (g_dodoh && g_ndoh > 0 && g_ndom > 0) {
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

    pk_test_candidates();
    int best = -1;
    for (int i = 0; i < g_ncand; i++) if (g_cands[i].valid && (best < 0 || g_cands[i].score < g_cands[best].score)) best = i;

    long dur = time(0) - t0;
    int o = 0;
    o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "{\"version\":1,\"ts\":%ld,\"dur_s\":%ld,\"scanned_mb\":%lu,\"best_ip\":\"%s\",\"best_score\":%d,\"ports\":[", now, dur, (unsigned long)(scanned >> 20), best >= 0 ? g_cands[best].ip : "", best >= 0 ? g_cands[best].score : -1);
    for (int p = 0; p < g_nports; p++) o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s%d", p ? "," : "", g_ports[p]);
    o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "],\"candidates\":[");
    for (int i = 0; i < g_ncand && o < (int)sizeof(g_result) - 400; i++) {
        PkCand *c = &g_cands[i];
        o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s{\"ip\":\"%s\",\"hits\":%d,\"mem\":%d,\"dns\":%d,\"ok\":%d,\"lat\":[", i ? "," : "", c->ip, c->hits, c->from_mem, c->from_dns, c->valid);
        for (int p = 0; p < g_nports; p++) o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "%s%d", p ? "," : "", c->lat[p]);
        o += snprintf(g_result + o, sizeof(g_result) - (size_t)o, "],\"score\":%d}", c->score);
    }
    snprintf(g_result + o, sizeof(g_result) - (size_t)o, "],\"gist\":\"%s\"}\n", g_gist_status);

    g_msg[0] = 0;
    if (best < 0) {
        snprintf(g_msg, sizeof(g_msg), "没有可用入口：%d 个候选全部失败。\n检查网络后重开 Nextin 重试。", g_ncand);
    } else {
        PkCand *b = &g_cands[best];
        int mo = snprintf(g_msg, sizeof(g_msg), "最优入口：%s\n总延迟 %d ms，用时 %ld 秒\n", b->ip, b->score, dur);
        for (int p = 0; p < g_nports && mo < (int)sizeof(g_msg) - 40; p++) {
            mo += snprintf(g_msg + mo, sizeof(g_msg) - (size_t)mo, "端口 %d：%d ms  ", g_ports[p], b->lat[p]);
        }
        if (mo < (int)sizeof(g_msg) - 120) {
            mo += snprintf(g_msg + mo, sizeof(g_msg) - (size_t)mo, "\n候选 %d 个（扫描 %lu MB）", g_ncand, (unsigned long)(scanned >> 20));
        }
        int ok = pk_gist_update(b->ip);
        {
            char gpat[80]; snprintf(gpat, sizeof(gpat), "\"gist\":\"%s\"", "skip");
            char *gp = (char *)memmem(g_result, strlen(g_result), gpat, strlen(gpat));
            if (gp) {
                char gnew[120]; int gl = snprintf(gnew, sizeof(gnew), "\"gist\":\"%s\"", g_gist_status);
                if (gl < (int)strlen(gpat)) { char *rest = gp + strlen(gpat); size_t restlen = strlen(rest) + 1; memmove(gp + gl, rest, restlen); }
                if (gl > 0) memcpy(gp, gnew, (size_t)gl);
            }
        }
        if (ok && mo < (int)sizeof(g_msg) - 60) snprintf(g_msg + mo, sizeof(g_msg) - (size_t)mo, "\n%s", g_gist_status);
    }
    pk_write_file("nextin-pick-result.json", g_result, (int)strlen(g_result));
    if (force && best < 0) {
        int mfd = open(once, PK_O_WRONLY | PK_O_CREAT | PK_O_TRUNC, 0600);
        if (mfd >= 0) { write(mfd, "retry", 5); close(mfd); }
    }
    snprintf(lb, sizeof(lb), "done best=%s score=%d dur=%lds cand=%d gist=%s", best >= 0 ? g_cands[best].ip : "none", best >= 0 ? g_cands[best].score : -1, dur, g_ncand, g_gist_status);
    pk_log(lb);
    pk_request_alert();
    return 0;
}

__attribute__((constructor))
static void pk_init(void) {
    const char *home = getenv("HOME");
    if (!home || !*home) return;
    snprintf(g_home, sizeof(g_home), "%s", home);
    unsigned long tid = 0;
    if (pthread_create(&tid, 0, pk_worker, 0) == 0) pthread_detach(tid);
}







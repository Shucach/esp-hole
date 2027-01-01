/* netutil.c - see netutil.h. */
#include "netutil.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>

#include "plat.h"

bool net_parse_ip4(const char *s, uint32_t *out)
{
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1) {
        return false;
    }
    *out = a.s_addr;
    return true;
}

bool net_parse_ip6(const char *s, uint8_t out[16])
{
    return s && inet_pton(AF_INET6, s, out) == 1;
}

bool net_parse_upstream(const char *s, dns_upstream_t *out)
{
    char tmp[24];
    if (!s || strlen(s) >= sizeof(tmp)) {
        return false;
    }
    strcpy(tmp, s);
    unsigned port = 53;
    char *colon = strchr(tmp, ':');
    if (colon) {
        *colon = '\0';
        const char *p = colon + 1;
        if (!*p || strlen(p) > 5) {
            return false;
        }
        port = 0;
        for (; *p; p++) {
            if (*p < '0' || *p > '9') {
                return false;
            }
            port = port * 10 + (unsigned)(*p - '0');
        }
        if (port == 0 || port > 65535) {
            return false;
        }
    }
    uint32_t ip;
    if (!net_parse_ip4(tmp, &ip)) {
        return false;
    }
    out->ip = ip;
    out->port = (uint16_t)port;
    return true;
}

const char *net_ip4_str(uint32_t ip, char buf[16])
{
    inet_ntop(AF_INET, &ip, buf, 16);
    return buf;
}

int net_format_upstream(const dns_upstream_t *u, char *buf, size_t cap)
{
    char ip[16];
    net_ip4_str(u->ip, ip);
    if (u->port && u->port != 53) {
        return snprintf(buf, cap, "%s:%u", ip, (unsigned)u->port);
    }
    return snprintf(buf, cap, "%s", ip);
}

bool net_client_is_lan4(uint32_t ip, uint32_t ap_ip)
{
    return dns_engine_is_local(ip) || (ap_ip && ((ip ^ ap_ip) & htonl(0xFFFFFF00u)) == 0);
}

static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};

uint32_t net_client_key6(const uint8_t a[16])
{
    uint32_t ip;
    if (memcmp(a, mapped, 12) == 0) {
        memcpy(&ip, a + 12, 4);
        return ip;
    }
    return plat_crc32(0, a, 8);
}

bool net_client_is_lan6(const uint8_t a[16], uint32_t ap_ip)
{
    if (memcmp(a, mapped, 12) == 0) {
        uint32_t ip;
        memcpy(&ip, a + 12, 4);
        return net_client_is_lan4(ip, ap_ip);
    }
    return (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) || (a[0] & 0xFE) == 0xFC; /* link-local, ULA */
}

void net_rx_budget_init(net_rx_budget_t *b, int32_t max_ms)
{
    b->left_ms = max_ms;
    b->at_ms = plat_ms();
}

int net_recv_budget(int fd, void *buf, size_t len, int flags, net_rx_budget_t *b, int32_t max_ms)
{
    int64_t now = plat_ms();
    int64_t left = b->left_ms + (now - b->at_ms) / 10;
    left = left > max_ms ? max_ms : left;
    int r;
    for (;;) {
        ssize_t n = recv(fd, buf, len, flags | MSG_DONTWAIT);
        if (n >= 0) {
            r = (int)n;
            break;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            r = NET_RECV_ERR;
            break;
        }
        if (left <= 0) {
            r = NET_RECV_TIMEOUT;
            break;
        }
        fd_set f;
        FD_ZERO(&f);
        FD_SET(fd, &f);
        struct timeval tv = {(long)(left / 1000), (int)(left % 1000) * 1000};
        if (select(fd + 1, &f, NULL, NULL, &tv) < 0 && errno != EINTR) {
            r = NET_RECV_ERR;
            break;
        }
        int64_t t = plat_ms();
        left -= t - now;
        now = t;
    }
    b->left_ms = (int32_t)(left > 0 ? left : 0);
    b->at_ms = now;
    return r;
}

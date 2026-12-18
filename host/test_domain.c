#include "domain.h"
#include "test.h"

typedef struct {
    char keys[16][DOMAIN_KEY_BUF];
    int n;
} collect_t;

static int collect(void *ctx, const char *key, size_t len)
{
    collect_t *c = ctx;
    if (c->n < 16) {
        memcpy(c->keys[c->n], key, len);
        c->keys[c->n][len] = 0;
        c->n++;
    }
    return 0;
}

static collect_t parse(const char *text, list_fmt_t fmt, list_stats_t *st)
{
    collect_t c = {0};
    list_parser_t *p = malloc(sizeof(*p));
    list_parser_init(p, fmt, false, collect, &c);
    /* feed in awkward chunk sizes to exercise the splitter */
    size_t len = strlen(text);
    for (size_t i = 0; i < len; i += 3) {
        list_parser_feed(p, text + i, len - i < 3 ? len - i : 3);
    }
    list_parser_finish(p);
    if (st) {
        *st = p->st;
    }
    free(p);
    return c;
}

void test_domain(void)
{
    char out[DOMAIN_KEY_BUF];
    bool wc;
    CHECK_EQ_INT(domain_normalize("Example.COM.", 12, out, &wc), 11);
    CHECK_EQ_STR(out, "example.com");
    CHECK(!wc);
    CHECK_EQ_INT(domain_normalize("*.ads.example.com", 17, out, &wc), 15);
    CHECK(wc);
    CHECK_EQ_INT(domain_normalize("com", 3, out, &wc), -1);          /* single label */
    CHECK_EQ_INT(domain_normalize("1.2.3.4", 7, out, &wc), -1);      /* numeric TLD */
    CHECK_EQ_INT(domain_normalize("a..b", 4, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("bad domain.com", 14, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("ex\xc3\xa4mple.com", 13, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("_dmarc.x-y.org", 14, out, &wc), 14);
    char lab64[80];
    memset(lab64, 'a', 64);
    strcpy(lab64 + 64, ".com");
    CHECK_EQ_INT(domain_normalize(lab64, strlen(lab64), out, &wc), -1);
    memset(lab64, 'a', 63);
    strcpy(lab64 + 63, ".com");
    CHECK(domain_normalize(lab64, strlen(lab64), out, &wc) == 67);

    char key[DOMAIN_KEY_BUF], back[DOMAIN_KEY_BUF];
    CHECK_EQ_INT(domain_to_key("ads.example.com", 15, false, key), 15);
    CHECK_EQ_STR(key, "com.example.ads");
    CHECK_EQ_INT(domain_to_key("example.com", 11, true, key), 12);
    CHECK_EQ_STR(key, "com.example.");
    size_t bl = key_to_domain(key, 12, back, &wc);
    back[bl] = 0;
    CHECK_EQ_STR(back, "example.com");
    CHECK(wc);
    CHECK_EQ_INT(domain_rule_to_key("*.Tracker.net", 13, key), 12);
    CHECK_EQ_STR(key, "net.tracker.");

    list_stats_t st;
    collect_t c = parse("\xEF\xBB\xBF# comment\n"
                        "0.0.0.0 ads.example.com\r\n"
                        "127.0.0.1 localhost\n"
                        "0.0.0.0 a.test.org b.test.org # two\n"
                        "\n"
                        "   plain.example.net   \n"
                        "||adblock.example.io^\n"
                        "||withmod.example.io^$third-party\n"
                        "@@||allowed.example.io^\n"
                        "example.com##.banner\n"
                        "/regex.*/\n"
                        ":: v6.example.com\n"
                        "not a domain\n"
                        "0.0.0.0 bad..name\n",
                        LIST_FMT_AUTO, &st);
    CHECK_EQ_INT(c.n, 6);
    CHECK_EQ_STR(c.keys[0], "com.example.ads");
    CHECK_EQ_STR(c.keys[1], "org.test.a");
    CHECK_EQ_STR(c.keys[2], "org.test.b");
    CHECK_EQ_STR(c.keys[3], "net.example.plain");
    CHECK_EQ_STR(c.keys[4], "io.example.adblock.");
    CHECK_EQ_STR(c.keys[5], "com.example.v6");
    CHECK_EQ_INT(st.valid, 6);
    CHECK_EQ_INT(st.invalid, 2);

    /* Over-long line is skipped, following line still parsed. */
    char *big = malloc(2000);
    memset(big, 'x', 1500);
    strcpy(big + 1500, "\nok.example.com\n");
    c = parse(big, LIST_FMT_AUTO, &st);
    free(big);
    CHECK_EQ_INT(c.n, 1);
    CHECK_EQ_INT(st.too_long, 1);

    /* Strict formats */
    c = parse("example.com\n0.0.0.0 x.example.com\n", LIST_FMT_HOSTS, &st);
    CHECK_EQ_INT(c.n, 1);
    CHECK_EQ_STR(c.keys[0], "com.example.x");

    CHECK(domain_looks_like_ip("0.0.0.0", 7));
    CHECK(domain_looks_like_ip("::1", 3));
    CHECK(!domain_looks_like_ip("example.com", 11));
    CHECK(!domain_looks_like_ip("1.2.3", 5));
}

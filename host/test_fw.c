/* test_fw.c - firmware update decisions (components/eh_app/fw_policy.c). */
#include "fw_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test.h"

#define SLOT 0x140000u
#define SHA "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void t_version(void)
{
    static const char *const good[] = {"0.0.0", "1.2.3", "10.20.30", "9999.0.1"};
    static const char *const bad[] = {"",      "1",      "1.2",     "1.2.",    "1.2.3.",  "1.2.3.4", "v1.2.3", "1.2.3-rc1",
                                      "01.2.3", "1.02.3", "1..3",    "-1.2.3",  "1.2.3 ",  "1.2.x",   "10000.0.0",
                                      "1.2.99999999999999999999", "../../x"};
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        CHECK(fw_version_ok(good[i]));
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(!fw_version_ok(bad[i]));
    }
    CHECK(!fw_version_ok(NULL));

    CHECK_EQ_INT(fw_version_cmp("1.2.3", "1.2.3"), 0);
    CHECK(fw_version_cmp("1.2.10", "1.2.9") > 0); /* numbers, not text */
    CHECK(fw_version_cmp("1.10.0", "1.9.9") > 0);
    CHECK(fw_version_cmp("2.0.0", "1.99.99") > 0);
    CHECK(fw_version_cmp("1.1.9", "1.2.0") < 0);
    CHECK(fw_version_cmp("1.2.0", "1.2.0-dev") > 0);
    CHECK(fw_version_cmp("v1.2.0-3-gabc-dirty", "1.2.0") < 0);
    CHECK(fw_version_cmp("v1.2.0", "1.2.0") == 0);
    CHECK(fw_version_cmp("1.2.0-dev", "1.1.9") > 0);
    CHECK(fw_version_cmp("garbage", "0.0.1") < 0); /* a broken version can always be updated */
    CHECK(fw_version_cmp("garbage", "x") == 0);
}

static void t_split(void)
{
    uint8_t sig[FW_SIG_MAX];
    size_t sl = 0, bl = 0;
    const char *body = NULL;
    const char ok[] = "AAEC/w==\n{\"a\":1}\n";
    CHECK(fw_manifest_split(ok, sizeof(ok) - 1, sig, &sl, &body, &bl));
    CHECK_EQ_INT(sl, 4);
    CHECK(sig[0] == 0 && sig[1] == 1 && sig[2] == 2 && sig[3] == 0xFF);
    CHECK_EQ_INT(bl, 8); /* every byte after the first line is signed, also the last newline */
    CHECK_EQ_STR(body, "{\"a\":1}\n");
    CHECK(fw_manifest_split("AAEC\nx", 6, sig, &sl, &body, &bl) && sl == 3);
    CHECK(fw_manifest_split("AAE=\nx", 6, sig, &sl, &body, &bl) && sl == 2);

    static const char *const bad[] = {"", "\n", "\n{}", "AAEC", "AAEC\n", "AAE\n{}", "A=EC\n{}", "AA!C\n{}",
                                      "====\n{}", "=\n{}", "<html>\n<body>", "AAEC\r\n{}"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(!fw_manifest_split(bad[i], strlen(bad[i]), sig, &sl, &body, &bl));
    }
    /* the longest signature that fits, and one byte more */
    char big[200];
    memset(big, 'A', sizeof(big));
    big[108] = '\n'; /* 81 bytes */
    CHECK(!fw_manifest_split(big, sizeof(big), sig, &sl, &body, &bl));
    big[107] = '='; /* 80 bytes */
    CHECK(fw_manifest_split(big, sizeof(big), sig, &sl, &body, &bl));
    CHECK_EQ_INT(sl, 80);
}

static fw_manifest_t s_m;
static char s_err[96];

static fw_offer_t offer(const char *json, const char *current)
{
    s_err[0] = '\0';
    return fw_manifest_parse(json, "esp32c3", current, SLOT, &s_m, s_err, sizeof(s_err));
}

static char s_json[2048];
static const char *mk(const char *version, const char *layout, const char *file, const char *size, const char *sha)
{
    snprintf(s_json, sizeof(s_json),
             "{\"product\":\"esphole\",\"version\":\"%s\",\"notes\":\"<b>New</b>\\nthings\",\"images\":{"
             "\"esp32s3\":{\"layout\":2,\"file\":\"other.bin\",\"size\":999999,\"sha256\":\"" SHA "\"},"
             "\"esp32c3\":{\"layout\":%s,\"file\":\"%s\",\"size\":%s,\"sha256\":\"%s\"}}}",
             version, layout, file, size, sha);
    return s_json;
}

static void t_manifest(void)
{
    CHECK_EQ_INT(offer(mk("1.3.0", "2", "esphole-1.3.0-esp32c3-app.bin", "1100000", SHA), "1.2.0"), FW_NEWER);
    CHECK_EQ_STR(s_m.version, "1.3.0");
    CHECK_EQ_STR(s_m.file, "esphole-1.3.0-esp32c3-app.bin");
    CHECK_EQ_STR(s_m.notes, "<b>New</b>\nthings"); /* the UI shows it as text */
    CHECK_EQ_INT(s_m.size, 1100000);
    CHECK(s_m.sha256[0] == 0 && s_m.sha256[1] == 0x11 && s_m.sha256[31] == 0xff);

    /* same version, downgrade: a valid signature on an old release does not help */
    CHECK_EQ_INT(offer(mk("1.2.0", "2", "a.bin", "1100000", SHA), "1.2.0"), FW_UP_TO_DATE);
    CHECK_EQ_INT(offer(mk("1.1.0", "2", "a.bin", "1100000", SHA), "1.2.0"), FW_UP_TO_DATE);
    CHECK_EQ_STR(s_err, "");
    CHECK_EQ_INT(offer(mk("1.2.0", "2", "a.bin", "1100000", SHA), "1.2.0-dev"), FW_NEWER);

    /* another partition table: tell the user, never install */
    CHECK_EQ_INT(offer(mk("2.0.0", "3", "a.bin", "1100000", SHA), "1.2.0"), FW_NEEDS_USB);
    CHECK_EQ_STR(s_m.version, "2.0.0");
    CHECK_EQ_INT(s_m.size, 0);

    /* limits of the image */
    CHECK_EQ_INT(offer(mk("1.3.0", "2", "a.bin", "1310720", SHA), "1.2.0"), FW_NEWER); /* exactly the slot */
    static const char *const sizes[] = {"1310721", "0", "-1", "100", "1e300", "\"1100000\"", "null"};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        CHECK_EQ_INT(offer(mk("1.3.0", "2", "a.bin", sizes[i], SHA), "1.2.0"), FW_INVALID);
        CHECK(s_err[0]);
    }
    static const char *const files[] = {"", "../x.bin", ".hidden", "a/b.bin", "a b.bin", "a?x=1", "a%2fb", "a\\\\b",
                                        "0123456789012345678901234567890123456789012345678901234567890123"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        CHECK_EQ_INT(offer(mk("1.3.0", "2", files[i], "1100000", SHA), "1.2.0"), FW_INVALID);
    }
    CHECK_EQ_INT(offer(mk("1.3.0", "2", "a.bin", "1100000", "00"), "1.2.0"), FW_INVALID);
    CHECK_EQ_INT(offer(mk("1.3.0", "2", "a.bin", "1100000", "zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
                       "1.2.0"), FW_INVALID);
    CHECK_EQ_INT(offer(mk("1.3", "2", "a.bin", "1100000", SHA), "1.2.0"), FW_INVALID);
    CHECK_EQ_INT(offer(mk("1.3.0", "null", "a.bin", "1100000", SHA), "1.2.0"), FW_INVALID);

    /* a release without an image for this chip is no error */
    CHECK_EQ_INT(offer("{\"product\":\"esphole\",\"version\":\"9.0.0\",\"images\":{}}", "1.2.0"), FW_UP_TO_DATE);
    CHECK_EQ_STR(s_err, "version 9.0.0 is not available for this board (esp32c3)");
    CHECK_EQ_INT(offer("{\"product\":\"esphole\",\"version\":\"9.0.0\"}", "1.2.0"), FW_UP_TO_DATE);
    static const char *const junk[] = {"", "{", "[]", "null", "{}", "<html>", "{\"product\":\"other\",\"version\":\"9.0.0\"}",
                                       "{\"product\":\"esphole\"}", "{\"product\":\"esphole\",\"version\":9}",
                                       "[[[[[[[[[[[[[[[[[[[[[[[["};
    for (size_t i = 0; i < sizeof(junk) / sizeof(junk[0]); i++) {
        CHECK_EQ_INT(offer(junk[i], "1.2.0"), FW_INVALID);
        CHECK(s_err[0]);
    }
}

static void t_notes(void)
{
    /* too long: cut at a character, not inside one */
    char *j = malloc(4000);
    strcpy(j, "{\"product\":\"esphole\",\"version\":\"9.0.0\",\"notes\":\"x");
    for (int i = 0; i < 400; i++) {
        strcat(j, "\xD1\x97"); /* two bytes each, at odd offsets */
    }
    strcat(j, "\",\"images\":{\"esp32c3\":{\"layout\":3}}}");
    CHECK_EQ_INT(offer(j, "1.2.0"), FW_NEEDS_USB);
    CHECK_EQ_INT(strlen(s_m.notes), 599);
    CHECK((unsigned char)s_m.notes[598] == 0x97);
    free(j);
}

/* Feed in pieces of `step` bytes; "?" = not a complete list, else version and "+" for a pre-release. */
static const char *scan(const char *json, size_t step)
{
    static char r[24];
    fw_releases_t s;
    fw_releases_begin(&s);
    for (size_t i = 0, n = strlen(json); i < n; i += step) {
        fw_releases_feed(&s, json + i, n - i < step ? n - i : step);
    }
    snprintf(r, sizeof(r), "%s%s", fw_releases_end(&s) ? s.best : "?", fw_releases_end(&s) && s.best_pre ? "+" : "");
    return r;
}

static void t_releases(void)
{
    /* shape of the GitHub API: tag, flag, then files with members of their own */
#define REL(tag, pre) "{\"url\":\"https://x/1\",\"author\":{\"login\":\"a\",\"site_admin\":true},\"tag_name\":\"" tag \
    "\",\"name\":\"EspHole\",\"draft\":false,\"prerelease\":" pre ",\"assets\":[{\"name\":\"f.bin\",\"size\":5," \
    "\"uploader\":{\"id\":1}},{\"name\":\"g\"}],\"body\":\"notes \\\"tag_name\\\":\\\"v9.9.9\\\" [{ \\\\\"}"
    static const struct {
        const char *json, *want;
    } t[] = {
        {"[]", ""},
        {"[" REL("v1.1.0", "false") "]", "1.1.0"},
        {"[" REL("v1.3.0", "true") "," REL("v1.2.0", "false") "]", "1.3.0+"},
        {"[" REL("v1.2.0", "false") "," REL("v1.3.0", "true") "]", "1.3.0+"}, /* the order does not matter */
        {"[" REL("v1.10.0", "false") "," REL("v1.9.0", "true") "]", "1.10.0"},
        {"[" REL("v2.0.0-beta1", "true") "," REL("nightly", "true") "," REL("1.5.0", "true") "," REL("v1.2.0", "false") "]", "1.2.0"},
        {" [ { \"prerelease\" : true , \"tag_name\" : \"v1.3.0\" } ]\n", "1.3.0+"},
        {"[{\"tag_name\":\"v1.3.0\",\"x\":{\"tag_name\":\"v8.0.0\",\"prerelease\":true}}]", "1.3.0"}, /* only at the top of a release */
        {"[{\"x\":\"tag_name\",\"y\":\"v8.0.0\"},{\"tag_name\":null,\"prerelease\":true}]", ""},
        {"[{\"tag_name\":\"v1.3.0\"},{\"prerelease\":true}]", "1.3.0"}, /* the flag belongs to its own release */
        {"[{\"tag_name\":\"v1.2.3000000000000000000000000000000000000\"}]", ""},
        {"", "?"},
        {"{\"message\":\"API rate limit exceeded\"}", "?"},
        {"<html><body>[]</body></html>", "?"},
        {"\"a\"[]", "?"},
        {"[][]", "?"},
        {"[]]", "?"},
        {"]", "?"},
        {"[{\"tag_name\":\"v1.3.0\"", "?"}, /* cut off */
        {"[{\"tag_name\":\"v1.3.0\"}", "?"},
        {"[{\"tag_name\":\"v1.3", "?"},
    };
    static const size_t steps[] = {1, 2, 3, 7, 100000};
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        for (size_t k = 0; k < sizeof(steps) / sizeof(steps[0]); k++) {
            CHECK_EQ_STR(scan(t[i].json, steps[k]), t[i].want);
        }
    }
    /* nesting beyond the counter, random damage: no crash, no wrong memory access */
    char deep[600];
    memset(deep, '[', sizeof(deep) - 1);
    deep[sizeof(deep) - 1] = '\0';
    CHECK_EQ_STR(scan(deep, 50), "?");
    static const char base[] = "[" REL("v1.3.0", "true") "," REL("v1.2.0", "false") "]";
    char m[sizeof(base)];
    uint32_t x = 1;
    for (int i = 0; i < 20000; i++) {
        memcpy(m, base, sizeof(base));
        for (int k = 0; k < 3; k++) {
            x = x * 1664525u + 1013904223u;
            m[(x >> 8) % (sizeof(base) - 1)] = "\"\\{}[]:,tv19."[(x >> 24) % 14];
        }
        const char *r = scan(m, 1 + (x >> 16) % 60);
        if (r[0] && r[0] != '?') {
            char v[24];
            snprintf(v, sizeof(v), "%s", r);
            v[strcspn(v, "+")] = '\0';
            CHECK(fw_version_ok(v));
        }
    }
#undef REL
}

static void t_image(void)
{
    uint8_t h[256] = {0};
    char err[96];
    h[0] = 0xE9;
    memcpy(h + 32, "\x32\x54\xCD\xAB", 4);
    strcpy((char *)h + 48, "1.3.0");
    strcpy((char *)h + 80, "esphole");
    CHECK(fw_image_head_ok(h, sizeof(h), "1.3.0", err, sizeof(err)));
    CHECK(!fw_image_head_ok(h, FW_HEAD_MIN - 1, "1.3.0", err, sizeof(err)));
    CHECK(!fw_image_head_ok(h, sizeof(h), "1.3.1", err, sizeof(err)));
    CHECK_EQ_STR(err, "the file is another version than announced");
    h[80] = 'E';
    CHECK(!fw_image_head_ok(h, sizeof(h), "1.3.0", err, sizeof(err)));
    CHECK_EQ_STR(err, "the file is not EspHole firmware");
    h[80] = 'e';
    h[32] ^= 1;
    CHECK(!fw_image_head_ok(h, sizeof(h), "1.3.0", err, sizeof(err)));
    h[32] ^= 1;
    h[0] = 0x45; /* a blocklist database starts with "EHDB" */
    CHECK(!fw_image_head_ok(h, sizeof(h), "1.3.0", err, sizeof(err)));
}

static void t_restart(void)
{
    const fw_rec_t inst = {.state = FW_REC_INSTALLING, .version = "1.3.0", .from = "1.2.0", .target = 0x150000};
    fw_rec_t r = {0};
    CHECK(!fw_rec_boot(&r, 0x10000, "1.2.0", false)); /* nothing was installed */
    r = inst;
    CHECK(!fw_rec_boot(&r, 0x150000, "1.3.0", true)); /* first start: the self-check decides */
    CHECK_EQ_INT(r.state, FW_REC_INSTALLING);
    CHECK(fw_rec_boot(&r, 0x150000, "1.3.0", false)); /* confirmed, power lost before the record was written */
    CHECK_EQ_INT(r.state, FW_REC_DONE);
    CHECK(!fw_rec_boot(&r, 0x150000, "1.3.0", false)); /* one flash write only */
    r = inst;
    CHECK(fw_rec_boot(&r, 0x10000, "1.2.0", false)); /* the bootloader went back */
    CHECK_EQ_INT(r.state, FW_REC_ROLLED_BACK);
    CHECK_EQ_STR(r.version, "1.3.0");
    CHECK(!fw_rec_boot(&r, 0x10000, "1.2.0", false));
    /* flashed over USB since: the old message would be wrong */
    CHECK(fw_rec_boot(&r, 0x10000, "1.3.0", false)); /* the version that was rolled back runs now */
    CHECK_EQ_INT(r.state, FW_REC_NONE);
    CHECK_EQ_STR(r.version, "");
    r = inst;
    r.state = FW_REC_DONE;
    CHECK(fw_rec_boot(&r, 0x10000, "1.2.0", false));
    CHECK_EQ_INT(r.state, FW_REC_NONE);
    CHECK_EQ_STR(fw_rec_name(FW_REC_NONE), "none");
    CHECK_EQ_STR(fw_rec_name(FW_REC_DONE), "updated");
    CHECK_EQ_STR(fw_rec_name(FW_REC_ROLLED_BACK), "rolled_back");
    CHECK_EQ_STR(fw_rec_name(200), "none");
}

static void t_selfcheck(void)
{
    uint32_t good = 0;
    CHECK_EQ_INT(fw_check_step(&good, true, 10), FW_CHECK_WAIT);
    CHECK_EQ_INT(fw_check_step(&good, true, 20), FW_CHECK_WAIT);
    CHECK_EQ_INT(fw_check_step(&good, false, 30), FW_CHECK_WAIT); /* in a row */
    CHECK_EQ_INT(fw_check_step(&good, true, 40), FW_CHECK_WAIT);
    CHECK_EQ_INT(fw_check_step(&good, true, 50), FW_CHECK_WAIT);
    CHECK_EQ_INT(fw_check_step(&good, true, 60), FW_CHECK_CONFIRM);
    good = 0;
    CHECK_EQ_INT(fw_check_step(&good, false, FW_CHECK_LIMIT_S - 1), FW_CHECK_WAIT);
    CHECK_EQ_INT(fw_check_step(&good, false, FW_CHECK_LIMIT_S), FW_CHECK_ROLLBACK);
    good = 2; /* the third success counts even at the limit */
    CHECK_EQ_INT(fw_check_step(&good, true, FW_CHECK_LIMIT_S + 5), FW_CHECK_CONFIRM);

    CHECK_EQ_INT(fw_next_check(0, false), FW_FIRST_CHECK_S);
    CHECK_EQ_INT(fw_next_check(200, true), 200 + 86400);
    CHECK_EQ_INT(fw_next_check(200, false), 200 + 3600);
}

void test_fw(void)
{
    t_version();
    t_split();
    t_manifest();
    t_notes();
    t_releases();
    t_image();
    t_restart();
    t_selfcheck();
}

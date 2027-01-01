/* fw_policy.c - see fw_policy.h. */
#include "fw_policy.h"

#include <stdio.h>
#include <string.h>

#include "json_in.h"
#include "settings.h" /* json_str, json_num */

/* ---- versions -------------------------------------------------------------- */

/* Returns the end of the number, NULL if there is none. */
static const char *number(const char *s, uint32_t *out)
{
    uint32_t v = 0;
    int n = 0;
    while (s[n] >= '0' && s[n] <= '9') {
        v = v * 10 + (uint32_t)(s[n] - '0');
        if (++n > 4) {
            return NULL;
        }
    }
    *out = v;
    return n == 0 || (n > 1 && s[0] == '0') ? NULL : s + n;
}

/* "x.y.z" at the start of s; returns what follows, NULL if unreadable. */
static const char *triple(const char *s, uint32_t v[3])
{
    for (int i = 0; i < 3; i++) {
        s = number(s, &v[i]);
        if (!s || (i < 2 && *s++ != '.')) {
            return NULL;
        }
    }
    return s;
}

bool fw_version_ok(const char *v)
{
    uint32_t t[3];
    const char *end = v ? triple(v, t) : NULL;
    return end && *end == '\0';
}

int fw_version_cmp(const char *a, const char *b)
{
    uint32_t v[2][4];
    const char *s[2] = {a, b};
    for (int i = 0; i < 2; i++) {
        const char *end = triple(s[i] + (s[i][0] == 'v'), v[i]);
        if (!end) {
            memset(v[i], 0, sizeof(v[i]));
        } else {
            v[i][3] = *end == '\0'; /* a release is newer than its pre-releases */
        }
    }
    for (int i = 0; i < 4; i++) {
        if (v[0][i] != v[1][i]) {
            return v[0][i] < v[1][i] ? -1 : 1;
        }
    }
    return 0;
}

/* ---- manifest ---------------------------------------------------------------- */

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

static bool b64_decode(const char *s, size_t len, uint8_t *out, size_t cap, size_t *outlen)
{
    size_t n = 0;
    uint32_t acc = 0;
    int bits = 0;
    if (len == 0 || len % 4) {
        return false;
    }
    size_t pad = s[len - 1] == '=' ? (s[len - 2] == '=' ? 2 : 1) : 0;
    for (size_t i = 0; i < len - pad; i++) {
        int v = b64_val(s[i]);
        if (v < 0) {
            return false;
        }
        acc = (acc << 6 | (uint32_t)v) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n == cap) {
                return false;
            }
            out[n++] = (uint8_t)(acc >> bits);
        }
    }
    *outlen = n;
    return true;
}

bool fw_manifest_split(const char *buf, size_t len, uint8_t sig[FW_SIG_MAX], size_t *siglen, const char **body,
                       size_t *bodylen)
{
    const char *nl = memchr(buf, '\n', len);
    if (!nl || !b64_decode(buf, (size_t)(nl - buf), sig, FW_SIG_MAX, siglen)) {
        return false;
    }
    *body = nl + 1;
    *bodylen = len - (size_t)(nl + 1 - buf);
    return *bodylen > 0;
}

static bool hex32(const char *s, uint8_t out[32])
{
    if (!s || strlen(s) != 64) {
        return false;
    }
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0) {
            return false;
        }
        out[i / 2] = (uint8_t)(i % 2 ? out[i / 2] << 4 | v : v);
    }
    return true;
}

/* Becomes a part of the download URL. */
static bool file_ok(const char *f, size_t cap)
{
    if (!f || !f[0] || f[0] == '.' || strlen(f) >= cap) {
        return false;
    }
    for (; *f; f++) {
        if (!((*f >= 'a' && *f <= 'z') || (*f >= 'A' && *f <= 'Z') || (*f >= '0' && *f <= '9') || *f == '.' ||
              *f == '-' || *f == '_')) {
            return false;
        }
    }
    return true;
}

static fw_offer_t parse(const cJSON *j, const char *chip, const char *current, uint32_t slot_size, fw_manifest_t *m,
                        char *err, size_t errlen)
{
    const char *product = json_str(j, "product");
    const char *version = json_str(j, "version");
    const char *notes = json_str(j, "notes");
    if (!product || strcmp(product, "esphole") != 0 || !fw_version_ok(version)) {
        snprintf(err, errlen, "update information is not valid");
        return FW_INVALID;
    }
    snprintf(m->version, sizeof(m->version), "%s", version);
    if (fw_version_cmp(version, current) <= 0) {
        return FW_UP_TO_DATE; /* also refuses downgrades */
    }
    const cJSON *img = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(j, "images"), chip);
    if (!img) {
        snprintf(err, errlen, "version %s is not available for this board (%s)", m->version, chip);
        return FW_UP_TO_DATE;
    }
    size_t n = notes ? strlen(notes) : 0;
    if (n > FW_NOTES_MAX) {
        n = FW_NOTES_MAX;
        while (n > 0 && ((unsigned char)notes[n] & 0xC0) == 0x80) {
            n--; /* do not cut a UTF-8 character in half */
        }
    }
    if (n) {
        memcpy(m->notes, notes, n);
    }
    double layout = 0, size = 0;
    if (!json_num(img, "layout", &layout)) {
        snprintf(err, errlen, "update information is not valid");
        return FW_INVALID;
    }
    if (layout != FW_LAYOUT) {
        return FW_NEEDS_USB;
    }
    const char *file = json_str(img, "file");
    if (!file_ok(file, sizeof(m->file)) || !json_num(img, "size", &size) || !hex32(json_str(img, "sha256"), m->sha256)) {
        snprintf(err, errlen, "update information is not valid");
        return FW_INVALID;
    }
    if (!(size >= FW_MIN_IMAGE && size <= slot_size)) {
        snprintf(err, errlen, "version %s does not fit into this device", m->version);
        return FW_INVALID;
    }
    snprintf(m->file, sizeof(m->file), "%s", file);
    m->size = (uint32_t)size;
    return FW_NEWER;
}

fw_offer_t fw_manifest_parse(const char *body, const char *chip, const char *current, uint32_t slot_size,
                             fw_manifest_t *m, char *err, size_t errlen)
{
    memset(m, 0, sizeof(*m));
    cJSON *j = json_parse_body(body);
    fw_offer_t r = parse(j, chip, current, slot_size, m, err, errlen);
    cJSON_Delete(j);
    return r;
}

/* ---- list of releases ------------------------------------------------------ */

enum { KEY_OTHER = 0, KEY_TAG, KEY_PRE };

void fw_releases_begin(fw_releases_t *s)
{
    memset(s, 0, sizeof(*s));
}

/* One release ended. */
static void release_done(fw_releases_t *s)
{
    if (s->tag[0] && (!s->best[0] || fw_version_cmp(s->tag, s->best) > 0)) {
        memcpy(s->best, s->tag, sizeof(s->best));
        s->best_pre = s->pre;
    }
}

static void string_done(fw_releases_t *s)
{
    s->in_str = false;
    s->tok[s->n < sizeof(s->tok) ? s->n : 0] = '\0'; /* too long: neither a key nor a version */
    if (!s->value) {
        s->key = strcmp(s->tok, "tag_name") == 0 ? KEY_TAG : strcmp(s->tok, "prerelease") == 0 ? KEY_PRE : KEY_OTHER;
    } else if (s->key == KEY_TAG && s->depth == 2 && s->tok[0] == 'v' && fw_version_ok(s->tok + 1)) {
        snprintf(s->tag, sizeof(s->tag), "%s", s->tok + 1);
    }
}

void fw_releases_feed(fw_releases_t *s, const char *data, size_t len)
{
    for (size_t i = 0; i < len && !s->failed; i++) {
        const char c = data[i];
        if (s->in_str) {
            if (c == '"' && !s->esc) {
                string_done(s);
                continue;
            }
            s->esc = c == '\\' && !s->esc;
            if (s->n < sizeof(s->tok)) {
                s->tok[s->n++] = c;
            }
            continue;
        }
        switch (c) {
        case '"':
            s->in_str = true;
            s->esc = false;
            s->n = 0;
            break;
        case ':':
            s->value = true;
            break;
        case ',':
            s->value = false;
            break;
        case '[':
        case '{':
            s->failed = s->depth == 0 ? c != '[' || s->tok[0] : s->depth == UINT8_MAX;
            s->depth++;
            s->value = false;
            if (s->depth == 2) {
                s->tag[0] = '\0';
                s->pre = false;
            }
            break;
        case ']':
        case '}':
            if (s->depth == 0) {
                s->failed = true;
                break;
            }
            if (s->depth == 2) {
                release_done(s);
            }
            if (--s->depth == 0) {
                s->tok[0] = ']'; /* nothing may follow */
            }
            s->value = false;
            break;
        case 't': /* true */
            if (s->value && s->key == KEY_PRE && s->depth == 2) {
                s->pre = true;
            }
            break;
        default:
            s->failed = s->depth == 0 && !(c == ' ' || c == '\n' || c == '\r' || c == '\t');
        }
    }
}

bool fw_releases_end(const fw_releases_t *s)
{
    return !s->failed && !s->in_str && s->depth == 0 && s->tok[0] == ']';
}

/* ---- image ----------------------------------------------------------------- */

/* Fixed by ESP-IDF: 24 byte image header, 8 byte segment header, then
 * esp_app_desc_t (offsets asserted in main/fw_update.c). */
#define OFF_DESC 32
#define OFF_VERSION (OFF_DESC + 16)
#define OFF_PROJECT (OFF_DESC + 48)

bool fw_image_head_ok(const uint8_t *head, size_t len, const char *version, char *err, size_t errlen)
{
    static const uint8_t magic[4] = {0x32, 0x54, 0xCD, 0xAB};
    if (len < FW_HEAD_MIN || head[0] != 0xE9 || memcmp(head + OFF_DESC, magic, 4) != 0 ||
        strncmp((const char *)head + OFF_PROJECT, "esphole", 32) != 0) {
        snprintf(err, errlen, "the file is not EspHole firmware");
        return false;
    }
    if (strncmp((const char *)head + OFF_VERSION, version, 32) != 0) {
        snprintf(err, errlen, "the file is another version than announced");
        return false;
    }
    return true;
}

/* ---- restarts ---------------------------------------------------------------- */

bool fw_rec_boot(fw_rec_t *r, uint32_t running_addr, const char *running, bool pending)
{
    if ((r->state == FW_REC_DONE && strcmp(running, r->version) != 0) ||
        (r->state == FW_REC_ROLLED_BACK && fw_version_cmp(running, r->version) >= 0)) {
        memset(r, 0, sizeof(*r));
        return true;
    }
    if (r->state != FW_REC_INSTALLING || (running_addr == r->target && pending)) {
        return false; /* nothing going on, or the self-check decides */
    }
    r->state = running_addr == r->target ? FW_REC_DONE : FW_REC_ROLLED_BACK;
    return true;
}

const char *fw_rec_name(uint8_t state)
{
    static const char *const n[] = {"none", "installing", "updated", "rolled_back"};
    return n[state <= FW_REC_ROLLED_BACK ? state : 0];
}

fw_verdict_t fw_check_step(uint32_t *good, bool ok, uint32_t uptime_s)
{
    *good = ok ? *good + 1 : 0;
    if (*good >= FW_CHECK_NEEDED) {
        return FW_CHECK_CONFIRM;
    }
    return uptime_s >= FW_CHECK_LIMIT_S ? FW_CHECK_ROLLBACK : FW_CHECK_WAIT;
}

uint32_t fw_next_check(uint32_t last, bool last_ok)
{
    return last == 0 ? FW_FIRST_CHECK_S : last + (last_ok ? FW_CHECK_EVERY_S : FW_CHECK_RETRY_S);
}

/*
 * catalog.c - see catalog.h.  Sizes measured 2026-12-20 with the database
 * builder (Adblock-style lists cost more per domain: every entry is a wildcard).
 * The lists that are on by default take 77 % of a C3 slot and 3 of its 4 places:
 * they grow over time, and the user can add one without giving up another.
 */
#include "catalog.h"

#include <string.h>

#define HAGEZI "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/"

static const catalog_entry_t k_catalog[] = {
    {"StevenBlack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "Ads, trackers, malware sites", 91974,
     614, 1},
    {"EasyPrivacy", "https://v.firebog.net/hosts/Easyprivacy.txt", "Trackers, analytics, telemetry", 43665, 370, 1},
    {"OISD small", "https://small.oisd.nl", "Ads and trackers, rarely breaks sites", 68909, 658, 0},
    {"HaGeZi Light", HAGEZI "light.txt", "Ads, trackers, malware: relaxed", 92880, 820, 0},
    {"HaGeZi Pro mini", HAGEZI "pro.mini.txt", "Ads, trackers, malware: strict, popular domains only", 124511, 1052, 0},
    {"HaGeZi Multi", HAGEZI "multi.txt", "Ads, trackers, malware: balanced", 179507, 1541, 0},
    {"HaGeZi TIF mini", HAGEZI "tif.mini.txt", "Malware, phishing, scam: the most common", 125104, 971, 0},
    {"HaGeZi TIF medium", HAGEZI "tif.medium.txt", "Malware, phishing, scam: extended", 320271, 2232, 0},
    {"Phishing Army Extended", "https://phishing.army/download/phishing_army_blocklist_extended.txt", "Phishing sites",
     149738, 1151, 0},
    {"HaGeZi Fake", HAGEZI "fake.txt", "Fake shops, scams, cost traps", 9658, 76, 1},
    {"HaGeZi Pop-up ads", HAGEZI "popupads.txt", "Pop-up and malicious ads", 71944, 608, 0},
    {"HaGeZi Gambling mini", HAGEZI "gambling.mini.txt", "Online casinos and betting", 80238, 556, 0},
    {"HaGeZi DoH servers", HAGEZI "doh.txt", "Encrypted DNS used to bypass EspHole", 3559, 30, 0},
    {"Perflyst SmartTV", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",
     "Smart TV ads and telemetry", 498, 2, 0},
};

const catalog_entry_t *catalog_get(int *count)
{
    *count = (int)(sizeof(k_catalog) / sizeof(k_catalog[0]));
    return k_catalog;
}

const catalog_entry_t *catalog_find(const char *url)
{
    int n;
    const catalog_entry_t *c = catalog_get(&n);
    for (int i = 0; i < n; i++) {
        if (strcmp(c[i].url, url) == 0) {
            return &c[i];
        }
    }
    return NULL;
}

void catalog_write_json(jw_t *w, uint32_t max_kb)
{
    int n;
    const catalog_entry_t *c = catalog_get(&n);
    jw_open(w, "catalog", '[');
    for (int i = 0; i < n; i++) {
        if (c[i].kb > max_kb) {
            continue;
        }
        jw_open(w, NULL, '{');
        jw_str(w, "name", c[i].name);
        jw_str(w, "url", c[i].url);
        jw_str(w, "about", c[i].about);
        jw_int(w, "domains", c[i].domains);
        jw_int(w, "kb", c[i].kb);
        jw_close(w, '}');
    }
    jw_close(w, ']');
}

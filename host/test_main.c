#include <signal.h>

#include "test.h"

int g_failures;
int g_checks;

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN); /* lwIP has no signals: send() just fails */
    const char *hosts = argc > 1 ? argv[1] : NULL;
    printf("domain...\n");
    test_domain();
    printf("bldb...\n");
    test_bldb(hosts);
    printf("dns_msg...\n");
    test_dns_msg();
    printf("rules...\n");
    test_rules();
    test_rules_storage();
    printf("cache...\n");
    test_cache();
    printf("fuzz...\n");
    test_fuzz();
    printf("edges...\n");
    test_edges();
    printf("app...\n");
    test_app();
    printf("fw...\n");
    test_fw();
    printf("gravity...\n");
    test_gravity();
    printf("qlog...\n");
    test_qlog();
    printf("engine...\n");
    test_engine();
    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}

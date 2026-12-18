/* plat_host.c - POSIX implementation of plat.h for host tests/tools. */
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "plat.h"

static struct timespec t0;
/* Test hooks: virtual time added to the monotonic clock, and a fixed wall
 * clock (-1 = real time, 0 = "not synchronised"). */
static volatile int64_t s_offset_ms;
static volatile int64_t s_epoch = -1;

void plat_host_advance_ms(int64_t ms)
{
    __atomic_add_fetch(&s_offset_ms, ms, __ATOMIC_SEQ_CST);
}

void plat_host_set_epoch(int64_t epoch)
{
    s_epoch = epoch;
}

static void init_t0(void)
{
    if (t0.tv_sec == 0 && t0.tv_nsec == 0) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
    }
}

int64_t plat_ms(void)
{
    init_t0();
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)(t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 + 1000 +
           __atomic_load_n(&s_offset_ms, __ATOMIC_SEQ_CST);
}

uint32_t plat_uptime_s(void)
{
    return (uint32_t)(plat_ms() / 1000);
}

int64_t plat_epoch(void)
{
    int64_t e = s_epoch;
    return e >= 0 ? e : (int64_t)time(NULL);
}

uint32_t plat_rand32(void)
{
    return arc4random();
}

void plat_rand(void *buf, size_t len)
{
    arc4random_buf(buf, len);
}

struct plat_mutex {
    pthread_mutex_t m;
};

plat_mutex_t *plat_mutex_new(void)
{
    plat_mutex_t *m = calloc(1, sizeof(*m));
    pthread_mutex_init(&m->m, NULL);
    return m;
}

plat_mutex_t *plat_gate_new(void)
{
    return plat_mutex_new();
}

void plat_mutex_lock(plat_mutex_t *m)
{
    pthread_mutex_lock(&m->m);
}

void plat_mutex_unlock(plat_mutex_t *m)
{
    pthread_mutex_unlock(&m->m);
}

void plat_wdt_feed(void) {}
void plat_yield(void) {}

uint32_t plat_crc32(uint32_t crc, const void *buf, size_t len)
{
    static uint32_t table[256];
    static int init;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            }
            table[i] = c;
        }
        init = 1;
    }
    const uint8_t *p = buf;
    crc = ~crc;
    while (len--) {
        crc = table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

int plat_log_level = 'I';

void plat_log(char level, const char *tag, const char *fmt, ...)
{
    if (level == 'D' && plat_log_level != 'D') {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%c (%s) ", level, tag);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

#include <unistd.h>

typedef struct {
    plat_task_fn fn;
    void *arg;
} task_start_t;

static void *task_tramp(void *p)
{
    task_start_t t = *(task_start_t *)p;
    free(p);
    t.fn(t.arg);
    return NULL;
}

bool plat_task_create(plat_task_fn fn, const char *name, uint32_t stack_bytes, void *arg, int prio)
{
    (void)name;
    (void)stack_bytes;
    (void)prio;
    pthread_t th;
    task_start_t *t = malloc(sizeof(*t));
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&th, NULL, task_tramp, t) != 0) {
        free(t);
        return false;
    }
    pthread_detach(th);
    return true;
}

void plat_sleep_ms(uint32_t ms)
{
    usleep(ms * 1000);
}

void plat_wdt_add_self(void) {}
void plat_wdt_remove_self(void) {}

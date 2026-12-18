/* slot_mem.c - RAM-backed bldb slot emulating NOR flash semantics. */
#include "slot_mem.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *mem;
    uint32_t size;
    uint32_t erases;
    uint32_t bytes_written;
    int64_t write_budget; /* fault injection: bytes before writes fail, -1 off */
    bool fail_erase;
    bool fail_map;
} memslot_t;

static int ms_erase(void *ctx, uint32_t off, uint32_t len)
{
    memslot_t *m = ctx;
    if ((off | len) & 4095 || off + len > m->size) {
        fprintf(stderr, "slot_mem: bad erase %u+%u\n", off, len);
        return -1;
    }
    if (m->fail_erase) {
        return -1;
    }
    memset(m->mem + off, 0xFF, len);
    m->erases += len / 4096;
    return 0;
}

static int ms_write(void *ctx, uint32_t off, const void *buf, uint32_t len)
{
    memslot_t *m = ctx;
    if (off + len > m->size) {
        return -1;
    }
    if (m->write_budget >= 0) {
        if ((int64_t)len > m->write_budget) {
            m->write_budget = 0;
            return -1;
        }
        m->write_budget -= len;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (m->mem[off + i] != 0xFF) {
            fprintf(stderr, "slot_mem: write to non-erased byte at %u\n", off + i);
            return -1;
        }
    }
    memcpy(m->mem + off, buf, len);
    m->bytes_written += len;
    return 0;
}

static int ms_read(void *ctx, uint32_t off, void *buf, uint32_t len)
{
    memslot_t *m = ctx;
    if (off + len > m->size) {
        return -1;
    }
    memcpy(buf, m->mem + off, len);
    return 0;
}

static const uint8_t *ms_map(void *ctx)
{
    memslot_t *m = ctx;
    return m->fail_map ? NULL : m->mem;
}

static void ms_unmap(void *ctx)
{
    (void)ctx;
}

void slot_mem_init(bldb_slot_t *s, const char *name, uint32_t size)
{
    memslot_t *m = calloc(1, sizeof(*m));
    m->mem = malloc(size);
    memset(m->mem, 0x5A, size); /* not erased: builder must erase */
    m->size = size;
    m->write_budget = -1;
    memset(s, 0, sizeof(*s));
    s->name = name;
    s->size = size;
    s->ctx = m;
    s->erase = ms_erase;
    s->write = ms_write;
    s->read = ms_read;
    s->map = ms_map;
    s->unmap = ms_unmap;
}

uint8_t *slot_mem_raw(bldb_slot_t *s)
{
    return ((memslot_t *)s->ctx)->mem;
}

uint32_t slot_mem_erases(bldb_slot_t *s)
{
    return ((memslot_t *)s->ctx)->erases;
}

void slot_mem_faults(bldb_slot_t *s, int64_t write_budget, bool fail_erase, bool fail_map)
{
    memslot_t *m = s->ctx;
    m->write_budget = write_budget;
    m->fail_erase = fail_erase;
    m->fail_map = fail_map;
}

void slot_mem_free(bldb_slot_t *s)
{
    memslot_t *m = s->ctx;
    free(m->mem);
    free(m);
    s->ctx = NULL;
}

/*
 * storage.c - bldb slot backend on esp_partition (raw flash, memory mapped).
 */
#include "storage.h"

#include "esp_log.h"
#include "esp_partition.h"
#include "gravity.h"

static const char *TAG = "storage";

typedef struct {
    const esp_partition_t *part;
    const void *ptr;
    esp_partition_mmap_handle_t h;
} part_ctx_t;

static part_ctx_t s_ctx[2];
static bldb_slot_t s_slot[2];

static int p_erase(void *ctx, uint32_t off, uint32_t len)
{
    part_ctx_t *c = ctx;
    return esp_partition_erase_range(c->part, off, len) == ESP_OK ? 0 : -1;
}

static int p_write(void *ctx, uint32_t off, const void *buf, uint32_t len)
{
    part_ctx_t *c = ctx;
    return esp_partition_write(c->part, off, buf, len) == ESP_OK ? 0 : -1;
}

static int p_read(void *ctx, uint32_t off, void *buf, uint32_t len)
{
    part_ctx_t *c = ctx;
    return esp_partition_read(c->part, off, buf, len) == ESP_OK ? 0 : -1;
}

static const uint8_t *p_map(void *ctx)
{
    part_ctx_t *c = ctx;
    if (c->ptr) {
        return c->ptr;
    }
    esp_err_t r = esp_partition_mmap(c->part, 0, c->part->size, ESP_PARTITION_MMAP_DATA, &c->ptr, &c->h);
    if (r != ESP_OK) {
        ESP_LOGE(TAG, "mmap %s failed: %s", c->part->label, esp_err_to_name(r));
        c->ptr = NULL;
    }
    return c->ptr;
}

static void p_unmap(void *ctx)
{
    part_ctx_t *c = ctx;
    if (c->ptr) {
        esp_partition_munmap(c->h);
        c->ptr = NULL;
    }
}

esp_err_t storage_init(void)
{
    const char *labels[2] = {"bl_a", "bl_b"};
    for (int i = 0; i < 2; i++) {
        const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, labels[i]);
        if (!p) {
            ESP_LOGE(TAG, "partition %s missing (wrong partition table?)", labels[i]);
            return ESP_ERR_NOT_FOUND;
        }
        s_ctx[i].part = p;
        s_slot[i] = (bldb_slot_t){
            .name = labels[i],
            .size = p->size,
            .ctx = &s_ctx[i],
            .erase = p_erase,
            .write = p_write,
            .read = p_read,
            .map = p_map,
            .unmap = p_unmap,
        };
        ESP_LOGI(TAG, "%s: offset 0x%06x size %u KB", labels[i], (unsigned)p->address, (unsigned)(p->size / 1024));
    }
    int r = gravity_init(&s_slot[0], &s_slot[1]);
    if (r != 0) {
        ESP_LOGW(TAG, "no valid blocklist database yet (%s)", bldb_strerror(r));
    }
    return ESP_OK;
}

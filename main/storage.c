/*
 * storage.c - bldb slot backend on esp_partition (raw flash, memory mapped).
 */
#include "storage.h"

#include "esp_log.h"
#include "esp_ota_ops.h"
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
static bool s_rotating; /* the slots can hold firmware */
static volatile bool s_locked;

static int p_erase(void *ctx, uint32_t off, uint32_t len)
{
    part_ctx_t *c = ctx;
    return !s_locked && esp_partition_erase_range(c->part, off, len) == ESP_OK ? 0 : -1;
}

static int p_write(void *ctx, uint32_t off, const void *buf, uint32_t len)
{
    part_ctx_t *c = ctx;
    return !s_locked && esp_partition_write(c->part, off, buf, len) == ESP_OK ? 0 : -1;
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

/* The two application slots the running firmware is not in. */
static bool find_rotating(const esp_partition_t *out[2])
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    int n = 0;
    for (int i = 0; i < 3; i++) {
        const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                                            ESP_PARTITION_SUBTYPE_APP_OTA_MIN + i, NULL);
        if (!p) {
            return false;
        }
        if (run && p->address != run->address && n < 2) {
            out[n++] = p;
        }
    }
    return n == 2;
}

/* Boards flashed before 1.2.0 whose partition table was not updated. */
static bool find_fixed(const esp_partition_t *out[2])
{
    out[0] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "bl_a");
    out[1] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "bl_b");
    return out[0] && out[1];
}

const esp_partition_t *storage_fw_partition(int slot)
{
    return s_rotating && (slot == 0 || slot == 1) ? s_ctx[slot].part : NULL;
}

void storage_lock(bool on)
{
    s_locked = on;
}

esp_err_t storage_init(void)
{
    const esp_partition_t *parts[2];
    s_rotating = find_rotating(parts);
    if (!s_rotating && !find_fixed(parts)) {
        ESP_LOGE(TAG, "no blocklist partitions (wrong partition table?)");
        return ESP_ERR_NOT_FOUND;
    }
    for (int i = 0; i < 2; i++) {
        const esp_partition_t *p = parts[i];
        s_ctx[i].part = p;
        s_slot[i] = (bldb_slot_t){
            .name = p->label,
            .size = p->size,
            .ctx = &s_ctx[i],
            .erase = p_erase,
            .write = p_write,
            .read = p_read,
            .map = p_map,
            .unmap = p_unmap,
        };
        ESP_LOGI(TAG, "%s: offset 0x%06x size %u KB", p->label, (unsigned)p->address, (unsigned)(p->size / 1024));
    }
    int r = gravity_init(&s_slot[0], &s_slot[1]);
    if (r != 0) {
        ESP_LOGW(TAG, "no valid blocklist database yet (%s)", bldb_strerror(r));
    }
    return ESP_OK;
}

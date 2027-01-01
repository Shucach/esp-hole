/*
 * storage.h - blocklist database slots on raw flash.
 *
 * The partition table has three equal application slots (ota_0..2).  The
 * running firmware occupies one, the database (A/B) the other two, so the
 * roles rotate with every firmware update.
 */
#pragma once
#include <stdbool.h>

#include "bldb.h"
#include "esp_err.h"
#include "esp_partition.h"

/* Finds the partitions, prepares the slot backends and calls gravity_init. */
esp_err_t storage_init(void);

/* Partition of database slot 0 / 1; NULL with the old partition table, whose
 * slots cannot hold firmware. */
const esp_partition_t *storage_fw_partition(int slot);

/*
 * While new firmware is on trial one of the slots holds the previous firmware,
 * the only way back: refuse every erase and write, whoever asks for it.
 */
void storage_lock(bool on);

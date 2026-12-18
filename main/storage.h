/* storage.h - blocklist database slots on raw flash partitions bl_a / bl_b. */
#pragma once
#include "bldb.h"
#include "esp_err.h"

/* Finds the partitions, prepares the slot backends and calls gravity_init. */
esp_err_t storage_init(void);

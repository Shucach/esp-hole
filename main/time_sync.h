/* time_sync.h - SNTP (needed for TLS certificate validity and timestamps). */
#pragma once
#include <stdbool.h>

void time_sync_start(void);
void time_sync_restart(void);
bool time_synced(void);

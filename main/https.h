/* https.h - HTTPS GET with certificate check and https-only redirects, shared
 * by the blocklist and the firmware update. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_http_client.h"

/* Request buffer: has to hold the request line with the URL and the headers. */
#define HTTPS_TX_BUF 1024
/* GitHub redirects release files to signed URLs of ~950 characters. */
#define HTTPS_TX_BUF_LONG 2560

typedef struct {
    int status;
    int64_t length; /* Content-Length, <= 0: unknown */
    char etag[80];
    char last_modified[40];
} https_resp_t;

/*
 * Open `url` and follow a few redirects.  etag / last_modified (may be NULL)
 * make the request conditional.  Returns the client with the headers fetched,
 * body ready to be read (close with https_close), or NULL and *err.
 *
 * limit_ms: for everything up to https_close(), then the connection is cut and
 * reads fail.  The timeouts of the HTTP client apply to each read only: a
 * server (or somebody on the way) that sends a byte now and then would hold the
 * update task for days.  One connection at a time (updater_claim).
 */
esp_http_client_handle_t https_open(const char *url, const char *etag, const char *last_modified, int tx_buf,
                                    uint32_t limit_ms, https_resp_t *r, char *err, size_t errlen);
void https_close(esp_http_client_handle_t c);

/* https.c - see https.h. */
#include "https.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>

#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "upd_policy.h"

static const char *TAG = "https";

#define HTTP_TIMEOUT_MS 20000
#define MAX_REDIRECTS 3
#define RX_BUF 2048
#define URL_CAP 1536

/* Deadline of the open connection.  The lock keeps the timer from shutting down
 * a socket number that was closed and given to somebody else meanwhile. */
static SemaphoreHandle_t s_lock;
static esp_timer_handle_t s_timer;
static int s_fd = -1;
static bool s_expired;

static void deadline_cb(void *arg)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_expired = true;
    if (s_fd >= 0) {
        ESP_LOGW(TAG, "too slow, closing the connection");
        shutdown(s_fd, SHUT_RDWR);
    }
    xSemaphoreGive(s_lock);
}

/* false: the time is over. */
static bool watch_socket(int fd)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_fd = fd;
    bool ok = !s_expired;
    xSemaphoreGive(s_lock);
    return ok;
}

static bool deadline_start(uint32_t limit_ms)
{
    const esp_timer_create_args_t a = {.callback = deadline_cb, .name = "https"};
    if (!s_lock && !(s_lock = xSemaphoreCreateMutex())) {
        return false;
    }
    if (!s_timer && esp_timer_create(&a, &s_timer) != ESP_OK) {
        return false;
    }
    esp_timer_stop(s_timer);
    s_expired = false;
    return watch_socket(-1) && esp_timer_start_once(s_timer, (uint64_t)limit_ms * 1000) == ESP_OK;
}

static esp_err_t http_evt(esp_http_client_event_t *e)
{
    https_resp_t *r = e->user_data;
    if (e->event_id == HTTP_EVENT_ON_HEADER && r && e->header_key && e->header_value) {
        if (strcasecmp(e->header_key, "ETag") == 0) {
            strlcpy(r->etag, e->header_value, sizeof(r->etag));
        } else if (strcasecmp(e->header_key, "Last-Modified") == 0) {
            strlcpy(r->last_modified, e->header_value, sizeof(r->last_modified));
        }
    }
    return ESP_OK;
}

void https_close(esp_http_client_handle_t c)
{
    watch_socket(-1);
    esp_timer_stop(s_timer);
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
}

/* The client took over the Location header: still https? */
static bool redirect_ok(esp_http_client_handle_t c)
{
    char *url = malloc(URL_CAP);
    bool ok = url && esp_http_client_get_url(c, url, URL_CAP) == ESP_OK && upd_url_ok(url);
    if (ok) { /* without the query: it may hold a signature */
        ESP_LOGI(TAG, "redirect -> %.*s", (int)strcspn(url, "?"), url);
    }
    free(url);
    return ok;
}

/*
 * Connect and send the request.  In the blocking mode of the client the socket
 * is known only after the TLS handshake, and a server that sends a byte now and
 * then could stay in it for hours.  So this part runs in the asynchronous mode;
 * afterwards the socket is an ordinary blocking one.
 */
static esp_err_t open_bounded(esp_http_client_handle_t c, char *err, size_t errlen)
{
    for (;;) {
        const int64_t t0 = esp_timer_get_time();
        esp_err_t e = esp_http_client_open(c, 0);
        const int fd = esp_http_client_get_socket(c);
        if (!watch_socket(fd)) {
            snprintf(err, errlen, "the server is too slow");
            return ESP_ERR_TIMEOUT;
        }
        if (e == ESP_OK) {
            const int fl = fcntl(fd, F_GETFL, 0);
            e = fl >= 0 && fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) == 0 ? ESP_OK : ESP_FAIL;
        } else if (e == ESP_ERR_HTTP_EAGAIN && esp_timer_get_time() - t0 >= HTTP_TIMEOUT_MS * 1000LL) {
            e = ESP_ERR_TIMEOUT; /* no TCP connection */
        }
        if (e != ESP_ERR_HTTP_EAGAIN) {
            if (e != ESP_OK) {
                snprintf(err, errlen, "connect/TLS failed: %s", esp_err_to_name(e));
            }
            return e;
        }
        if (fd < 0) {
            vTaskDelay(1);
            continue;
        }
        fd_set rf; /* the next part of the handshake */
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval tv = {0, 100 * 1000};
        select(fd + 1, &rf, NULL, NULL, &tv);
    }
}

esp_http_client_handle_t https_open(const char *url, const char *etag, const char *last_modified, int tx_buf,
                                    uint32_t limit_ms, https_resp_t *r, char *err, size_t errlen)
{
    memset(r, 0, sizeof(*r));
    esp_http_client_config_t hc = {
        .url = url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .buffer_size = RX_BUF,
        .buffer_size_tx = tx_buf,
        .event_handler = http_evt,
        .user_data = r,
        .user_agent = "EspHole/1.0",
        .disable_auto_redirect = true,
        .keep_alive_enable = false,
        .is_async = true, /* see open_bounded() */
    };
    esp_http_client_handle_t c = esp_http_client_init(&hc);
    if (!c || !deadline_start(limit_ms)) {
        snprintf(err, errlen, "HTTP client init failed (memory?)");
        esp_http_client_cleanup(c);
        return NULL;
    }
    if (etag && etag[0]) {
        esp_http_client_set_header(c, "If-None-Match", etag);
    }
    if (last_modified && last_modified[0]) {
        esp_http_client_set_header(c, "If-Modified-Since", last_modified);
    }
    esp_http_client_set_header(c, "Accept-Encoding", "identity");
    for (int redir = 0;; redir++) {
        if (open_bounded(c, err, errlen) != ESP_OK) {
            break;
        }
        r->length = esp_http_client_fetch_headers(c);
        r->status = esp_http_client_get_status_code(c);
        if (r->status <= 0) {
            snprintf(err, errlen, "no answer from the server");
            break;
        }
        if (!upd_is_redirect(r->status)) {
            return c;
        }
        if (redir >= MAX_REDIRECTS) {
            snprintf(err, errlen, "too many redirects");
            break;
        }
        if (esp_http_client_set_redirection(c) != ESP_OK) {
            snprintf(err, errlen, "bad redirect");
            break;
        }
        if (!redirect_ok(c)) {
            snprintf(err, errlen, "redirect to non-https URL refused");
            break;
        }
        watch_socket(-1);
        esp_http_client_close(c);
    }
    https_close(c);
    return NULL;
}

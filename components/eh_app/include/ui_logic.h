/* ui_logic.h - BOOT button, status LED and DNS-liveness state machines of the
 * monitor task (main/monitor.c), separated from GPIO access for testing. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UI_HOLD_SETUP_MS 3000
#define UI_HOLD_RESET_MS 10000
#define UI_DNS_STALL_S 30

typedef enum { UI_BTN_NONE, UI_BTN_SETUP_AP, UI_BTN_FACTORY_RESET } ui_btn_action_t;

/* Call every tick_ms with the button level.  SETUP_AP fires on release
 * after >= 3 s, FACTORY_RESET while held for 10 s. */
ui_btn_action_t ui_button_step(uint32_t *held_ms, bool pressed, uint32_t tick_ms);

typedef enum {
    UI_LED_SETUP_AP = 0, /* fast blink */
    UI_LED_OFFLINE = 1,  /* double blink every 3 s */
    UI_LED_RUNNING = 2,  /* short flash every 3 s */
    UI_LED_HOLD = 3,     /* solid: release now for setup AP */
    UI_LED_RESET = 4,    /* flicker: factory reset imminent */
} ui_led_mode_t;

ui_led_mode_t ui_led_mode(uint32_t held_ms, bool ap_active, bool connected);
/* LED state for tick number t (50 ms ticks, 60 per 3 s cycle). */
bool ui_led_on(uint32_t t, ui_led_mode_t mode);

/* Once per second: true when the DNS heartbeat has not moved for 30 s. */
bool ui_dns_stalled(uint32_t heartbeat, uint32_t *last, uint32_t *same_s);

#ifdef __cplusplus
}
#endif

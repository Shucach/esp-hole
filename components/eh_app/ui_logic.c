/* ui_logic.c - see ui_logic.h. */
#include "ui_logic.h"

ui_btn_action_t ui_button_step(uint32_t *held_ms, bool pressed, uint32_t tick_ms)
{
    if (pressed) {
        uint32_t before = *held_ms;
        *held_ms += tick_ms;
        return (before < UI_HOLD_RESET_MS && *held_ms >= UI_HOLD_RESET_MS) ? UI_BTN_FACTORY_RESET : UI_BTN_NONE;
    }
    ui_btn_action_t a = (*held_ms >= UI_HOLD_SETUP_MS && *held_ms < UI_HOLD_RESET_MS) ? UI_BTN_SETUP_AP : UI_BTN_NONE;
    *held_ms = 0;
    return a;
}

ui_led_mode_t ui_led_mode(uint32_t held_ms, bool ap_active, bool connected)
{
    if (held_ms >= UI_HOLD_RESET_MS - 2000) {
        return UI_LED_RESET;
    }
    if (held_ms >= UI_HOLD_SETUP_MS) {
        return UI_LED_HOLD;
    }
    if (ap_active && !connected) {
        return UI_LED_SETUP_AP;
    }
    return connected ? UI_LED_RUNNING : UI_LED_OFFLINE;
}

bool ui_led_on(uint32_t t, ui_led_mode_t mode)
{
    switch (mode) {
    case UI_LED_SETUP_AP: return (t / 2) % 2 == 0;
    case UI_LED_OFFLINE: return (t % 60) == 0 || (t % 60) == 4;
    case UI_LED_RUNNING: return (t % 60) == 0;
    case UI_LED_HOLD: return true;
    case UI_LED_RESET: return t % 2 == 0;
    default: return false;
    }
}

bool ui_dns_stalled(uint32_t heartbeat, uint32_t *last, uint32_t *same_s)
{
    *same_s = (heartbeat == *last) ? *same_s + 1 : 0;
    *last = heartbeat;
    return *same_s >= UI_DNS_STALL_S;
}

# eh_app - portable application logic (settings, JSON, auth, update policy,
# UI state machines).  No ESP-IDF APIs: built and tested on the host too.
idf_component_register(
    SRCS "settings.c" "settings_json.c" "jw.c" "json_in.c" "auth.c" "netutil.c" "upd_policy.c" "catalog.c" "ui_logic.c" "fw_policy.c"
    INCLUDE_DIRS "include"
    REQUIRES eh_core json
    PRIV_REQUIRES lwip)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wno-unused-parameter)

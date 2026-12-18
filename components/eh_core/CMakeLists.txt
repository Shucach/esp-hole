# eh_core: portable DNS filter core (also built on the host, see host/Makefile)
idf_component_register(
    SRCS "domain.c" "bldb.c" "dns_msg.c" "rules.c" "dns_cache.c" "qlog.c"
         "gravity.c" "dns_engine.c" "plat_esp.c"
    INCLUDE_DIRS "include"
    REQUIRES log
    PRIV_REQUIRES esp_timer esp_hw_support esp_rom freertos lwip esp_system)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wno-unused-parameter)

# Host build: unit tests (with ASan/UBSan), a host DNS server for manual
# integration tests, and a coverage report.
#   make -C host test [HOSTS=<hosts file>]   unit + integration tests
#   make -C host server                      build/eh_server
#   make -C host coverage [HOSTS=...]        line/branch coverage of the core
CORE := ../components/eh_core
SRCS_CORE := $(CORE)/domain.c $(CORE)/bldb.c $(CORE)/dns_msg.c $(CORE)/rules.c \
             $(CORE)/dns_cache.c $(CORE)/qlog.c $(CORE)/gravity.c $(CORE)/dns_engine.c
APP := ../components/eh_app
SRCS_APP := $(APP)/settings.c $(APP)/settings_json.c $(APP)/jw.c $(APP)/json_in.c $(APP)/auth.c $(APP)/netutil.c \
            $(APP)/upd_policy.c $(APP)/catalog.c $(APP)/ui_logic.c $(APP)/fw_policy.c
# cJSON comes from ESP-IDF (same version as the firmware)
IDF_PATH ?= $(HOME)/esp/esp-idf-v5.5.7
CJSON := $(IDF_PATH)/components/json/cJSON
TEST_SRCS := test_main.c test_util.c test_domain.c test_bldb.c test_dns.c test_gravity.c \
             test_qlog.c test_engine.c test_edges.c test_app.c test_fw.c
COMMON := plat_host.c slot_mem.c
BASE_CFLAGS := -std=gnu11 -g -Wall -Wextra -Wno-unused-parameter -I$(CORE)/include -I$(APP)/include \
               -I$(CJSON) -I.
CFLAGS := $(BASE_CFLAGS) -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
BUILD := build

all: test server

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/tests: $(SRCS_CORE) $(SRCS_APP) $(CJSON)/cJSON.c $(COMMON) $(TEST_SRCS) test.h test_util.h | $(BUILD)
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@ -lpthread

$(BUILD)/eh_server: $(SRCS_CORE) $(COMMON) host_server.c | $(BUILD)
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@ -lpthread

test: $(BUILD)/tests
	./$(BUILD)/tests $(HOSTS)

server: $(BUILD)/eh_server

# Source based coverage (clang).  Report: build/coverage.txt, HTML: build/cov/
LLVM_COV ?= $(shell xcrun -f llvm-cov 2>/dev/null || echo llvm-cov)
LLVM_PROFDATA ?= $(shell xcrun -f llvm-profdata 2>/dev/null || echo llvm-profdata)
coverage: | $(BUILD)
	$(CC) $(BASE_CFLAGS) -O0 -fprofile-instr-generate -fcoverage-mapping \
		$(SRCS_CORE) $(SRCS_APP) $(CJSON)/cJSON.c $(COMMON) $(TEST_SRCS) -o $(BUILD)/tests_cov -lpthread
	LLVM_PROFILE_FILE=$(BUILD)/tests.profraw ./$(BUILD)/tests_cov $(HOSTS) 2>/dev/null | tail -1
	$(LLVM_PROFDATA) merge -o $(BUILD)/tests.profdata $(BUILD)/tests.profraw
	$(LLVM_COV) report $(BUILD)/tests_cov -instr-profile=$(BUILD)/tests.profdata $(SRCS_CORE) $(SRCS_APP) | tee $(BUILD)/coverage.txt
	$(LLVM_COV) show $(BUILD)/tests_cov -instr-profile=$(BUILD)/tests.profdata -format=html \
		-output-dir=$(BUILD)/cov $(SRCS_CORE) $(SRCS_APP) >/dev/null

clean:
	rm -rf $(BUILD)

.PHONY: all test server coverage clean

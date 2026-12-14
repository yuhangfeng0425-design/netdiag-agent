.DEFAULT_GOAL := build/packet_parser
CC = gcc
PYTHON = .venv/bin/python
WARN = -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
DEBUG = -Og -g3
SAN = -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
HEADER_SRC = tests/test_pcap_header.c src/pcap_reader.c
HEADER_TEST = $(PYTHON) -m pytest -q tests/test_pcap_header.py

build/test_pcap_header: $(HEADER_SRC) src/pcap_reader.h Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) -Isrc $(HEADER_SRC) -o $@

build/test_pcap_header_sanitize: $(HEADER_SRC) src/pcap_reader.h Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(SAN) -Isrc $(HEADER_SRC) -o $@

.PHONY: test-header test-header-sanitize
test-header: build/test_pcap_header
	HEADER_DRIVER=$< $(HEADER_TEST)

test-header-sanitize: build/test_pcap_header_sanitize
	ASAN_OPTIONS=detect_leaks=1 HEADER_DRIVER=$< $(HEADER_TEST)

RECORD_SRC = tests/test_pcap_record.c src/pcap_reader.c
RECORD_TEST = $(PYTHON) -m pytest -q tests/test_pcap_record.py

build/test_pcap_record build/test_pcap_record_sanitize: $(RECORD_SRC) src/pcap_reader.h Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(RECORD_SRC) -Wl,--wrap=malloc -o $@

build/test_pcap_record_sanitize build/packet_parser_sanitize build/test_cli_faults_sanitize: EXTRA_FLAGS = $(SAN)

.PHONY: test-record test-record-sanitize test test-sanitize
test-record: build/test_pcap_record
	RECORD_DRIVER=$< $(RECORD_TEST)

test-record-sanitize: build/test_pcap_record_sanitize
	ASAN_OPTIONS=detect_leaks=1 RECORD_DRIVER=$< $(RECORD_TEST)

CLI_SRC = src/main.c src/pcap_reader.c src/protocol_parser.c
CLI_HEADERS = src/pcap_reader.h src/protocol_parser.h
CLI_TEST = $(PYTHON) -m pytest -q tests/test_packet_parser.py tests/test_protocol_parser.py

build/packet_parser build/packet_parser_sanitize: $(CLI_SRC) $(CLI_HEADERS) Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(CLI_SRC) -o $@

build/test_cli_faults build/test_cli_faults_sanitize: $(CLI_SRC) tests/cli_faults.c $(CLI_HEADERS) Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(CLI_SRC) tests/cli_faults.c \
		-Wl,--wrap=malloc,--wrap=fdopen,--wrap=fclose -o $@

.PHONY: test-cli test-cli-sanitize
test-cli: build/packet_parser build/test_cli_faults
	PARSER_BIN=$< PARSER_FAULT_BIN=build/test_cli_faults $(CLI_TEST)

test-cli-sanitize: build/packet_parser_sanitize build/test_cli_faults_sanitize
	ASAN_OPTIONS=detect_leaks=1 PARSER_BIN=$< PARSER_FAULT_BIN=build/test_cli_faults_sanitize $(CLI_TEST)

test: test-header test-record test-cli
test-sanitize: test-header-sanitize test-record-sanitize test-cli-sanitize

.PHONY: compare-tshark
compare-tshark: build/packet_parser
	$(PYTHON) scripts/compare_tshark.py

# Explicit probe targets leave the default parser and offline S1 suites unchanged.
WIRE_SRC = tests/test_probe_wire.c src/probe_wire.c
WIRE_TEST = $(PYTHON) -m pytest -q tests/test_probe_wire.py
PROBE_SAN = $(SAN) -no-pie

build/test_probe_wire build/test_probe_wire_sanitize: $(WIRE_SRC) src/probe_wire.h Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(WIRE_SRC) -o $@

build/test_probe_wire_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

.PHONY: test-probe-wire test-probe-wire-sanitize
test-probe-wire: build/test_probe_wire
	WIRE_DRIVER=$< $(WIRE_TEST)

test-probe-wire-sanitize: build/test_probe_wire_sanitize
	ASAN_OPTIONS=detect_leaks=1 WIRE_DRIVER=$< $(WIRE_TEST)

SERVER_SRC = src/probe_server.c src/probe_common.c src/probe_wire.c
SERVER_HEADERS = src/probe_common.h src/probe_wire.h
SERVER_TEST = $(PYTHON) -m pytest -q tests/test_probe_server.py
SERVER_WRAP = -Wl,--wrap=main,--wrap=socket,--wrap=bind,--wrap=getsockname,--wrap=clock_gettime \
	-Wl,--wrap=poll,--wrap=__poll_chk,--wrap=recvmsg,--wrap=sendto,--wrap=write,--wrap=close

build/probe_server build/probe_server_sanitize: $(SERVER_SRC) $(SERVER_HEADERS) Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(SERVER_SRC) -o $@

build/test_probe_faults build/test_probe_faults_sanitize: $(SERVER_SRC) $(SERVER_HEADERS) tests/probe_faults.c Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(SERVER_SRC) tests/probe_faults.c $(SERVER_WRAP) -o $@

build/probe_server_sanitize build/test_probe_faults_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

.PHONY: test-probe-server test-probe-server-sanitize
test-probe-server: build/probe_server build/test_probe_faults
	PROBE_SERVER=$< PROBE_FAULTS=build/test_probe_faults $(SERVER_TEST)

test-probe-server-sanitize: build/probe_server_sanitize build/test_probe_faults_sanitize
	ASAN_OPTIONS=detect_leaks=1 PROBE_SERVER=$< PROBE_FAULTS=build/test_probe_faults_sanitize $(SERVER_TEST)

CLIENT_SRC = src/probe_client.c src/probe_run.c src/probe_common.c src/probe_wire.c src/probe_stats.c
CLIENT_HEADERS = src/probe_run.h src/probe_common.h src/probe_wire.h src/probe_stats.h
CLIENT_TEST = $(PYTHON) -m pytest -q tests/test_probe_client.py
CLIENT_WRAP = $(SERVER_WRAP) -Wl,--wrap=connect,--wrap=getrandom,--wrap=send

build/probe_client build/probe_client_sanitize: $(CLIENT_SRC) $(CLIENT_HEADERS) Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(CLIENT_SRC) -o $@

build/test_client_faults build/test_client_faults_sanitize: $(CLIENT_SRC) $(CLIENT_HEADERS) tests/probe_client_faults.c Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(CLIENT_SRC) tests/probe_client_faults.c $(CLIENT_WRAP) -o $@

build/test_client_send build/test_client_send_sanitize: $(CLIENT_SRC) $(CLIENT_HEADERS) tests/probe_send_once.c Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(CLIENT_SRC) tests/probe_send_once.c -Wl,--wrap=send -o $@

build/probe_client_sanitize build/test_client_faults_sanitize build/test_client_send_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

.PHONY: test-probe-client test-probe-client-sanitize
test-probe-client: build/probe_client build/test_client_faults build/probe_server build/test_client_send
	PROBE_CLIENT=$< CLIENT_FAULTS=build/test_client_faults PROBE_SERVER=build/probe_server CLIENT_SEND=build/test_client_send $(CLIENT_TEST)

test-probe-client-sanitize: build/probe_client_sanitize build/test_client_faults_sanitize build/probe_server_sanitize build/test_client_send_sanitize
	ASAN_OPTIONS=detect_leaks=1 PROBE_CLIENT=$< CLIENT_FAULTS=build/test_client_faults_sanitize PROBE_SERVER=build/probe_server_sanitize CLIENT_SEND=build/test_client_send_sanitize $(CLIENT_TEST)

STATS_SRC = tests/test_probe_stats.c src/probe_stats.c
STATS_TEST = $(PYTHON) -m pytest -q tests/test_probe_stats.py

build/test_probe_stats build/test_probe_stats_sanitize: $(STATS_SRC) $(CLIENT_HEADERS) Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(STATS_SRC) -o $@

build/test_probe_stats_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

.PHONY: test-probe-stats test-probe-stats-sanitize
test-probe-stats: build/test_probe_stats build/test_client_faults
	STATS_DRIVER=$< CLIENT_FAULTS=build/test_client_faults $(STATS_TEST)

test-probe-stats-sanitize: build/test_probe_stats_sanitize build/test_client_faults_sanitize
	ASAN_OPTIONS=detect_leaks=1 STATS_DRIVER=$< CLIENT_FAULTS=build/test_client_faults_sanitize $(STATS_TEST)

# Explicitly opt into supervised localhost experiments. Emit T05 observations for review.
INTEGRATION_TEST = $(PYTHON) -m pytest -q -s tests/test_probe_integration.py
.PHONY: test-probe-integration test-probe-integration-sanitize test-probe test-probe-sanitize
test-probe-integration: build/probe_client build/probe_server build/test_client_faults
	PROBE_CLIENT=$< PROBE_SERVER=build/probe_server CLIENT_FAULTS=build/test_client_faults $(INTEGRATION_TEST)

test-probe-integration-sanitize: build/probe_client_sanitize build/probe_server_sanitize build/test_client_faults_sanitize
	ASAN_OPTIONS=detect_leaks=1 PROBE_CLIENT=$< PROBE_SERVER=build/probe_server_sanitize \
		CLIENT_FAULTS=build/test_client_faults_sanitize $(INTEGRATION_TEST)

PROBE_SUITES = test-probe-wire test-probe-server test-probe-client test-probe-stats test-probe-integration
test-probe: $(PROBE_SUITES)
test-probe-sanitize: $(addsuffix -sanitize,$(PROBE_SUITES))

# No endpoint options. Only a supervised, one-use grant can start a lab probe.
LAB_DEPS = src/probe_lab.c src/probe_lab.h src/probe_run.h Makefile
build/probe_lab_client build/probe_lab_client_sanitize: $(CLIENT_SRC) $(CLIENT_HEADERS) $(LAB_DEPS)
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -DPROBE_LAB -Isrc $(CLIENT_SRC) src/probe_lab.c -o $@

build/probe_lab_server build/probe_lab_server_sanitize: $(SERVER_SRC) $(SERVER_HEADERS) $(LAB_DEPS)
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -DPROBE_LAB -Isrc $(SERVER_SRC) src/probe_lab.c -o $@

build/probe_lab_client_sanitize build/probe_lab_server_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

LAB_WRAP = -Wl,--wrap=main,--wrap=getresuid,--wrap=getresgid,--wrap=getgroups,--wrap=read \
	-Wl,--wrap=fstat,--wrap=lstat,--wrap=socket,--wrap=bind,--wrap=getsockname,--wrap=connect \
	-Wl,--wrap=clock_gettime,--wrap=poll,--wrap=__poll_chk,--wrap=send,--wrap=recvmsg,--wrap=sendto
build/test_lab_client build/test_lab_client_sanitize: $(CLIENT_SRC) $(CLIENT_HEADERS) $(LAB_DEPS) tests/probe_lab_trace.c
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -DPROBE_LAB -Isrc $(CLIENT_SRC) src/probe_lab.c tests/probe_lab_trace.c $(LAB_WRAP) -o $@

build/test_lab_server build/test_lab_server_sanitize: $(SERVER_SRC) $(SERVER_HEADERS) $(LAB_DEPS) tests/probe_lab_trace.c
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -DPROBE_LAB -Isrc $(SERVER_SRC) src/probe_lab.c tests/probe_lab_trace.c $(LAB_WRAP) -o $@

build/test_lab_server_sanitize build/test_lab_client_sanitize: EXTRA_FLAGS = $(PROBE_SAN)

LAB_TARGETS = build/probe_lab_server build/probe_lab_client build/test_lab_server build/test_lab_client
.PHONY: test-probe-lab test-probe-lab-sanitize
test-probe-lab: $(LAB_TARGETS)
	$(PYTHON) -m pytest -q tests/test_probe_lab.py

test-probe-lab-sanitize: $(addsuffix _sanitize,$(LAB_TARGETS))
	ASAN_OPTIONS=detect_leaks=1 LAB_SUFFIX=_sanitize $(PYTHON) -m pytest -q tests/test_probe_lab.py

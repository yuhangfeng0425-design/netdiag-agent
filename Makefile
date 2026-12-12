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
	$(HEADER_TEST)

test-header-sanitize: build/test_pcap_header_sanitize
	ASAN_OPTIONS=detect_leaks=1 HEADER_DRIVER=$< $(HEADER_TEST)

RECORD_SRC = tests/test_pcap_record.c src/pcap_reader.c
RECORD_TEST = $(PYTHON) -m pytest -q tests/test_pcap_record.py

build/test_pcap_record build/test_pcap_record_sanitize: $(RECORD_SRC) src/pcap_reader.h Makefile
	mkdir -p build
	$(CC) $(WARN) $(DEBUG) $(EXTRA_FLAGS) -Isrc $(RECORD_SRC) -Wl,--wrap=malloc -o $@

build/test_pcap_record_sanitize: EXTRA_FLAGS = $(SAN)

.PHONY: test-record test-record-sanitize test test-sanitize
test-record: build/test_pcap_record
	$(RECORD_TEST)

test-record-sanitize: build/test_pcap_record_sanitize
	ASAN_OPTIONS=detect_leaks=1 RECORD_DRIVER=$< $(RECORD_TEST)

test: test-header test-record
test-sanitize: test-header-sanitize test-record-sanitize

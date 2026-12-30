CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -O2
SAN_FLAGS = -std=c11 -Wall -Wextra -Werror -Wpedantic -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
LDLIBS = -lm

SRCS = src/main.c src/pcap_reader.c src/analyzer.c
BIN = mini-pcap-analyzer
SAN_BIN = mini-pcap-analyzer-san

.PHONY: all test san clean

all: $(BIN)

$(BIN): $(SRCS) src/pcap_reader.h src/analyzer.h
	$(CC) $(CFLAGS) -o $(BIN) $(SRCS) $(LDLIBS)

$(SAN_BIN): $(SRCS) src/pcap_reader.h src/analyzer.h
	$(CC) $(SAN_FLAGS) -o $(SAN_BIN) $(SRCS) $(LDLIBS)

test: $(BIN)
	bash tests/run_tests.sh ./$(BIN)

san: $(SAN_BIN)
	bash tests/run_tests.sh ./$(SAN_BIN)

clean:
	rm -f $(BIN) $(SAN_BIN) tests/*.pcap

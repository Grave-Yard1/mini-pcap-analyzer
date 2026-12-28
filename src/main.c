#include "analyzer.h"
#include "pcap_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [options] <file.pcap>\n"
            "  --json              output summary as json\n"
            "  --packets           print one line per ipv4 tcp/udp/icmp packet\n"
            "  --scan-ports N      unique dst port threshold for scan hint (default 10)\n"
            "  --syn-threshold N   syn-only count threshold for burst hint (default 25)\n"
            "  -h, --help          show this help\n",
            prog);
}

static int parse_positive_size(const char *s, size_t *out) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!s[0] || !end || *end != '\0' || v == 0) {
        return -1;
    }
    *out = (size_t)v;
    return 0;
}

int main(int argc, char **argv) {
    AnalyzerConfig cfg = {
        .scan_port_threshold = 10,
        .syn_threshold = 25,
        .print_packets = false,
        .json_output = false,
    };
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            cfg.json_output = true;
        } else if (strcmp(argv[i], "--packets") == 0) {
            cfg.print_packets = true;
        } else if (strcmp(argv[i], "--scan-ports") == 0 && i + 1 < argc) {
            if (parse_positive_size(argv[++i], &cfg.scan_port_threshold) != 0) {
                fprintf(stderr, "error: invalid --scan-ports value\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--syn-threshold") == 0 && i + 1 < argc) {
            if (parse_positive_size(argv[++i], &cfg.syn_threshold) != 0) {
                fprintf(stderr, "error: invalid --syn-threshold value\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown flag '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        } else {
            path = argv[i];
        }
    }

    if (!path) {
        print_usage(argv[0]);
        return 1;
    }

    PcapReader reader;
    if (pcap_open(&reader, path) != 0) {
        fprintf(stderr, "error: failed to open valid pcap file: %s\n", path);
        return 1;
    }

    CaptureStats stats;
    stats_init(&stats);

    PcapPacket pkt;
    int rc;
    while ((rc = pcap_next(&reader, &pkt)) == 1) {
        analyzer_process_packet(&stats, &pkt, reader.linktype, &cfg);
        free(pkt.data);
    }
    pcap_close(&reader);

    if (rc < 0) {
        fprintf(stderr, "error: truncated or malformed packet record in %s\n", path);
        stats_free(&stats);
        return 1;
    }

    if (cfg.json_output) {
        stats_print_json(&stats, path, &cfg);
    } else {
        stats_print_text(&stats, path, &cfg);
    }

    stats_free(&stats);
    return 0;
}

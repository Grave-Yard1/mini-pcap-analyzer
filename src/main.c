#include "analyzer.h"
#include "pcap_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [options] <file.pcap>\n"
            "  --json              output summary as json\n"
            "  --packets           print one line per matched packet\n"
            "  --proto NAME        filter by protocol: tcp, udp, icmp\n"
            "  --ip ADDR           filter packets matching src or dst ip\n"
            "  --port N            filter packets matching src or dst port\n"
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
    AnalyzerConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.scan_port_threshold = 10;
    cfg.syn_threshold = 25;
    const char *path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            cfg.json_output = true;
        } else if (strcmp(argv[i], "--packets") == 0) {
            cfg.print_packets = true;
        } else if (strcmp(argv[i], "--proto") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "tcp") == 0) cfg.filter_proto = 6;
            else if (strcmp(p, "udp") == 0) cfg.filter_proto = 17;
            else if (strcmp(p, "icmp") == 0) cfg.filter_proto = 1;
            else {
                fprintf(stderr, "error: invalid --proto '%s' (use tcp, udp, or icmp)\n", p);
                return 1;
            }
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            cfg.has_filter_ip = true;
            snprintf(cfg.filter_ip, sizeof(cfg.filter_ip), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            size_t port_val = 0;
            if (parse_positive_size(argv[++i], &port_val) != 0 || port_val > 65535) {
                fprintf(stderr, "error: invalid --port value\n");
                return 1;
            }
            cfg.filter_port = (uint16_t)port_val;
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

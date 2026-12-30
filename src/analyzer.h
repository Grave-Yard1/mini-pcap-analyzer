#ifndef ANALYZER_H
#define ANALYZER_H

#include "pcap_reader.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t scan_port_threshold;
    size_t syn_threshold;
    bool print_packets;
    bool json_output;
    uint8_t filter_proto;   /* 0 = any, 1 = icmp, 6 = tcp, 17 = udp */
    uint16_t filter_port;   /* 0 = any */
    bool has_filter_ip;
    char filter_ip[46];     /* ipv4 or ipv6 text match */
} AnalyzerConfig;

typedef struct {
    uint32_t ip;
    uint64_t packets;
    uint64_t bytes;
    uint64_t syn_only;
    uint16_t *dst_ports;
    size_t dst_port_count;
    size_t dst_port_cap;
} HostStat;

typedef struct {
    char name[256];
    uint16_t qtype;
    uint64_t count;
    bool suspicious_entropy;
} DnsEntry;

typedef struct {
    char name[256];
    uint64_t count;
} SniEntry;

typedef struct {
    char src[46];
    char dst[46];
    uint16_t sport;
    uint16_t dport;
    uint8_t proto;
    uint64_t packets;
    uint64_t bytes;
} FlowEntry;

typedef struct {
    uint64_t total_packets;
    uint64_t matched_packets;
    uint64_t total_bytes;
    uint64_t truncated;
    uint64_t tcp_count;
    uint64_t udp_count;
    uint64_t icmp_count;
    uint64_t icmpv6_count;
    uint64_t arp_count;
    uint64_t ipv6_count;
    uint64_t other_count;
    uint64_t cleartext_ftp;
    uint64_t cleartext_telnet;
    uint64_t cleartext_http;
    uint64_t cleartext_pop3;
    uint64_t cleartext_imap;
    bool has_ts;
    double first_ts;
    double last_ts;
    HostStat *hosts;
    size_t host_count;
    size_t host_cap;
    DnsEntry *dns;
    size_t dns_count;
    size_t dns_cap;
    SniEntry *sni;
    size_t sni_count;
    size_t sni_cap;
    FlowEntry *flows;
    size_t flow_count;
    size_t flow_cap;
} CaptureStats;

void stats_init(CaptureStats *s);
void stats_free(CaptureStats *s);
void analyzer_process_packet(CaptureStats *s, const PcapPacket *pkt, uint32_t linktype, const AnalyzerConfig *cfg);
void stats_print_text(const CaptureStats *s, const char *path, const AnalyzerConfig *cfg);
void stats_print_json(const CaptureStats *s, const char *path, const AnalyzerConfig *cfg);

#endif

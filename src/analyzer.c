#include "analyzer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ETH_TYPE_IPV4 0x0800u
#define ETH_TYPE_ARP 0x0806u
#define ETH_TYPE_IPV6 0x86ddu
#define ETH_TYPE_VLAN 0x8100u
#define ETH_TYPE_QINQ 0x88a8u

#define IP_PROTO_ICMP 1u
#define IP_PROTO_TCP 6u
#define IP_PROTO_UDP 17u

#define TCP_FLAG_FIN 0x01u
#define TCP_FLAG_SYN 0x02u
#define TCP_FLAG_RST 0x04u
#define TCP_FLAG_PSH 0x08u
#define TCP_FLAG_ACK 0x10u

#define MAX_DNS_ENTRIES 256u

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void format_ipv4(uint32_t ip, char out[16]) {
    snprintf(out, 16, "%u.%u.%u.%u",
             (ip >> 24) & 0xffu,
             (ip >> 16) & 0xffu,
             (ip >> 8) & 0xffu,
             ip & 0xffu);
}

static const char *dns_qtype_name(uint16_t qtype) {
    switch (qtype) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 65: return "HTTPS";
        default: return "OTHER";
    }
}

void stats_init(CaptureStats *s) {
    memset(s, 0, sizeof(*s));
}

void stats_free(CaptureStats *s) {
    if (!s) {
        return;
    }
    for (size_t i = 0; i < s->host_count; i++) {
        free(s->hosts[i].dst_ports);
    }
    free(s->hosts);
    free(s->dns);
    memset(s, 0, sizeof(*s));
}

static HostStat *get_or_add_host(CaptureStats *s, uint32_t ip) {
    for (size_t i = 0; i < s->host_count; i++) {
        if (s->hosts[i].ip == ip) {
            return &s->hosts[i];
        }
    }
    if (s->host_count == s->host_cap) {
        size_t new_cap = s->host_cap ? s->host_cap * 2 : 16;
        HostStat *next = (HostStat *)realloc(s->hosts, new_cap * sizeof(HostStat));
        if (!next) {
            return NULL;
        }
        s->hosts = next;
        s->host_cap = new_cap;
    }
    HostStat *h = &s->hosts[s->host_count++];
    memset(h, 0, sizeof(*h));
    h->ip = ip;
    return h;
}

static void record_dst_port(HostStat *h, uint16_t port) {
    if (!h) {
        return;
    }
    /* cap per-host port set so huge captures stay bounded */
    if (h->dst_port_count >= 4096) {
        return;
    }
    for (size_t i = 0; i < h->dst_port_count; i++) {
        if (h->dst_ports[i] == port) {
            return;
        }
    }
    if (h->dst_port_count == h->dst_port_cap) {
        size_t new_cap = h->dst_port_cap ? h->dst_port_cap * 2 : 16;
        uint16_t *next = (uint16_t *)realloc(h->dst_ports, new_cap * sizeof(uint16_t));
        if (!next) {
            return;
        }
        h->dst_ports = next;
        h->dst_port_cap = new_cap;
    }
    h->dst_ports[h->dst_port_count++] = port;
}

static void note_cleartext_port(CaptureStats *s, uint16_t sport, uint16_t dport) {
    if (sport == 21 || dport == 21) s->cleartext_ftp++;
    else if (sport == 23 || dport == 23) s->cleartext_telnet++;
    else if (sport == 80 || dport == 80) s->cleartext_http++;
    else if (sport == 110 || dport == 110) s->cleartext_pop3++;
    else if (sport == 143 || dport == 143) s->cleartext_imap++;
}

static void record_dns_query(CaptureStats *s, const char *name, uint16_t qtype) {
    if (!name || name[0] == '\0') {
        return;
    }
    for (size_t i = 0; i < s->dns_count; i++) {
        if (s->dns[i].qtype == qtype && strcmp(s->dns[i].name, name) == 0) {
            return;
        }
    }
    if (s->dns_count >= MAX_DNS_ENTRIES) {
        return;
    }
    if (s->dns_count == s->dns_cap) {
        size_t new_cap = s->dns_cap ? s->dns_cap * 2 : 16;
        DnsEntry *next = (DnsEntry *)realloc(s->dns, new_cap * sizeof(DnsEntry));
        if (!next) {
            return;
        }
        s->dns = next;
        s->dns_cap = new_cap;
    }
    DnsEntry *e = &s->dns[s->dns_count++];
    strncpy(e->name, name, sizeof(e->name) - 1);
    e->name[sizeof(e->name) - 1] = '\0';
    e->qtype = qtype;
}

static void parse_dns_query(CaptureStats *s, const uint8_t *udp_payload, size_t len) {
    if (len < 12) {
        return;
    }
    uint16_t flags = be16(udp_payload + 2);
    uint16_t qdcount = be16(udp_payload + 4);
    /* QR == 0 means query */
    if ((flags & 0x8000u) != 0 || qdcount == 0) {
        return;
    }

    size_t pos = 12;
    char domain[256];
    size_t out_len = 0;
    size_t steps = 0;

    while (pos < len && steps < 128) {
        steps++;
        uint8_t label_len = udp_payload[pos++];
        if (label_len == 0) {
            break;
        }
        /* refuse compression pointers in question section */
        if ((label_len & 0xc0u) != 0) {
            return;
        }
        if (pos + label_len > len) {
            return;
        }
        if (out_len > 0 && out_len + 1 < sizeof(domain)) {
            domain[out_len++] = '.';
        }
        for (uint8_t i = 0; i < label_len; i++) {
            uint8_t c = udp_payload[pos++];
            if (out_len + 1 < sizeof(domain)) {
                domain[out_len++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
            }
        }
    }
    domain[out_len] = '\0';

    if (pos + 4 <= len && out_len > 0) {
        uint16_t qtype = be16(udp_payload + pos);
        record_dns_query(s, domain, qtype);
    }
}

static void format_tcp_flags(uint8_t flags, char out[8]) {
    size_t idx = 0;
    if (flags & TCP_FLAG_SYN) out[idx++] = 'S';
    if (flags & TCP_FLAG_ACK) out[idx++] = 'A';
    if (flags & TCP_FLAG_FIN) out[idx++] = 'F';
    if (flags & TCP_FLAG_RST) out[idx++] = 'R';
    if (flags & TCP_FLAG_PSH) out[idx++] = 'P';
    if (idx == 0) out[idx++] = '-';
    out[idx] = '\0';
}

void analyzer_process_packet(CaptureStats *s, const PcapPacket *pkt, uint32_t linktype, const AnalyzerConfig *cfg) {
    s->total_packets++;
    s->total_bytes += pkt->orig_len;

    double ts = (double)pkt->ts_sec + ((double)pkt->ts_nsec / 1e9);
    if (!s->has_ts) {
        s->first_ts = ts;
        s->last_ts = ts;
        s->has_ts = true;
    } else {
        if (ts < s->first_ts) s->first_ts = ts;
        if (ts > s->last_ts) s->last_ts = ts;
    }

    const uint8_t *buf = pkt->data;
    size_t len = pkt->incl_len;
    size_t off = 0;
    uint16_t eth_type = 0;

    if (linktype == DLT_EN10MB) {
        if (len < 14) {
            s->truncated++;
            return;
        }
        eth_type = be16(buf + 12);
        off = 14;
        /* unwrap 802.1Q / QinQ vlan tags */
        while ((eth_type == ETH_TYPE_VLAN || eth_type == ETH_TYPE_QINQ) && off + 4 <= len) {
            eth_type = be16(buf + off + 2);
            off += 4;
        }
    } else if (linktype == DLT_LINUX_SLL) {
        if (len < 16) {
            s->truncated++;
            return;
        }
        eth_type = be16(buf + 14);
        off = 16;
    } else if (linktype == DLT_RAW) {
        eth_type = ETH_TYPE_IPV4;
        off = 0;
    } else {
        s->other_count++;
        return;
    }

    if (eth_type == ETH_TYPE_ARP) {
        s->arp_count++;
        return;
    }
    if (eth_type == ETH_TYPE_IPV6) {
        s->ipv6_count++;
        return;
    }
    if (eth_type != ETH_TYPE_IPV4) {
        s->other_count++;
        return;
    }

    if (off + 20 > len) {
        s->truncated++;
        return;
    }

    const uint8_t *ip = buf + off;
    uint8_t version = (uint8_t)(ip[0] >> 4);
    uint8_t ihl = (uint8_t)((ip[0] & 0x0fu) * 4u);
    if (version != 4 || ihl < 20 || off + ihl > len) {
        s->truncated++;
        return;
    }

    uint16_t total_len = be16(ip + 2);
    size_t ip_end = (total_len >= ihl && off + total_len <= len) ? (off + total_len) : len;

    uint8_t proto = ip[9];
    uint32_t src_ip = be32(ip + 12);
    uint32_t dst_ip = be32(ip + 16);

    HostStat *src_stat = get_or_add_host(s, src_ip);
    if (src_stat) {
        src_stat->packets++;
        src_stat->bytes += pkt->orig_len;
    }

    char src_str[16], dst_str[16];
    format_ipv4(src_ip, src_str);
    format_ipv4(dst_ip, dst_str);

    size_t l4_off = off + ihl;
    size_t l4_len = (ip_end > l4_off) ? (ip_end - l4_off) : 0;
    const uint8_t *l4 = buf + l4_off;

    if (proto == IP_PROTO_TCP) {
        if (l4_len < 20) {
            s->truncated++;
            return;
        }
        s->tcp_count++;
        uint16_t sport = be16(l4);
        uint16_t dport = be16(l4 + 2);
        uint8_t flags = l4[13];
        record_dst_port(src_stat, dport);
        note_cleartext_port(s, sport, dport);
        if ((flags & TCP_FLAG_SYN) && !(flags & TCP_FLAG_ACK) && src_stat) {
            src_stat->syn_only++;
        }
        if (cfg->print_packets && !cfg->json_output) {
            char fbuf[8];
            format_tcp_flags(flags, fbuf);
            printf("%.3f TCP  %s:%u -> %s:%u [%s] len=%u\n", ts, src_str, sport, dst_str, dport, fbuf, pkt->orig_len);
        }
    } else if (proto == IP_PROTO_UDP) {
        if (l4_len < 8) {
            s->truncated++;
            return;
        }
        s->udp_count++;
        uint16_t sport = be16(l4);
        uint16_t dport = be16(l4 + 2);
        record_dst_port(src_stat, dport);
        if (dport == 53 && l4_len > 8) {
            parse_dns_query(s, l4 + 8, l4_len - 8);
        }
        if (cfg->print_packets && !cfg->json_output) {
            printf("%.3f UDP  %s:%u -> %s:%u len=%u\n", ts, src_str, sport, dst_str, dport, pkt->orig_len);
        }
    } else if (proto == IP_PROTO_ICMP) {
        if (l4_len < 4) {
            s->truncated++;
            return;
        }
        s->icmp_count++;
        if (cfg->print_packets && !cfg->json_output) {
            printf("%.3f ICMP %s -> %s type=%u code=%u len=%u\n", ts, src_str, dst_str, l4[0], l4[1], pkt->orig_len);
        }
    } else {
        s->other_count++;
    }
}

static int cmp_host_desc(const void *a, const void *b) {
    const HostStat *ha = (const HostStat *)a;
    const HostStat *hb = (const HostStat *)b;
    if (hb->packets > ha->packets) return 1;
    if (hb->packets < ha->packets) return -1;
    return 0;
}

static void json_print_escaped(const char *str) {
    putchar('"');
    for (const char *p = str; *p; p++) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar(*p);
        } else if ((unsigned char)*p < 0x20) {
            printf("\\u%04x", (unsigned char)*p);
        } else {
            putchar(*p);
        }
    }
    putchar('"');
}

void stats_print_text(const CaptureStats *s, const char *path, const AnalyzerConfig *cfg) {
    double duration = s->has_ts ? (s->last_ts - s->first_ts) : 0.0;
    printf("file     : %s\n", path);
    printf("packets  : %llu (bytes=%llu, truncated=%llu, duration=%.3fs)\n",
           (unsigned long long)s->total_packets,
           (unsigned long long)s->total_bytes,
           (unsigned long long)s->truncated,
           duration);
    printf("protocols: tcp=%llu udp=%llu icmp=%llu arp=%llu ipv6=%llu other=%llu\n",
           (unsigned long long)s->tcp_count,
           (unsigned long long)s->udp_count,
           (unsigned long long)s->icmp_count,
           (unsigned long long)s->arp_count,
           (unsigned long long)s->ipv6_count,
           (unsigned long long)s->other_count);

    HostStat *copy = NULL;
    if (s->host_count > 0) {
        copy = (HostStat *)malloc(s->host_count * sizeof(HostStat));
        if (copy) {
            memcpy(copy, s->hosts, s->host_count * sizeof(HostStat));
            qsort(copy, s->host_count, sizeof(HostStat), cmp_host_desc);
            size_t show = s->host_count < 5 ? s->host_count : 5;
            printf("\ntop sources:\n");
            for (size_t i = 0; i < show; i++) {
                char ipbuf[16];
                format_ipv4(copy[i].ip, ipbuf);
                printf("  %-15s  pkts=%-6llu bytes=%-8llu dst_ports=%zu syn=%llu\n",
                       ipbuf,
                       (unsigned long long)copy[i].packets,
                       (unsigned long long)copy[i].bytes,
                       copy[i].dst_port_count,
                       (unsigned long long)copy[i].syn_only);
            }
            free(copy);
        }
    }

    if (s->dns_count > 0) {
        printf("\ndns queries (%zu):\n", s->dns_count);
        for (size_t i = 0; i < s->dns_count; i++) {
            printf("  %-5s %s\n", dns_qtype_name(s->dns[i].qtype), s->dns[i].name);
        }
    }

    printf("\nhints:\n");
    int alerts = 0;
    for (size_t i = 0; i < s->host_count; i++) {
        char ipbuf[16];
        format_ipv4(s->hosts[i].ip, ipbuf);
        if (s->hosts[i].dst_port_count >= cfg->scan_port_threshold) {
            printf("  [warn] possible port scan from %s (%zu unique dst ports)\n", ipbuf, s->hosts[i].dst_port_count);
            alerts++;
        }
        if (s->hosts[i].syn_only >= cfg->syn_threshold) {
            printf("  [warn] high syn-only burst from %s (%llu syn packets)\n",
                   ipbuf, (unsigned long long)s->hosts[i].syn_only);
            alerts++;
        }
    }
    if (s->cleartext_ftp) { printf("  [info] cleartext ftp traffic (port 21): %llu pkts\n", (unsigned long long)s->cleartext_ftp); alerts++; }
    if (s->cleartext_telnet) { printf("  [info] cleartext telnet traffic (port 23): %llu pkts\n", (unsigned long long)s->cleartext_telnet); alerts++; }
    if (s->cleartext_http) { printf("  [info] cleartext http traffic (port 80): %llu pkts\n", (unsigned long long)s->cleartext_http); alerts++; }
    if (s->cleartext_pop3) { printf("  [info] cleartext pop3 traffic (port 110): %llu pkts\n", (unsigned long long)s->cleartext_pop3); alerts++; }
    if (s->cleartext_imap) { printf("  [info] cleartext imap traffic (port 143): %llu pkts\n", (unsigned long long)s->cleartext_imap); alerts++; }
    if (alerts == 0) {
        printf("  none\n");
    }
}

void stats_print_json(const CaptureStats *s, const char *path, const AnalyzerConfig *cfg) {
    double duration = s->has_ts ? (s->last_ts - s->first_ts) : 0.0;
    printf("{\n  \"file\": ");
    json_print_escaped(path);
    printf(",\n  \"packets\": %llu,\n  \"bytes\": %llu,\n  \"truncated\": %llu,\n  \"duration_sec\": %.3f,\n",
           (unsigned long long)s->total_packets,
           (unsigned long long)s->total_bytes,
           (unsigned long long)s->truncated,
           duration);
    printf("  \"protocols\": {\"tcp\": %llu, \"udp\": %llu, \"icmp\": %llu, \"arp\": %llu, \"ipv6\": %llu, \"other\": %llu},\n",
           (unsigned long long)s->tcp_count,
           (unsigned long long)s->udp_count,
           (unsigned long long)s->icmp_count,
           (unsigned long long)s->arp_count,
           (unsigned long long)s->ipv6_count,
           (unsigned long long)s->other_count);

    printf("  \"top_sources\": [");
    if (s->host_count > 0) {
        HostStat *copy = (HostStat *)malloc(s->host_count * sizeof(HostStat));
        if (copy) {
            memcpy(copy, s->hosts, s->host_count * sizeof(HostStat));
            qsort(copy, s->host_count, sizeof(HostStat), cmp_host_desc);
            size_t show = s->host_count < 10 ? s->host_count : 10;
            for (size_t i = 0; i < show; i++) {
                char ipbuf[16];
                format_ipv4(copy[i].ip, ipbuf);
                if (i > 0) printf(", ");
                printf("{\"ip\": \"%s\", \"packets\": %llu, \"bytes\": %llu, \"dst_ports\": %zu, \"syn_only\": %llu}",
                       ipbuf,
                       (unsigned long long)copy[i].packets,
                       (unsigned long long)copy[i].bytes,
                       copy[i].dst_port_count,
                       (unsigned long long)copy[i].syn_only);
            }
            free(copy);
        }
    }
    printf("],\n");

    printf("  \"dns_queries\": [");
    for (size_t i = 0; i < s->dns_count; i++) {
        if (i > 0) printf(", ");
        printf("{\"type\": \"%s\", \"name\": ", dns_qtype_name(s->dns[i].qtype));
        json_print_escaped(s->dns[i].name);
        printf("}");
    }
    printf("],\n");

    printf("  \"hints\": [");
    int first = 1;
    for (size_t i = 0; i < s->host_count; i++) {
        char ipbuf[16];
        format_ipv4(s->hosts[i].ip, ipbuf);
        if (s->hosts[i].dst_port_count >= cfg->scan_port_threshold) {
            if (!first) printf(", ");
            first = 0;
            printf("{\"kind\": \"port_scan\", \"src\": \"%s\", \"dst_ports\": %zu}",
                   ipbuf, s->hosts[i].dst_port_count);
        }
        if (s->hosts[i].syn_only >= cfg->syn_threshold) {
            if (!first) printf(", ");
            first = 0;
            printf("{\"kind\": \"syn_burst\", \"src\": \"%s\", \"syn_count\": %llu}",
                   ipbuf, (unsigned long long)s->hosts[i].syn_only);
        }
    }
    const struct { const char *name; uint64_t count; } clear_list[] = {
        {"cleartext_ftp", s->cleartext_ftp},
        {"cleartext_telnet", s->cleartext_telnet},
        {"cleartext_http", s->cleartext_http},
        {"cleartext_pop3", s->cleartext_pop3},
        {"cleartext_imap", s->cleartext_imap},
    };
    for (size_t i = 0; i < sizeof(clear_list) / sizeof(clear_list[0]); i++) {
        if (clear_list[i].count > 0) {
            if (!first) printf(", ");
            first = 0;
            printf("{\"kind\": \"%s\", \"packets\": %llu}",
                   clear_list[i].name, (unsigned long long)clear_list[i].count);
        }
    }
    printf("]\n}\n");
}

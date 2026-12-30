#include "analyzer.h"

#include <math.h>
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
#define IP_PROTO_ICMPV6 58u

#define TCP_FLAG_FIN 0x01u
#define TCP_FLAG_SYN 0x02u
#define TCP_FLAG_RST 0x04u
#define TCP_FLAG_PSH 0x08u
#define TCP_FLAG_ACK 0x10u

#define MAX_DNS_ENTRIES 256u
#define MAX_SNI_ENTRIES 256u
#define MAX_FLOW_ENTRIES 1024u

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void format_ipv4(uint32_t ip, char out[46]) {
    snprintf(out, 46, "%u.%u.%u.%u",
             (ip >> 24) & 0xffu,
             (ip >> 16) & 0xffu,
             (ip >> 8) & 0xffu,
             ip & 0xffu);
}

static void format_ipv6(const uint8_t addr[16], char out[46]) {
    snprintf(out, 46, "%x:%x:%x:%x:%x:%x:%x:%x",
             be16(addr), be16(addr + 2), be16(addr + 4), be16(addr + 6),
             be16(addr + 8), be16(addr + 10), be16(addr + 12), be16(addr + 14));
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

static const char *proto_name(uint8_t proto) {
    switch (proto) {
        case IP_PROTO_TCP: return "TCP";
        case IP_PROTO_UDP: return "UDP";
        case IP_PROTO_ICMP: return "ICMP";
        case IP_PROTO_ICMPV6: return "ICMP6";
        default: return "OTHER";
    }
}

static double shannon_entropy(const char *s, size_t n) {
    if (n == 0) {
        return 0.0;
    }
    size_t counts[256] = {0};
    for (size_t i = 0; i < n; i++) {
        counts[(unsigned char)s[i]]++;
    }
    double ent = 0.0;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / (double)n;
            ent -= p * log2(p);
        }
    }
    return ent;
}

static bool is_suspicious_dns_label(const char *domain) {
    const char *dot = strchr(domain, '.');
    size_t label_len = dot ? (size_t)(dot - domain) : strlen(domain);
    if (label_len < 18) {
        return false;
    }
    return shannon_entropy(domain, label_len) >= 3.7;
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
    free(s->sni);
    free(s->flows);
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
    if (!h || h->dst_port_count >= 4096) {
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

static void record_flow(
    CaptureStats *s,
    const char *src,
    const char *dst,
    uint16_t sport,
    uint16_t dport,
    uint8_t proto,
    uint32_t bytes
) {
    for (size_t i = 0; i < s->flow_count; i++) {
        FlowEntry *f = &s->flows[i];
        if (f->proto == proto && f->sport == sport && f->dport == dport &&
            strcmp(f->src, src) == 0 && strcmp(f->dst, dst) == 0) {
            f->packets++;
            f->bytes += bytes;
            return;
        }
    }
    if (s->flow_count >= MAX_FLOW_ENTRIES) {
        return;
    }
    if (s->flow_count == s->flow_cap) {
        size_t new_cap = s->flow_cap ? s->flow_cap * 2 : 32;
        FlowEntry *next = (FlowEntry *)realloc(s->flows, new_cap * sizeof(FlowEntry));
        if (!next) {
            return;
        }
        s->flows = next;
        s->flow_cap = new_cap;
    }
    FlowEntry *f = &s->flows[s->flow_count++];
    memset(f, 0, sizeof(*f));
    snprintf(f->src, sizeof(f->src), "%s", src);
    snprintf(f->dst, sizeof(f->dst), "%s", dst);
    f->sport = sport;
    f->dport = dport;
    f->proto = proto;
    f->packets = 1;
    f->bytes = bytes;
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
            s->dns[i].count++;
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
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->qtype = qtype;
    e->count = 1;
    e->suspicious_entropy = is_suspicious_dns_label(e->name);
}

static void record_sni(CaptureStats *s, const char *name) {
    if (!name || name[0] == '\0') {
        return;
    }
    for (size_t i = 0; i < s->sni_count; i++) {
        if (strcmp(s->sni[i].name, name) == 0) {
            s->sni[i].count++;
            return;
        }
    }
    if (s->sni_count >= MAX_SNI_ENTRIES) {
        return;
    }
    if (s->sni_count == s->sni_cap) {
        size_t new_cap = s->sni_cap ? s->sni_cap * 2 : 16;
        SniEntry *next = (SniEntry *)realloc(s->sni, new_cap * sizeof(SniEntry));
        if (!next) {
            return;
        }
        s->sni = next;
        s->sni_cap = new_cap;
    }
    SniEntry *e = &s->sni[s->sni_count++];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->count = 1;
}

static void parse_dns_query(CaptureStats *s, const uint8_t *udp_payload, size_t len) {
    if (len < 12) {
        return;
    }
    uint16_t flags = be16(udp_payload + 2);
    uint16_t qdcount = be16(udp_payload + 4);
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

/* pull SNI hostname from a TLS ClientHello without openssl */
static void parse_tls_sni(CaptureStats *s, const uint8_t *data, size_t len) {
    if (len < 43) {
        return;
    }
    if (data[0] != 0x16u || data[1] != 0x03u) {
        return;
    }
    uint16_t rec_len = be16(data + 3);
    size_t rec_end = (5u + rec_len <= len) ? (5u + rec_len) : len;
    if (rec_end < 9) {
        return;
    }
    if (data[5] != 0x01u) {
        return;
    }
    uint32_t hs_len = be24(data + 6);
    size_t hs_end = (9u + hs_len <= rec_end) ? (9u + hs_len) : rec_end;

    /* skip legacy_version (2) + random (32) */
    size_t pos = 9u + 34u;
    if (pos + 1 > hs_end) {
        return;
    }
    uint8_t sid_len = data[pos++];
    if (pos + sid_len + 2 > hs_end) {
        return;
    }
    pos += sid_len;

    uint16_t cs_len = be16(data + pos);
    pos += 2;
    if (pos + cs_len + 1 > hs_end) {
        return;
    }
    pos += cs_len;

    uint8_t comp_len = data[pos++];
    if (pos + comp_len + 2 > hs_end) {
        return;
    }
    pos += comp_len;

    uint16_t ext_total = be16(data + pos);
    pos += 2;
    size_t ext_end = (pos + ext_total <= hs_end) ? (pos + ext_total) : hs_end;

    while (pos + 4 <= ext_end) {
        uint16_t ext_type = be16(data + pos);
        uint16_t ext_len = be16(data + pos + 2);
        pos += 4;
        if (pos + ext_len > ext_end) {
            return;
        }
        if (ext_type == 0x0000u && ext_len >= 5) {
            uint16_t list_len = be16(data + pos);
            size_t list_end = pos + 2 + list_len;
            if (list_end > pos + ext_len) {
                return;
            }
            size_t p = pos + 2;
            while (p + 3 <= list_end) {
                uint8_t name_type = data[p++];
                uint16_t name_len = be16(data + p);
                p += 2;
                if (p + name_len > list_end) {
                    return;
                }
                if (name_type == 0x00u && name_len > 0) {
                    char host[256];
                    size_t copy_len = name_len < sizeof(host) - 1 ? name_len : sizeof(host) - 1;
                    for (size_t i = 0; i < copy_len; i++) {
                        uint8_t c = data[p + i];
                        host[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
                    }
                    host[copy_len] = '\0';
                    record_sni(s, host);
                    return;
                }
                p += name_len;
            }
        }
        pos += ext_len;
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

static bool matches_filter(
    const AnalyzerConfig *cfg,
    uint8_t proto,
    const char *src_str,
    const char *dst_str,
    uint16_t sport,
    uint16_t dport
) {
    if (cfg->filter_proto != 0) {
        if (cfg->filter_proto == IP_PROTO_ICMP) {
            if (proto != IP_PROTO_ICMP && proto != IP_PROTO_ICMPV6) return false;
        } else if (proto != cfg->filter_proto) {
            return false;
        }
    }
    if (cfg->filter_port != 0 && sport != cfg->filter_port && dport != cfg->filter_port) {
        return false;
    }
    if (cfg->has_filter_ip && strcmp(src_str, cfg->filter_ip) != 0 && strcmp(dst_str, cfg->filter_ip) != 0) {
        return false;
    }
    return true;
}

static void process_l4(
    CaptureStats *s,
    const PcapPacket *pkt,
    double ts,
    const AnalyzerConfig *cfg,
    uint8_t proto,
    const char *src_str,
    const char *dst_str,
    HostStat *src_stat,
    const uint8_t *l4,
    size_t l4_len
) {
    if (proto == IP_PROTO_TCP) {
        if (l4_len < 20) {
            s->truncated++;
            return;
        }
        uint16_t sport = be16(l4);
        uint16_t dport = be16(l4 + 2);
        uint8_t data_off = (uint8_t)(((l4[12] >> 4) & 0x0fu) * 4u);
        uint8_t flags = l4[13];
        if (!matches_filter(cfg, proto, src_str, dst_str, sport, dport)) {
            return;
        }
        s->matched_packets++;
        s->tcp_count++;
        if (src_stat) {
            src_stat->packets++;
            src_stat->bytes += pkt->orig_len;
            record_dst_port(src_stat, dport);
            if ((flags & TCP_FLAG_SYN) && !(flags & TCP_FLAG_ACK)) {
                src_stat->syn_only++;
            }
        }
        record_flow(s, src_str, dst_str, sport, dport, proto, pkt->orig_len);
        note_cleartext_port(s, sport, dport);
        if (data_off >= 20 && data_off < l4_len) {
            parse_tls_sni(s, l4 + data_off, l4_len - data_off);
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
        uint16_t sport = be16(l4);
        uint16_t dport = be16(l4 + 2);
        if (!matches_filter(cfg, proto, src_str, dst_str, sport, dport)) {
            return;
        }
        s->matched_packets++;
        s->udp_count++;
        if (src_stat) {
            src_stat->packets++;
            src_stat->bytes += pkt->orig_len;
            record_dst_port(src_stat, dport);
        }
        record_flow(s, src_str, dst_str, sport, dport, proto, pkt->orig_len);
        if (dport == 53 && l4_len > 8) {
            parse_dns_query(s, l4 + 8, l4_len - 8);
        }
        if (cfg->print_packets && !cfg->json_output) {
            printf("%.3f UDP  %s:%u -> %s:%u len=%u\n", ts, src_str, sport, dst_str, dport, pkt->orig_len);
        }
    } else if (proto == IP_PROTO_ICMP || proto == IP_PROTO_ICMPV6) {
        if (l4_len < 4) {
            s->truncated++;
            return;
        }
        if (!matches_filter(cfg, proto, src_str, dst_str, 0, 0)) {
            return;
        }
        s->matched_packets++;
        if (proto == IP_PROTO_ICMP) s->icmp_count++;
        else s->icmpv6_count++;
        if (src_stat) {
            src_stat->packets++;
            src_stat->bytes += pkt->orig_len;
        }
        if (cfg->print_packets && !cfg->json_output) {
            printf("%.3f %-5s %s -> %s type=%u code=%u len=%u\n",
                   ts, proto == IP_PROTO_ICMP ? "ICMP" : "ICMP6", src_str, dst_str, l4[0], l4[1], pkt->orig_len);
        }
    } else {
        if (cfg->filter_proto == 0 && cfg->filter_port == 0 && !cfg->has_filter_ip) {
            s->other_count++;
        }
    }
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
        if (len < 1) {
            s->truncated++;
            return;
        }
        eth_type = ((buf[0] >> 4) == 6) ? ETH_TYPE_IPV6 : ETH_TYPE_IPV4;
        off = 0;
    } else {
        s->other_count++;
        return;
    }

    if (eth_type == ETH_TYPE_ARP) {
        if (cfg->filter_proto == 0 && cfg->filter_port == 0 && !cfg->has_filter_ip) {
            s->arp_count++;
        }
        return;
    }

    if (eth_type == ETH_TYPE_IPV6) {
        if (off + 40 > len) {
            s->truncated++;
            return;
        }
        s->ipv6_count++;
        const uint8_t *ip6 = buf + off;
        uint16_t pay_len = be16(ip6 + 4);
        uint8_t next_hdr = ip6[6];
        char src_str[46], dst_str[46];
        format_ipv6(ip6 + 8, src_str);
        format_ipv6(ip6 + 24, dst_str);

        size_t l4_off = off + 40;
        size_t ip6_end = (l4_off + pay_len <= len) ? (l4_off + pay_len) : len;

        /* skip common ipv6 extension headers safely */
        for (int hops = 0; hops < 4; hops++) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                if (l4_off + 2 > ip6_end) {
                    s->truncated++;
                    return;
                }
                uint8_t ext_len = (uint8_t)((ip6[(l4_off - off) + 1] + 1) * 8);
                if (l4_off + ext_len > ip6_end) {
                    s->truncated++;
                    return;
                }
                next_hdr = buf[l4_off];
                l4_off += ext_len;
            } else {
                break;
            }
        }
        size_t l4_len = (ip6_end > l4_off) ? (ip6_end - l4_off) : 0;
        process_l4(s, pkt, ts, cfg, next_hdr, src_str, dst_str, NULL, buf + l4_off, l4_len);
        return;
    }

    if (eth_type != ETH_TYPE_IPV4) {
        if (cfg->filter_proto == 0 && cfg->filter_port == 0 && !cfg->has_filter_ip) {
            s->other_count++;
        }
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

    char src_str[46], dst_str[46];
    format_ipv4(src_ip, src_str);
    format_ipv4(dst_ip, dst_str);

    size_t l4_off = off + ihl;
    size_t l4_len = (ip_end > l4_off) ? (ip_end - l4_off) : 0;
    HostStat *src_stat = get_or_add_host(s, src_ip);
    process_l4(s, pkt, ts, cfg, proto, src_str, dst_str, src_stat, buf + l4_off, l4_len);
}

static int cmp_host_desc(const void *a, const void *b) {
    const HostStat *ha = (const HostStat *)a;
    const HostStat *hb = (const HostStat *)b;
    if (hb->packets > ha->packets) return 1;
    if (hb->packets < ha->packets) return -1;
    return 0;
}

static int cmp_flow_desc(const void *a, const void *b) {
    const FlowEntry *fa = (const FlowEntry *)a;
    const FlowEntry *fb = (const FlowEntry *)b;
    if (fb->bytes > fa->bytes) return 1;
    if (fb->bytes < fa->bytes) return -1;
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
    printf("packets  : %llu (matched=%llu, bytes=%llu, truncated=%llu, duration=%.3fs)\n",
           (unsigned long long)s->total_packets,
           (unsigned long long)s->matched_packets,
           (unsigned long long)s->total_bytes,
           (unsigned long long)s->truncated,
           duration);
    printf("protocols: tcp=%llu udp=%llu icmp=%llu icmp6=%llu arp=%llu ipv6=%llu other=%llu\n",
           (unsigned long long)s->tcp_count,
           (unsigned long long)s->udp_count,
           (unsigned long long)s->icmp_count,
           (unsigned long long)s->icmpv6_count,
           (unsigned long long)s->arp_count,
           (unsigned long long)s->ipv6_count,
           (unsigned long long)s->other_count);

    size_t active_hosts = 0;
    for (size_t i = 0; i < s->host_count; i++) {
        if (s->hosts[i].packets > 0) active_hosts++;
    }
    if (active_hosts > 0) {
        HostStat *copy = (HostStat *)malloc(s->host_count * sizeof(HostStat));
        if (copy) {
            memcpy(copy, s->hosts, s->host_count * sizeof(HostStat));
            qsort(copy, s->host_count, sizeof(HostStat), cmp_host_desc);
            size_t shown = 0;
            printf("\ntop sources:\n");
            for (size_t i = 0; i < s->host_count && shown < 5; i++) {
                if (copy[i].packets == 0) continue;
                char ipbuf[46];
                format_ipv4(copy[i].ip, ipbuf);
                printf("  %-15s  pkts=%-6llu bytes=%-8llu dst_ports=%zu syn=%llu\n",
                       ipbuf,
                       (unsigned long long)copy[i].packets,
                       (unsigned long long)copy[i].bytes,
                       copy[i].dst_port_count,
                       (unsigned long long)copy[i].syn_only);
                shown++;
            }
            free(copy);
        }
    }

    if (s->flow_count > 0) {
        FlowEntry *fcopy = (FlowEntry *)malloc(s->flow_count * sizeof(FlowEntry));
        if (fcopy) {
            memcpy(fcopy, s->flows, s->flow_count * sizeof(FlowEntry));
            qsort(fcopy, s->flow_count, sizeof(FlowEntry), cmp_flow_desc);
            size_t show = s->flow_count < 5 ? s->flow_count : 5;
            printf("\ntop flows:\n");
            for (size_t i = 0; i < show; i++) {
                printf("  %-4s %s:%u -> %s:%u  pkts=%llu bytes=%llu\n",
                       proto_name(fcopy[i].proto),
                       fcopy[i].src, fcopy[i].sport,
                       fcopy[i].dst, fcopy[i].dport,
                       (unsigned long long)fcopy[i].packets,
                       (unsigned long long)fcopy[i].bytes);
            }
            free(fcopy);
        }
    }

    if (s->dns_count > 0) {
        printf("\ndns queries (%zu):\n", s->dns_count);
        for (size_t i = 0; i < s->dns_count; i++) {
            printf("  %-5s x%-3llu %s%s\n",
                   dns_qtype_name(s->dns[i].qtype),
                   (unsigned long long)s->dns[i].count,
                   s->dns[i].name,
                   s->dns[i].suspicious_entropy ? "  [high-entropy]" : "");
        }
    }

    if (s->sni_count > 0) {
        printf("\ntls sni (%zu):\n", s->sni_count);
        for (size_t i = 0; i < s->sni_count; i++) {
            printf("  x%-3llu %s\n", (unsigned long long)s->sni[i].count, s->sni[i].name);
        }
    }

    printf("\nhints:\n");
    int alerts = 0;
    for (size_t i = 0; i < s->host_count; i++) {
        char ipbuf[46];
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
    for (size_t i = 0; i < s->dns_count; i++) {
        if (s->dns[i].suspicious_entropy) {
            printf("  [warn] high-entropy dns label (possible tunneling): %s\n", s->dns[i].name);
            alerts++;
        }
    }
    if (s->cleartext_ftp) { printf("  [info] cleartext ftp (port 21): %llu pkts\n", (unsigned long long)s->cleartext_ftp); alerts++; }
    if (s->cleartext_telnet) { printf("  [info] cleartext telnet (port 23): %llu pkts\n", (unsigned long long)s->cleartext_telnet); alerts++; }
    if (s->cleartext_http) { printf("  [info] cleartext http (port 80): %llu pkts\n", (unsigned long long)s->cleartext_http); alerts++; }
    if (s->cleartext_pop3) { printf("  [info] cleartext pop3 (port 110): %llu pkts\n", (unsigned long long)s->cleartext_pop3); alerts++; }
    if (s->cleartext_imap) { printf("  [info] cleartext imap (port 143): %llu pkts\n", (unsigned long long)s->cleartext_imap); alerts++; }
    if (alerts == 0) {
        printf("  none\n");
    }
}

void stats_print_json(const CaptureStats *s, const char *path, const AnalyzerConfig *cfg) {
    double duration = s->has_ts ? (s->last_ts - s->first_ts) : 0.0;
    printf("{\n  \"file\": ");
    json_print_escaped(path);
    printf(",\n  \"packets\": %llu,\n  \"matched\": %llu,\n  \"bytes\": %llu,\n  \"truncated\": %llu,\n  \"duration_sec\": %.3f,\n",
           (unsigned long long)s->total_packets,
           (unsigned long long)s->matched_packets,
           (unsigned long long)s->total_bytes,
           (unsigned long long)s->truncated,
           duration);
    printf("  \"protocols\": {\"tcp\": %llu, \"udp\": %llu, \"icmp\": %llu, \"icmp6\": %llu, \"arp\": %llu, \"ipv6\": %llu, \"other\": %llu},\n",
           (unsigned long long)s->tcp_count,
           (unsigned long long)s->udp_count,
           (unsigned long long)s->icmp_count,
           (unsigned long long)s->icmpv6_count,
           (unsigned long long)s->arp_count,
           (unsigned long long)s->ipv6_count,
           (unsigned long long)s->other_count);

    printf("  \"top_sources\": [");
    if (s->host_count > 0) {
        HostStat *copy = (HostStat *)malloc(s->host_count * sizeof(HostStat));
        if (copy) {
            memcpy(copy, s->hosts, s->host_count * sizeof(HostStat));
            qsort(copy, s->host_count, sizeof(HostStat), cmp_host_desc);
            int first = 1;
            size_t shown = 0;
            for (size_t i = 0; i < s->host_count && shown < 10; i++) {
                if (copy[i].packets == 0) continue;
                char ipbuf[46];
                format_ipv4(copy[i].ip, ipbuf);
                if (!first) printf(", ");
                first = 0;
                printf("{\"ip\": \"%s\", \"packets\": %llu, \"bytes\": %llu, \"dst_ports\": %zu, \"syn_only\": %llu}",
                       ipbuf,
                       (unsigned long long)copy[i].packets,
                       (unsigned long long)copy[i].bytes,
                       copy[i].dst_port_count,
                       (unsigned long long)copy[i].syn_only);
                shown++;
            }
            free(copy);
        }
    }
    printf("],\n");

    printf("  \"top_flows\": [");
    if (s->flow_count > 0) {
        FlowEntry *fcopy = (FlowEntry *)malloc(s->flow_count * sizeof(FlowEntry));
        if (fcopy) {
            memcpy(fcopy, s->flows, s->flow_count * sizeof(FlowEntry));
            qsort(fcopy, s->flow_count, sizeof(FlowEntry), cmp_flow_desc);
            size_t show = s->flow_count < 10 ? s->flow_count : 10;
            for (size_t i = 0; i < show; i++) {
                if (i > 0) printf(", ");
                printf("{\"proto\": \"%s\", \"src\": \"%s\", \"sport\": %u, \"dst\": \"%s\", \"dport\": %u, \"packets\": %llu, \"bytes\": %llu}",
                       proto_name(fcopy[i].proto),
                       fcopy[i].src, fcopy[i].sport,
                       fcopy[i].dst, fcopy[i].dport,
                       (unsigned long long)fcopy[i].packets,
                       (unsigned long long)fcopy[i].bytes);
            }
            free(fcopy);
        }
    }
    printf("],\n");

    printf("  \"dns_queries\": [");
    for (size_t i = 0; i < s->dns_count; i++) {
        if (i > 0) printf(", ");
        printf("{\"type\": \"%s\", \"count\": %llu, \"high_entropy\": %s, \"name\": ",
               dns_qtype_name(s->dns[i].qtype),
               (unsigned long long)s->dns[i].count,
               s->dns[i].suspicious_entropy ? "true" : "false");
        json_print_escaped(s->dns[i].name);
        printf("}");
    }
    printf("],\n");

    printf("  \"tls_sni\": [");
    for (size_t i = 0; i < s->sni_count; i++) {
        if (i > 0) printf(", ");
        printf("{\"count\": %llu, \"name\": ", (unsigned long long)s->sni[i].count);
        json_print_escaped(s->sni[i].name);
        printf("}");
    }
    printf("],\n");

    printf("  \"hints\": [");
    int first = 1;
    for (size_t i = 0; i < s->host_count; i++) {
        char ipbuf[46];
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
    for (size_t i = 0; i < s->dns_count; i++) {
        if (s->dns[i].suspicious_entropy) {
            if (!first) printf(", ");
            first = 0;
            printf("{\"kind\": \"dns_high_entropy\", \"name\": ");
            json_print_escaped(s->dns[i].name);
            printf("}");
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

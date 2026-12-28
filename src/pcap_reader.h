#ifndef PCAP_READER_H
#define PCAP_READER_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define PCAP_MAX_PACKET_LEN 262144u

#define DLT_EN10MB 1u
#define DLT_RAW 101u
#define DLT_LINUX_SLL 113u

typedef struct {
    FILE *fp;
    bool swap_endian;
    bool is_nanosec;
    uint32_t snaplen;
    uint32_t linktype;
} PcapReader;

typedef struct {
    uint64_t ts_sec;
    uint64_t ts_nsec;
    uint32_t incl_len;
    uint32_t orig_len;
    uint8_t *data;
} PcapPacket;

int pcap_open(PcapReader *r, const char *path);
/* returns 1 on packet read, 0 on clean EOF, -1 on error */
int pcap_next(PcapReader *r, PcapPacket *pkt);
void pcap_close(PcapReader *r);

#endif

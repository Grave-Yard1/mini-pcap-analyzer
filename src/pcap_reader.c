#include "pcap_reader.h"

#include <stdlib.h>

#define PCAP_MAGIC_LE_US 0xa1b2c3d4u
#define PCAP_MAGIC_BE_US 0xd4c3b2a1u
#define PCAP_MAGIC_LE_NS 0xa1b23c4du
#define PCAP_MAGIC_BE_NS 0x4d3cb2a1u

static uint16_t bswap16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) |
           ((v & 0xff000000u) >> 24);
}

static uint16_t read_u16(const uint8_t *p, bool swap) {
    uint16_t v = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
    return swap ? bswap16(v) : v;
}

static uint32_t read_u32(const uint8_t *p, bool swap) {
    uint32_t v = (uint32_t)p[0] |
                 ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) |
                 ((uint32_t)p[3] << 24);
    return swap ? bswap32(v) : v;
}

int pcap_open(PcapReader *r, const char *path) {
    if (!r || !path) {
        return -1;
    }
    r->fp = fopen(path, "rb");
    if (!r->fp) {
        return -1;
    }

    uint8_t hdr[24];
    if (fread(hdr, 1, sizeof(hdr), r->fp) != sizeof(hdr)) {
        fclose(r->fp);
        r->fp = NULL;
        return -1;
    }

    uint32_t magic_le = read_u32(hdr, false);
    if (magic_le == PCAP_MAGIC_LE_US) {
        r->swap_endian = false;
        r->is_nanosec = false;
    } else if (magic_le == PCAP_MAGIC_BE_US) {
        r->swap_endian = true;
        r->is_nanosec = false;
    } else if (magic_le == PCAP_MAGIC_LE_NS) {
        r->swap_endian = false;
        r->is_nanosec = true;
    } else if (magic_le == PCAP_MAGIC_BE_NS) {
        r->swap_endian = true;
        r->is_nanosec = true;
    } else {
        fclose(r->fp);
        r->fp = NULL;
        return -1;
    }

    /* major/minor version sanity check */
    uint16_t major = read_u16(hdr + 4, r->swap_endian);
    if (major != 2) {
        fclose(r->fp);
        r->fp = NULL;
        return -1;
    }

    r->snaplen = read_u32(hdr + 16, r->swap_endian);
    r->linktype = read_u32(hdr + 20, r->swap_endian);
    return 0;
}

int pcap_next(PcapReader *r, PcapPacket *pkt) {
    if (!r || !r->fp || !pkt) {
        return -1;
    }

    uint8_t rhdr[16];
    size_t got = fread(rhdr, 1, sizeof(rhdr), r->fp);
    if (got == 0) {
        return feof(r->fp) ? 0 : -1;
    }
    if (got != sizeof(rhdr)) {
        return -1;
    }

    uint32_t ts_sec = read_u32(rhdr, r->swap_endian);
    uint32_t ts_sub = read_u32(rhdr + 4, r->swap_endian);
    uint32_t incl_len = read_u32(rhdr + 8, r->swap_endian);
    uint32_t orig_len = read_u32(rhdr + 12, r->swap_endian);

    if (incl_len > PCAP_MAX_PACKET_LEN) {
        return -1;
    }

    uint8_t *buf = NULL;
    if (incl_len > 0) {
        buf = (uint8_t *)malloc(incl_len);
        if (!buf) {
            return -1;
        }
        if (fread(buf, 1, incl_len, r->fp) != incl_len) {
            free(buf);
            return -1;
        }
    }

    pkt->ts_sec = ts_sec;
    pkt->ts_nsec = r->is_nanosec ? ts_sub : ((uint64_t)ts_sub * 1000u);
    pkt->incl_len = incl_len;
    pkt->orig_len = orig_len;
    pkt->data = buf;
    return 1;
}

void pcap_close(PcapReader *r) {
    if (r && r->fp) {
        fclose(r->fp);
        r->fp = NULL;
    }
}

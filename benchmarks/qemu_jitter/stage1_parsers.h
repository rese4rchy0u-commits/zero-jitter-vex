/* Shared Stage-1 Short-Lived Branch-Heavy Protocol Parsers for Phase 2 (QEMU M3)
 * and Phase 4 (Physical STM32U585 Cortex-M33).
 *
 * Workload 2: Real MbedTLS v3.5.2 ASN.1/X.509 DER TLV parser (third_party/mbedtls/library/asn1parse.c)
 * Workload 3: lwIP-modeled RFC 1035 DNS wire-format label + compression-pointer parser
 *
 * Both parsers operate on untrusted 64-byte wire inputs that must be marshaled into the
 * MPU sandbox arena before unprivileged execution, exposing real unamortized trampoline +
 * marshaling costs on short-lived (~1,000-2,500 cycle) branch-heavy parsers.
 */

#ifndef ZERO_JITTER_VEX_STAGE1_PARSERS_H
#define ZERO_JITTER_VEX_STAGE1_PARSERS_H

#include <stddef.h>
#include <stdint.h>
#include "mbedtls/asn1.h"

typedef struct {
    uint32_t version;
    uint32_t serial;
    uint32_t ca_and_pathlen;
    uint32_t summary_hash;
} asn1_parse_result_t;

typedef struct {
    uint32_t txid_and_counts;
    uint32_t ipv4_addr;
    uint32_t ttl_min;
    uint32_t name_hash;
} dns_parse_result_t;

/* Valid 64-byte X.509-style ASN.1 DER structure:
 *   SEQUENCE (62B):
 *     [0] EXPLICIT INTEGER 2 (X.509 v3)
 *     INTEGER 0x12345678 (serial)
 *     AlgorithmIdentifier SEQUENCE { OID 1.2.840.10045.4.3, NULL }
 *     BasicConstraints SEQUENCE { BOOLEAN TRUE, INTEGER 1 }
 *     Subject RDN SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String "ecu-v2x01" } } }
 *     KeyUsage BIT STRING (0 unused bits, 5 payload bytes)
 */
static const uint8_t g_ref_asn1_der_64b[64] = {
    0x30u, 0x3Eu,                                           /* SEQUENCE (62B) */
    0xA0u, 0x03u, 0x02u, 0x01u, 0x02u,                      /* [0] EXPLICIT INTEGER 2 */
    0x02u, 0x04u, 0x12u, 0x34u, 0x56u, 0x78u,               /* INTEGER serial */
    0x30u, 0x0Bu,                                           /* AlgId SEQUENCE (11B) */
      0x06u, 0x07u, 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, /* OID */
      0x05u, 0x00u,                                         /* NULL */
    0x30u, 0x06u,                                           /* BasicConstraints SEQUENCE (6B) */
      0x01u, 0x01u, 0xFFu,                                  /* BOOLEAN TRUE */
      0x02u, 0x01u, 0x01u,                                  /* INTEGER pathLen=1 */
    0x30u, 0x14u,                                           /* Subject SEQUENCE (20B) */
      0x31u, 0x12u,                                         /* RDN SET (18B) */
        0x30u, 0x10u,                                       /* Attr SEQUENCE (16B) */
          0x06u, 0x03u, 0x55u, 0x04u, 0x03u,                /* OID commonName */
          0x0Cu, 0x09u,                                     /* UTF8String "ecu-v2x01" */
            'e', 'c', 'u', '-', 'v', '2', 'x', '0', '1',
    0x03u, 0x06u, 0x00u, 0xA5u, 0x5Au, 0xC3u, 0x3Cu, 0x81u  /* BIT STRING (0 unused + 5B) */
};

/* Valid 64-byte RFC 1035 DNS wire-format response packet:
 *   Header (12B): ID=0x1A2B, Flags=0x8180 (QR=1,RD=1,RA=1,RCODE=0), QD=1, AN=2
 *   Question (17B, off 12..28): "api.v2x.car" QTYPE=A QCLASS=IN
 *   Answer 1 (19B, off 29..47): ptr(12) CNAME TTL=300 -> "edge." + ptr(16) ("v2x.car")
 *   Answer 2 (16B, off 48..63): ptr(41) ("edge.v2x.car" via 2-hop chase) A TTL=60 -> 10.42.0.7
 */
static const uint8_t g_ref_dns_wire_64b[64] = {
    /* Header [0..11] */
    0x1Au, 0x2Bu, 0x81u, 0x80u, 0x00u, 0x01u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u,
    /* Question [12..28] */
    0x03u, 'a', 'p', 'i',
    0x03u, 'v', '2', 'x',
    0x03u, 'c', 'a', 'r',
    0x00u,
    0x00u, 0x01u, 0x00u, 0x01u,
    /* Answer 1: CNAME [29..47] */
    0xC0u, 0x0Cu,
    0x00u, 0x05u, 0x00u, 0x01u,
    0x00u, 0x00u, 0x01u, 0x2Cu,
    0x00u, 0x07u,
    0x04u, 'e', 'd', 'g', 'e', 0xC0u, 0x10u,
    /* Answer 2: A [48..63] */
    0xC0u, 0x29u,
    0x00u, 0x01u, 0x00u, 0x01u,
    0x00u, 0x00u, 0x00u, 0x3Cu,
    0x00u, 0x04u,
    10u, 42u, 0u, 7u
};

static inline uint32_t fnv1a_update(uint32_t h, const uint8_t *buf, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint32_t)buf[i];
        h *= 16777619u;
    }
    return h;
}

/* Workload 2 Kernel: Real MbedTLS v3.5.2 ASN.1 DER TLV parser */
__attribute__((noinline))
static uint32_t kernel_mbedtls_asn1_parse(void *in_buf, uint32_t len, void *out_buf) {
    unsigned char *p = (unsigned char *)in_buf;
    const unsigned char *end = p + len;
    asn1_parse_result_t *res = (asn1_parse_result_t *)out_buf;
    size_t tlv_len = 0u;
    int version = 0;
    int serial = 0;
    int is_ca = 0;
    int pathlen = 0;
    uint32_t hash = 2166136261u;

    /* 1. Outer SEQUENCE */
    if (mbedtls_asn1_get_tag(&p, end, &tlv_len,
                             MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
        return 1u;
    }
    if (p + tlv_len != end) {
        return 2u;
    }

    /* 2. [0] EXPLICIT version INTEGER */
    if (mbedtls_asn1_get_tag(&p, end, &tlv_len,
                             MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0) != 0) {
        return 3u;
    }
    const unsigned char *ver_end = p + tlv_len;
    if (mbedtls_asn1_get_int(&p, ver_end, &version) != 0 || p != ver_end) {
        return 4u;
    }

    /* 3. Serial INTEGER */
    if (mbedtls_asn1_get_int(&p, end, &serial) != 0) {
        return 5u;
    }

    /* 4. AlgorithmIdentifier SEQUENCE { OID, NULL } */
    mbedtls_asn1_buf alg_oid;
    if (mbedtls_asn1_get_alg_null(&p, end, &alg_oid) != 0) {
        return 6u;
    }
    hash = fnv1a_update(hash, alg_oid.p, alg_oid.len);

    /* 5. BasicConstraints SEQUENCE { BOOLEAN, INTEGER } */
    if (mbedtls_asn1_get_tag(&p, end, &tlv_len,
                             MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
        return 7u;
    }
    const unsigned char *bc_end = p + tlv_len;
    if (mbedtls_asn1_get_bool(&p, bc_end, &is_ca) != 0) {
        return 8u;
    }
    if (mbedtls_asn1_get_int(&p, bc_end, &pathlen) != 0 || p != bc_end) {
        return 9u;
    }

    /* 6. Subject RDN SEQUENCE { SET { SEQUENCE { OID, UTF8String } } } */
    if (mbedtls_asn1_get_tag(&p, end, &tlv_len,
                             MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
        return 10u;
    }
    const unsigned char *subj_end = p + tlv_len;
    while (p < subj_end) {
        size_t set_len = 0u, attr_len = 0u, oid_len = 0u, val_len = 0u;
        if (mbedtls_asn1_get_tag(&p, subj_end, &set_len,
                                 MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) != 0) {
            return 11u;
        }
        const unsigned char *set_end = p + set_len;
        if (mbedtls_asn1_get_tag(&p, set_end, &attr_len,
                                 MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
            return 12u;
        }
        const unsigned char *attr_end = p + attr_len;
        if (mbedtls_asn1_get_tag(&p, attr_end, &oid_len, MBEDTLS_ASN1_OID) != 0) {
            return 13u;
        }
        hash = fnv1a_update(hash, p, oid_len);
        p += oid_len;
        if (mbedtls_asn1_get_tag(&p, attr_end, &val_len, MBEDTLS_ASN1_UTF8_STRING) != 0) {
            return 14u;
        }
        /* Printable ASCII validation over CN characters */
        for (size_t i = 0u; i < val_len; i++) {
            uint8_t ch = p[i];
            if (ch < 0x20u || ch > 0x7Eu) {
                return 15u;
            }
        }
        hash = fnv1a_update(hash, p, val_len);
        p += val_len;
        if (p != attr_end || p != set_end) {
            return 16u;
        }
    }

    /* 7. KeyUsage BIT STRING (null unused bits) */
    size_t bs_len = 0u;
    if (mbedtls_asn1_get_bitstring_null(&p, end, &bs_len) != 0) {
        return 17u;
    }
    hash = fnv1a_update(hash, p, bs_len);
    p += bs_len;
    if (p != end) {
        return 18u;
    }

    res->version = (uint32_t)version;
    res->serial = (uint32_t)serial;
    res->ca_and_pathlen = (((uint32_t)is_ca & 0xFFFFu) << 16) | ((uint32_t)pathlen & 0xFFFFu);
    res->summary_hash = hash;
    return 0u;
}

/* Helper for Workload 3: RFC 1035 / lwIP-style DNS wire-format compressed name decoder */
static int dns_decode_wire_name(const uint8_t *pkt,
                                uint32_t pkt_len,
                                uint32_t start_off,
                                uint32_t *next_off_out,
                                uint32_t *hash_io) {
    uint32_t cur = start_off;
    uint32_t hops = 0u;
    uint32_t total_chars = 0u;
    uint32_t jumped = 0u;
    uint32_t h = *hash_io;

    while (cur < pkt_len) {
        uint8_t lab = pkt[cur];
        if (lab == 0u) {
            if (!jumped) {
                *next_off_out = cur + 1u;
            }
            *hash_io = h;
            return 0;
        }
        if ((lab & 0xC0u) == 0xC0u) {
            /* RFC 1035 compression pointer (2 bytes) */
            if (cur + 1u >= pkt_len) {
                return -1;
            }
            uint32_t ptr = (((uint32_t)(lab & 0x3Fu)) << 8) | (uint32_t)pkt[cur + 1u];
            if (ptr >= pkt_len || ptr >= cur) {
                /* Reject forward/out-of-bounds pointer cycles (lwIP hardening) */
                return -2;
            }
            if (++hops > 8u) {
                return -3;
            }
            if (!jumped) {
                *next_off_out = cur + 2u;
                jumped = 1u;
            }
            cur = ptr;
            continue;
        }
        if ((lab & 0xC0u) != 0u || lab > 63u) {
            return -4;
        }
        if (cur + 1u + (uint32_t)lab > pkt_len) {
            return -5;
        }
        total_chars += (uint32_t)lab + 1u;
        if (total_chars > 255u) {
            return -6;
        }
        cur++;
        for (uint32_t i = 0u; i < (uint32_t)lab; i++) {
            uint8_t ch = pkt[cur + i];
            int ok = ((ch >= 'a' && ch <= 'z') ||
                      (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') ||
                      ch == '-' || ch == '_');
            if (!ok) {
                return -7;
            }
            h ^= (uint32_t)ch;
            h *= 16777619u;
        }
        h ^= (uint32_t)'.';
        h *= 16777619u;
        cur += (uint32_t)lab;
    }
    return -8;
}

static inline uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

/* Workload 3 Kernel: lwIP-modeled RFC 1035 DNS wire-format packet parser */
__attribute__((noinline))
static uint32_t kernel_dns_wire_parse(void *in_buf, uint32_t len, void *out_buf) {
    const uint8_t *pkt = (const uint8_t *)in_buf;
    dns_parse_result_t *res = (dns_parse_result_t *)out_buf;

    if (len < 12u) {
        return 1u;
    }

    uint16_t txid = read_be16(pkt + 0u);
    uint16_t flags = read_be16(pkt + 2u);
    uint16_t qdcount = read_be16(pkt + 4u);
    uint16_t ancount = read_be16(pkt + 6u);

    /* Require standard response (QR=1) and NOERROR (RCODE=0) */
    if ((flags & 0x800Fu) != 0x8000u || qdcount == 0u || qdcount > 4u || ancount == 0u || ancount > 8u) {
        return 2u;
    }

    uint32_t off = 12u;
    uint32_t hash = 2166136261u;

    /* Parse Question section */
    for (uint16_t q = 0u; q < qdcount; q++) {
        uint32_t next_off = 0u;
        if (dns_decode_wire_name(pkt, len, off, &next_off, &hash) != 0) {
            return 3u;
        }
        if (next_off + 4u > len) {
            return 4u;
        }
        uint16_t qtype = read_be16(pkt + next_off);
        uint16_t qclass = read_be16(pkt + next_off + 2u);
        if (qtype != 1u || qclass != 1u) {
            return 5u;
        }
        off = next_off + 4u;
    }

    /* Parse Answer RRs (CNAME pointer chasing + A record IPv4 extraction) */
    uint32_t ipv4 = 0u;
    uint32_t ttl_min = 0xFFFFFFFFu;
    for (uint16_t a = 0u; a < ancount; a++) {
        uint32_t next_off = 0u;
        if (dns_decode_wire_name(pkt, len, off, &next_off, &hash) != 0) {
            return 6u;
        }
        if (next_off + 10u > len) {
            return 7u;
        }
        uint16_t rr_type = read_be16(pkt + next_off);
        uint16_t rr_class = read_be16(pkt + next_off + 2u);
        uint32_t rr_ttl = read_be32(pkt + next_off + 4u);
        uint16_t rdlen = read_be16(pkt + next_off + 8u);
        uint32_t rdata_off = next_off + 10u;

        if (rr_class != 1u || rdata_off + (uint32_t)rdlen > len) {
            return 8u;
        }
        if (rr_ttl < ttl_min) {
            ttl_min = rr_ttl;
        }

        if (rr_type == 5u) {
            /* CNAME: decode compressed canonical target name */
            uint32_t cname_end = 0u;
            if (dns_decode_wire_name(pkt, len, rdata_off, &cname_end, &hash) != 0) {
                return 9u;
            }
            if (cname_end != rdata_off + (uint32_t)rdlen) {
                return 10u;
            }
        } else if (rr_type == 1u) {
            /* A record: 4-byte IPv4 */
            if (rdlen != 4u) {
                return 11u;
            }
            ipv4 = read_be32(pkt + rdata_off);
        }
        off = rdata_off + (uint32_t)rdlen;
    }

    if (off != len || ipv4 == 0u) {
        return 12u;
    }

    res->txid_and_counts = ((uint32_t)txid << 16) | ((uint32_t)qdcount << 8) | (uint32_t)ancount;
    res->ipv4_addr = ipv4;
    res->ttl_min = ttl_min;
    res->name_hash = hash;
    return 0u;
}

#endif /* ZERO_JITTER_VEX_STAGE1_PARSERS_H */

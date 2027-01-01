/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Contributor
 */

#ifndef _RTE_ERSPAN_H_
#define _RTE_ERSPAN_H_

/**
 * @file
 *
 * ERSPAN (Encapsulated Remote Switch Port Analyzer) protocol definitions.
 *
 * ERSPAN carries mirrored frames over a GRE tunnel. This file defines the
 * 8-octet feature header of ERSPAN Type II, which follows the GRE header
 * and precedes the mirrored frame (draft-foschiano-erspan-03, section
 * 4.2). Fields wider than an octet that are not octet-aligned are split
 * into per-octet members, as the MPLS label is in rte_mpls.h.
 */

#include <stdint.h>
#include <stdbool.h>

#include <rte_byteorder.h>
#include <rte_common.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ERSPAN Constants
 */

/** GRE protocol type of an ERSPAN Type II header. */
#define RTE_ERSPAN_GRE_PROTO_TYPE_II  0x88BE

/** GRE protocol type of an ERSPAN Type III header. */
#define RTE_ERSPAN_GRE_PROTO_TYPE_III 0x22EB

/** Value of the Ver field in a Type II header. */
#define RTE_ERSPAN_VERSION_II 0x1

/*
 * En field: the trunk encapsulation type of the mirrored frame on the
 * ERSPAN source port.
 */

/** The mirrored frame had no VLAN tag. */
#define RTE_ERSPAN_EN_NO_VLAN_TAG 0x0
/** The mirrored frame was ISL encapsulated. */
#define RTE_ERSPAN_EN_ISL 0x1
/** The mirrored frame was 802.1Q encapsulated. */
#define RTE_ERSPAN_EN_8021Q 0x2
/** The VLAN tag is preserved in the mirrored frame. */
#define RTE_ERSPAN_EN_TAG_PRESERVED 0x3

/*
 * ERSPAN Structures
 */

/**
 * ERSPAN Type II header (8 bytes).
 *
 * The Ver field is 0x1. The 12-bit VLAN, 10-bit session ID and 20-bit
 * index are not octet-aligned and so are split into per-octet members;
 * their value is the most significant part shifted left by the width of
 * the part that follows it, or-ed with that part:
 *
 *   vlan       = (vlan_msb << 8) | vlan_lsb
 *   session_id = (session_id_msb << 8) | session_id_lsb
 *   index      = (index_msb << 16) | (index_lsb[0] << 8) | index_lsb[1]
 */
struct __rte_packed_begin rte_erspan_hdr {
	__extension__
	union {
		uint8_t ver_vlan; /**< Ver and the VLAN's most significant bits. */
		struct {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
			uint8_t vlan_msb:4; /**< VLAN's four most significant bits. */
			uint8_t ver:4; /**< ERSPAN encapsulation version. */
#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN
			uint8_t ver:4; /**< ERSPAN encapsulation version. */
			uint8_t vlan_msb:4; /**< VLAN's four most significant bits. */
#endif
		};
	};
	uint8_t vlan_lsb; /**< VLAN's eight least significant bits. */
	__extension__
	union {
		uint8_t cos_en_t_session_id; /**< COS, En, T and the session ID. */
		struct {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
			uint8_t session_id_msb:2; /**< Session ID's two most significant bits. */
			uint8_t t:1; /**< The mirrored frame was truncated. */
			uint8_t en:2; /**< Trunk encapsulation type of the mirrored frame. */
			uint8_t cos:3; /**< Class of service of the mirrored frame. */
#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN
			uint8_t cos:3; /**< Class of service of the mirrored frame. */
			uint8_t en:2; /**< Trunk encapsulation type of the mirrored frame. */
			uint8_t t:1; /**< The mirrored frame was truncated. */
			uint8_t session_id_msb:2; /**< Session ID's two most significant bits. */
#endif
		};
	};
	uint8_t session_id_lsb; /**< Session ID's eight least significant bits. */
	uint8_t reserved_msb; /**< Reserved: zero. */
	__extension__
	union {
		uint8_t reserved_index; /**< Reserved and the index's most significant bits. */
		struct {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
			uint8_t index_msb:4; /**< Index's four most significant bits. */
			uint8_t reserved_lsb:4; /**< Reserved: zero. */
#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN
			uint8_t reserved_lsb:4; /**< Reserved: zero. */
			uint8_t index_msb:4; /**< Index's four most significant bits. */
#endif
		};
	};
	uint8_t index_lsb[2]; /**< Index's sixteen least significant bits. */
} __rte_packed_end;

#ifdef __cplusplus
}
#endif

#endif /* _RTE_ERSPAN_H_ */

/* SPDX-License-Identifier: BSD-3-Clause
 * Static layout assertions for rte_erspan.h, valid on either byte order.
 * Included by checks.c and compiled freestanding for a big-endian target
 * by the kit's Nix gate. Bit-field members have no address of their own,
 * so the octet they share is asserted instead.
 */
#ifndef RTE_ERSPAN_KIT_LAYOUT_ASSERTS_H_
#define RTE_ERSPAN_KIT_LAYOUT_ASSERTS_H_

#include <stddef.h>
#include <stdint.h>

#include <rte_byteorder.h>
#include <rte_common.h>

#include "rte_erspan.h"

/* Octet 0: Ver [0:0] 4 bits, VLAN [0:4] 4 bits (most significant). */
_Static_assert(offsetof(struct rte_erspan_hdr, ver_vlan) == 0, "ver_vlan offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->ver_vlan) == 1, "ver_vlan size");

/* Octet 1: VLAN [1:0] 8 bits (least significant). */
_Static_assert(offsetof(struct rte_erspan_hdr, vlan_lsb) == 1, "vlan_lsb offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->vlan_lsb) == 1, "vlan_lsb size");

/* Octet 2: COS [2:0] 3, En [2:3] 2, T [2:5] 1, Session ID [2:6] 2 bits. */
_Static_assert(offsetof(struct rte_erspan_hdr, cos_en_t_session_id) == 2,
	       "cos_en_t_session_id offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->cos_en_t_session_id) == 1,
	       "cos_en_t_session_id size");

/* Octet 3: Session ID [3:0] 8 bits (least significant). */
_Static_assert(offsetof(struct rte_erspan_hdr, session_id_lsb) == 3, "session_id_lsb offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->session_id_lsb) == 1,
	       "session_id_lsb size");

/* Octet 4: Reserved [4:0] 8 bits. */
_Static_assert(offsetof(struct rte_erspan_hdr, reserved_msb) == 4, "reserved_msb offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->reserved_msb) == 1, "reserved_msb size");

/* Octet 5: Reserved [5:0] 4 bits, Index [5:4] 4 bits (most significant). */
_Static_assert(offsetof(struct rte_erspan_hdr, reserved_index) == 5, "reserved_index offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->reserved_index) == 1,
	       "reserved_index size");

/* Octets 6-7: Index [6:0] 16 bits (least significant). */
_Static_assert(offsetof(struct rte_erspan_hdr, index_lsb) == 6, "index_lsb offset");
_Static_assert(sizeof(((struct rte_erspan_hdr *)0)->index_lsb) == 2, "index_lsb size");

/* The header is 8 octets. */
_Static_assert(sizeof(struct rte_erspan_hdr) == 8, "rte_erspan_hdr size");

#endif /* RTE_ERSPAN_KIT_LAYOUT_ASSERTS_H_ */

/* SPDX-License-Identifier: BSD-3-Clause
 * Layout checks for rte_erspan.h.
 *
 * Sources: the field table of draft-foschiano-erspan-03 section 4.2 gives
 * every field's octet:bit position and width relative to the start of the
 * ERSPAN header.
 *
 * - layout_asserts.h pins each member's offset and the header's total
 *   size with static assertions. They hold on either byte order, and the
 *   kit's Nix gate compiles them for a big-endian target too.
 * - The runtime checks below decode a header whose bytes were placed by
 *   hand from that table, so each bit-field's position is verified on the
 *   host byte order (little-endian on the CI runners).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_common.h>

#include "rte_erspan.h"

#include "layout_asserts.h"

#define CHECK(cond)                                    \
	do {                                           \
		if (!(cond))                           \
			return __LINE__;               \
	} while (0)

/* Decoding: bytes on the wire -> field values. */
static int check_decode(void)
{
	/*
	 * Wire bytes, with each field's value from the spec's field table:
	 *
	 *   octet 0-1:  Ver = 0x1, VLAN = 0xABC           -> 0x1A 0xBC
	 *   octet 2-3:  COS = 0x5, En = 0x2, T = 0x1,
	 *               Session ID = 0x155               -> 0xB5 0x55
	 *   octet 4-7:  Reserved = 0, Index = 0x12345    -> 0x00 0x01 0x23 0x45
	 */
	static const uint8_t wire[8] = { 0x1A, 0xBC, 0xB5, 0x55, 0x00, 0x01, 0x23, 0x45 };
	struct rte_erspan_hdr hdr;

	memcpy(&hdr, wire, sizeof(hdr));

	CHECK(hdr.ver == RTE_ERSPAN_VERSION_II);
	CHECK(((hdr.vlan_msb << 8) | hdr.vlan_lsb) == 0xABC);
	CHECK(hdr.cos == 0x5);
	CHECK(hdr.en == RTE_ERSPAN_EN_8021Q);
	CHECK(hdr.t == 0x1);
	CHECK(((hdr.session_id_msb << 8) | hdr.session_id_lsb) == 0x155);
	CHECK(hdr.reserved_msb == 0 && hdr.reserved_lsb == 0);
	CHECK(((hdr.index_msb << 16) | (hdr.index_lsb[0] << 8) | hdr.index_lsb[1]) == 0x12345);

	/* The whole-octet members see the wire bytes unchanged. */
	CHECK(hdr.ver_vlan == 0x1A);
	CHECK(hdr.cos_en_t_session_id == 0xB5);
	CHECK(hdr.reserved_index == 0x01);
	return 0;
}

/* Encoding: field values -> bytes on the wire. */
static int check_encode(void)
{
	struct rte_erspan_hdr hdr;
	uint8_t bytes[8];

	memset(&hdr, 0, sizeof(hdr));
	hdr.ver = RTE_ERSPAN_VERSION_II;
	hdr.vlan_msb = 0xA;
	hdr.vlan_lsb = 0xBC;
	hdr.cos = 0x5;
	hdr.en = RTE_ERSPAN_EN_8021Q;
	hdr.t = 0x1;
	hdr.session_id_msb = 0x1;
	hdr.session_id_lsb = 0x55;
	hdr.index_msb = 0x1;
	hdr.index_lsb[0] = 0x23;
	hdr.index_lsb[1] = 0x45;
	memcpy(bytes, &hdr, sizeof(bytes));

	CHECK(bytes[0] == 0x1A && bytes[1] == 0xBC);
	CHECK(bytes[2] == 0xB5 && bytes[3] == 0x55);
	CHECK(bytes[4] == 0x00 && bytes[5] == 0x01);
	CHECK(bytes[6] == 0x23 && bytes[7] == 0x45);
	return 0;
}

int main(void)
{
	int line = check_decode();

	if (line == 0)
		line = check_encode();
	if (line != 0)
		printf("rte_erspan.h layout check failed at line %d\n", line);
	return line != 0;
}

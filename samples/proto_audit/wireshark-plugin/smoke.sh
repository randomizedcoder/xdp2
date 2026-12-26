#!/usr/bin/env bash
# smoke.sh — end-to-end smoke test for the proto-audit Wireshark Lua plugin
# pack, with NO proto-audit harness involved (no PROTO_AUDIT_* environment
# variables, no Rust code — stock tshark plus the pack alone).
#
# For every one of the 75 gap protocols (17 families):
#   1. dissect its sample capture through the pack loader
#      (-X lua_script:<pack>/init.lua) and assert the family layer and at
#      least one of its fields appear in the PDML;
#   2. dissect the same capture through the per-file path (one
#      -X lua_script: per family file, the way the proto-audit harness
#      loads them) and assert the same;
#   3. assert the per-capture field counts of both invocation paths are
#      identical (same Lua, different invocation — they must match).
#
# Usage:
#   ./smoke.sh [TSHARK_BIN] [TEMPLATES_DIR]
#     TSHARK_BIN     tshark binary (default: tshark)
#     TEMPLATES_DIR  proto-audit pcap_templates/ directory, where the
#                    committed family captures live (default: the
#                    directory next to this pack)
#
# Exit status: 0 if every capture passes all three checks, 1 otherwise.

set -u

TSHARK="${1:-tshark}"
PACK_DIR="$(cd "$(dirname "$0")" && pwd)"
TEMPLATES_DIR="${2:-$PACK_DIR/../pcap_templates}"

# Capture file -> family layer asserted in the PDML (one row per protocol).
# Layers are the Proto() names the family dissectors register.
FAMILY_CAPTURES=(
    # scsi_srp.lua — 10 SRP message types (T10 SRP r16a)
    srp_login_req.pcap:scsi.srp
    srp_login_rsp.pcap:scsi.srp
    srp_login_rej.pcap:scsi.srp
    srp_cmd.pcap:scsi.srp
    srp_rsp.pcap:scsi.srp
    srp_tsk_mgmt.pcap:scsi.srp
    srp_i_logout.pcap:scsi.srp
    srp_t_logout.pcap:scsi.srp
    srp_cred_req.pcap:scsi.srp
    srp_cred_rsp.pcap:scsi.srp
    # sas_ssp.lua — 5 SSP frames (T10 SAS-3) + SAS identify
    ssp_frame_hdr.pcap:ssp.frame_hdr
    ssp_command_iu.pcap:ssp.command_iu
    ssp_response_iu.pcap:ssp.response_iu
    ssp_xfer_rdy.pcap:ssp.xfer_rdy_iu
    ssp_tmf_iu.pcap:ssp.tmf_iu
    sas_identify.pcap:sas.identify
    # ata_fis.lua — ATA FIS types (T13 Serial ATA)
    ata_h2d_fis.pcap:ata.h2d_fis
    ata_d2h_fis.pcap:ata.d2h_fis
    # falcon.lua — 10 Falcon messages (OCP-NET Falcon Rev 0.9, UDP 7777;
    # packet_type 1 = the reserved base header)
    falcon_base_ack.pcap:falcon.base_ack
    falcon_base_hdr.pcap:falcon.base_hdr
    falcon_ext_ack.pcap:falcon.ext_ack
    falcon_nack.pcap:falcon.nack
    falcon_pull_data.pcap:falcon.pull_data
    falcon_pull_request.pcap:falcon.pull_request
    falcon_push_data.pcap:falcon.push_data
    falcon_resync.pcap:falcon.resync
    # the two Falcon switch-header captures ship inside the pack
    # (synthesized; not part of the committed template set)
    @falcon_version_ov.pcap:falcon.version
    @falcon_packet_type_ov.pcap:falcon.packet_type
    # uet.lua — the UET cluster (36 protocols, UET spec Tables 3-8..3-13,
    # 3-31..3-42): UET over UDP 4793 ([entropy][prologue][packet]), SUE
    # UDP 3333, SUNH EtherType 0x885B
    uet_entropy.pcap:uet.entropy
    uet_pds_prologue.pcap:uet.pds_prologue
    uet_pds_rud_rod_request.pcap:uet.rud_rod_request
    uet_pds_rud_rod_request_cc.pcap:uet.rud_rod_request_cc
    uet_pds_ack.pcap:uet.ack
    uet_pds_ack_cc_ov.pcap:uet.ack_cc
    uet_pds_ack_cc_nscc.pcap:uet.ack_cc_nscc
    uet_pds_ack_cc_credit.pcap:uet.ack_cc_credit
    uet_pds_ack_ccx.pcap:uet.ack_ccx
    uet_pds_nack.pcap:uet.nack
    uet_pds_nack_ccx.pcap:uet.nack_ccx
    uet_pds_control_packet.pcap:uet.control_packet
    uet_pds_rudi_request_response.pcap:uet.rudi_req_resp
    uet_pds_uud_request.pcap:uet.uud_req
    uet_ses_base_header.pcap:ueses.base
    uet_ses_common_header.pcap:ueses.common
    uet_ses_common_response.pcap:ueses.common_response
    uet_ses_request_small.pcap:ueses.request_small
    uet_ses_request_medium.pcap:ueses.request_medium
    uet_ses_request_standard.pcap:ueses.request_standard
    uet_ses_std_som_ov.pcap:ueses.std_som_ov
    uet_ses_defer_send.pcap:ueses.defer_send
    uet_ses_ready_to_restart.pcap:ueses.ready_to_restart
    uet_ses_rendezvous_send.pcap:ueses.rendezvous_send
    uet_ses_rendezvous_ext.pcap:ueses.rendezvous_ext
    uet_ses_atomic_op_ov.pcap:ueses.atomic_op_ov
    uet_ses_atomic_op_ext.pcap:ueses.atomic_op_ext
    uet_ses_atomic_cmpswap_ext.pcap:ueses.atomic_cmpswap_ext
    uet_ses_nodata_response.pcap:ueses.nodata_response
    uet_ses_withdata_response.pcap:ueses.with_data_response
    uet_ses_smalldata_response.pcap:ueses.small_data_response
    sue_version_ov.pcap:sue.version_ov
    sue_opcode_ov.pcap:sue.opcode_ov
    sue_reliability_header.pcap:sue.reliability
    sunh.pcap:sunh
    # gue.lua — RFC 8926 (UDP 6080); synthesized capture ships with the pack
    @gue.pcap:gue
    # nats.lua — NATS wire protocol (TCP 4222)
    nats.pcap:nats
    # netconf.lua — RFC 6241/6242 (TCP 830)
    netconf.pcap:netconf
    # dsa_edsa.lua — Linux net/dsa/tag_dsa.c (DSA by name, EDSA ethertype)
    dsa.pcap:dsa
    edsa.pcap:edsa
    # phonet.lua — kernel include/uapi/linux/phonet.h
    phonet.pcap:phonet
    # rmon.lua — RFC 2819
    rmon.pcap:rmon
    # acme.lua — RFC 8555
    acme.pcap:acme
    # est.lua — RFC 7030
    est.pcap:est
    # ais.lua — ITU-R M.1371-5 (raw bit-packed payload)
    ais.pcap:ais
    # opc_da.lua — DCE 1.1 RPC C706 §12.5.1
    opc_da.pcap:opc-da
    # http3.lua — RFC 9114 frames in the QUIC-decrypted view (RFC 9000 §16)
    http3.pcap:http3.frames
)

pdml_field_count() {
    # count <field ...> elements belonging to the family layers
    grep -o '<field name="[^"]*"' | wc -l
}

fail=0
run_one() {
    local pcap="$1" layer="$2"
    local pdml_pack pdml_files

    pdml_pack="$("$TSHARK" -r "$pcap" \
        -X "lua_script:$PACK_DIR/init.lua" -T pdml 2>/dev/null)" || {
        echo "FAIL $pcap: tshark (pack loader) exited non-zero" >&2
        return 1
    }
    pdml_files="$("$TSHARK" -r "$pcap" $(printf -- "-X lua_script:%s " "$PACK_DIR"/dissectors/*.lua) \
        -T pdml 2>/dev/null)" || {
        echo "FAIL $pcap: tshark (per-file loader) exited non-zero" >&2
        return 1
    }

    local n_pack n_files layer_pack layer_files
    n_pack=$(printf '%s\n' "$pdml_pack" | pdml_field_count)
    n_files=$(printf '%s\n' "$pdml_files" | pdml_field_count)
    layer_pack=$(printf '%s\n' "$pdml_pack" | grep -c "proto name=\"$layer\"")
    layer_files=$(printf '%s\n' "$pdml_files" | grep -c "proto name=\"$layer\"")

    if [ "$layer_pack" -lt 1 ]; then
        echo "FAIL $pcap: family layer '$layer' missing (pack loader)" >&2
        return 1
    fi
    if [ "$layer_files" -lt 1 ]; then
        echo "FAIL $pcap: family layer '$layer' missing (per-file loader)" >&2
        return 1
    fi
    if [ "$n_pack" -eq 0 ]; then
        echo "FAIL $pcap: no fields under the family layer (pack loader)" >&2
        return 1
    fi
    if [ "$n_pack" -ne "$n_files" ]; then
        echo "FAIL $pcap: field counts differ: pack $n_pack vs per-file $n_files" >&2
        return 1
    fi
    printf '%-28s layer=%-18s fields=%s\n' "$(basename "$pcap")" "$layer" "$n_pack"
    return 0
}

total=0
passed=0
for row in "${FAMILY_CAPTURES[@]}"; do
    cap="${row%%:*}"
    layer="${row#*:}"
    pcap="$TEMPLATES_DIR/$cap"
    if [ "${cap:0:1}" = "@" ]; then
        # captures shipped inside the pack itself
        pcap="$PACK_DIR/captures/${cap#@}"
    fi
    if [ ! -f "$pcap" ]; then
        echo "FAIL ${cap#@}: capture not found ($pcap)" >&2
        fail=1
        total=$((total + 1))
        continue
    fi
    total=$((total + 1))
    if run_one "$pcap" "$layer"; then
        passed=$((passed + 1))
    else
        fail=1
    fi
done

echo
echo "smoke: $passed/$total gap-protocol captures dissected (pack + per-file, counts equal)"
exit $fail

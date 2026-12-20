# SAS / SSP / ATA FIS — curated field reference

Authoritative specs: T10 SAS-3 (Serial Attached SCSI 3) — SSP frame
formats in the SAS protocol layer chapters, and T13 Serial ATA 3.x —
Register FIS (frame information structure) layouts. Both are behind
T10's guest-access form / T13 licensing, so this file is our
BSD-licensed field summary; every offset was cross-checked
byte-for-byte against Linux `include/scsi/sas.h`, which is also the
source proto-audit's kernel extractor uses for the `SSP_*`,
`SAS_Identify`, and `ATA_*_FIS` IR definitions.

All multi-byte fields are big-endian unless noted. SAS hashed
addresses are 3 bytes (`HASHED_SAS_ADDR_SIZE`).

## SSP frame header (`struct ssp_frame_hdr`, 24 bytes)

Frame types: XFER_RDY 0x05, COMMAND 0x06, RESPONSE 0x07, TASK 0x16.

```
u8      frame_type;            /*    0, 1 */
u8      hashed_dest_addr[3];   /*    1, 3 */
u8      _r_a;                  /*    4, 1 */
u8      hashed_src_addr[3];    /*    5, 3 */
be16    _r_b;                  /*    8, 2 */
u8      flags1;                /*   10, 1  changing_data_ptr 0x80,
                                          retransmit 0x40,
                                          retry_data_frames 0x20 */
u8      flags2;                /*   11, 1  num_fill_bytes 0xC0 */
u32     _r_e;                  /*   12, 4 */
be16    tag;                   /*   16, 2 */
be16    tptt;                  /*   18, 2  target port transfer tag */
be32    data_offs;             /*   20, 4 */
```

## SSP Command IU (`struct ssp_command_iu`, 28 bytes fixed)

```
u8      lun[8];                /*    0, 8 */
u8      _r_a;                  /*    8, 1 */
u8      efb_prio_attr;         /*    9, 1  efb 0x80, prio 0x78,
                                          attr 0x07 (simple/head/ordered/ACA) */
u8      _r_b;                  /*   10, 1 */
u8      add_cdb_len_flags;     /*   11, 1  add_cdb_len 0xFC */
u8      cdb[16];               /*   12, 16 */
u8      add_cdb[];             /*   28, ... */
```

## SSP Response IU (`struct ssp_response_iu`, 24 bytes fixed)

```
u8      _r_a[10];              /*    0, 10 */
u8      datapres_flags;        /*   10, 1  datapres 0xC0
                                          (0 none, 1 response, 2 sense) */
u8      status;                /*   11, 1  SCSI status */
u32     _r_c;                  /*   12, 4 */
be32    sense_data_len;        /*   16, 4 */
be32    response_data_len;     /*   20, 4 */
u8      data[];                /*   24, ... */
```

## SSP XFER_RDY IU (`struct xfer_rdy_iu`, 12 bytes)

```
be32    requested_offset;      /*    0, 4 */
be32    write_data_len;        /*    4, 4 */
be32    _r_a;                  /*    8, 4 */
```

## SSP Task Management Function IU (`struct ssp_tmf_iu`, 28 bytes)

```
u8      lun[8];                /*    0, 8 */
u16     _r_a;                  /*    8, 2 */
u8      tmf;                   /*   10, 1  abort task 0x01, abort task set
                                          0x02, LU reset 0x04, clear task
                                          set 0x08, clear ACA 0x10, query
                                          task 0x20, query task set 0x40,
                                          query async event 0x80 */
u8      _r_b;                  /*   11, 1 */
be16    tag;                   /*   12, 2 */
u8      _r_c[14];              /*   14, 14 */
```

## SAS IDENTIFY address frame (`struct sas_identify_frame`, 32 bytes)

```
u8      frame_type_dev_type;   /*    0, 1  frame_type 0xF0 (=1 IDENTIFY),
                                          dev_type 0x0E (0 none, 1 end
                                          device, 2 edge expander, 3
                                          fanout expander, 5 SATA),
                                          _un0 0x01 */
u8      _un1;                  /*    1, 1 */
u8      initiator_bits;        /*    2, 1  ssp_iport 0x08, stp_iport 0x04,
                                          smp_iport 0x02 */
u8      target_bits;          /*    3, 1  ssp_tport 0x08, stp_tport 0x04,
                                          smp_tport 0x02 */
u8      _un4_11[8];            /*    4, 8 */
u8      sas_addr[8];           /*   12, 8 */
u8      phy_id;                /*   20, 1 */
u8      _un21_27[7];           /*   21, 7 */
be32    crc;                   /*   24, 4 */
```

## ATA Register FIS Host-to-Device (`struct host_to_dev_fis`, 20 bytes)

```
u8      fis_type;              /*    0, 1  = 0x27 */
u8      flags;                 /*    1, 1  C bit 0x80 (command vs control) */
u8      command;               /*    2, 1 */
u8      features;              /*    3, 1 */
u8      lbal/lbam/lbah;        /*  4-6, 3 */
u8      device;                /*    7, 1 */
u8      lbal_exp/lbam_exp/lbah_exp;  /* 8-10, 3 */
u8      features_exp;          /*   11, 1 */
u8      sector_count;          /*   12, 1 */
u8      sector_count_exp;      /*   13, 1 */
u8      _r_a;                  /*   14, 1 */
u8      control;               /*   15, 1 */
be32    _r_b;                  /*   16, 4 */
```

## ATA Register FIS Device-to-Host (`struct dev_to_host_fis`, 20 bytes)

```
u8      fis_type;              /*    0, 1  = 0x34 */
u8      flags;                 /*    1, 1 */
u8      status;                /*    2, 1 */
u8      error;                 /*    3, 1 */
u8      lbal/lbam/lbah;        /*  4-6, 3 */
u8      device;                /*    7, 1 */
u8      lbal_exp/lbam_exp/lbah_exp;  /* 8-10, 3 */
u8      _r_a;                  /*   11, 1 */
u8      sector_count;          /*   12, 1 */
u8      sector_count_exp;      /*   13, 1 */
u8      _r_b;                  /*   14, 1 */
u8      _r_c;                  /*   15, 1 */
be32    _r_d;                  /*   16, 4 */
```

## Dissectors

- `lua/sas_ssp.lua` — Protos `ssp.frame_hdr`, `ssp.command_iu`,
  `ssp.response_iu`, `ssp.xfer_rdy_iu`, `ssp.tmf_iu`, `sas.identify`
- `lua/ata_fis.lua` — Protos `ata.h2d_fis`, `ata.d2h_fis`

Each is registered under the name the exported_pdu DISSECTOR_NAME tag
carries in proto-audit's UpperPDU templates (per-message names —
the payloads are not always self-identifying, so a single sniffing
dissector could not distinguish Command IU from TMF IU).

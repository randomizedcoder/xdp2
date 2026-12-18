# SRP — SCSI RDMA Protocol (curated field reference)

Authoritative spec: T10 SRP r16a
<https://www.t10.org/cgi-bin/ac.pl?t=f&f=srp-r16a.pdf> (free download
behind T10's guest-access form). This file is our BSD-licensed field
summary; every offset below was cross-checked byte-for-byte against
Linux `include/scsi/srp.h`, which is also the source proto-audit's
kernel extractor uses for the `SRP_*` IR definitions (see
`name_mapping/table.rs`, `.kernel("...", "scsi/srp.h")`).

All multi-byte fields are big-endian. `u64 tag` sits at offset 8 in
every structure.

## Opcodes (`enum srp_opcode`)

| Opcode | Message | Structure |
|-------:|---------|-----------|
| 0x00 | Login Request | `srp_login_req` (64 B) |
| 0x01 | Task Management | `srp_tsk_mgmt` (48 B) |
| 0x02 | SCSI Command | `srp_cmd` (48 B fixed) |
| 0x03 | Initiator Logout | `srp_i_logout` (16 B) |
| 0x80 | Target Logout | `srp_t_logout` (16 B) |
| 0x81 | Credit Request | `srp_cred_req` (16 B) |
| 0x82 | AER Request | `srp_aer_req` (36 B fixed) |
| 0x41 | AER Response | `srp_aer_rsp` (16 B) |
| 0x42 | Credit Response | `srp_cred_rsp` (16 B) |
| 0xc0 | Login Response | `srp_login_rsp` (52 B) |
| 0xc1 | SCSI Response | `srp_rsp` (36 B fixed) |
| 0xc2 | Login Reject | `srp_login_rej` (32 B) |

## Structures (offset, width, name)

```
struct srp_login_req {                  /* 64 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      reserved1[7];           /*    1, 7 */
        u64     tag;                    /*    8, 8 */
        __be32  req_it_iu_len;          /*   16, 4 */
        u8      reserved2[4];           /*   20, 4 */
        __be16  req_buf_fmt;            /*   24, 2 */
        u8      req_flags;              /*   26, 1 */
        u8      reserved3[1];           /*   27, 1 */
        __be16  imm_data_offset;        /*   28, 2  (SRP2) */
        u8      reserved4[2];          /*   30, 2 */
        u8      initiator_port_id[16];  /*   32, 16 */
        u8      target_port_id[16];    /*   48, 16 */
};

struct srp_login_rsp {                  /* 52 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      reserved1[3];           /*    1, 3 */
        __be32  req_lim_delta;          /*    4, 4 */
        u64     tag;                    /*    8, 8  (aligned(4)) */
        __be32  max_it_iu_len;          /*   16, 4 */
        __be32  max_ti_iu_len;          /*   20, 4 */
        __be16  buf_fmt;                /*   24, 2 */
        u8      rsp_flags;              /*   26, 1 */
        u8      reserved2[25];          /*   27, 25 */
};

struct srp_login_rej {                  /* 32 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      reserved1[3];           /*    1, 3 */
        __be32  reason;                 /*    4, 4 */
        u64     tag;                    /*    8, 8 */
        u8      reserved2[8];           /*   16, 8 */
        __be16  buf_fmt;                /*   24, 2 */
        u8      reserved3[6];           /*   26, 6 */
};

struct srp_i_logout {                   /* 16 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      reserved[7];            /*    1, 7 */
        u64     tag;                    /*    8, 8 */
};

struct srp_t_logout {                   /* 16 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      sol_not;                /*    1, 1 */
        u8      reserved[2];            /*    2, 2 */
        __be32  reason;                 /*    4, 4 */
        u64     tag;                    /*    8, 8 */
};

struct srp_tsk_mgmt {                   /* 48 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      sol_not;                /*    1, 1 */
        u8      reserved1[6];           /*    2, 6 */
        u64     tag;                    /*    8, 8 */
        u8      reserved2[4];           /*   16, 4 */
        u8      lun[8];                 /*   20, 8  (scsi_lun) */
        u8      reserved3[2];           /*   28, 2 */
        u8      tsk_mgmt_func;          /*   30, 1 */
        u8      reserved4;              /*   31, 1 */
        u64     task_tag;               /*   32, 8 */
        u8      reserved5[8];           /*   40, 8 */
};

struct srp_cmd {                         /* 48 bytes fixed */
        u8      opcode;                 /*    0, 1 */
        u8      sol_not;                /*    1, 1 */
        u8      reserved1[3];           /*    2, 3 */
        u8      buf_fmt;                /*    5, 1 */
        u8      data_out_desc_cnt;      /*    6, 1 */
        u8      data_in_desc_cnt;       /*    7, 1 */
        u64     tag;                    /*    8, 8 */
        u8      reserved2[4];           /*   16, 4 */
        u8      lun[8];                 /*   20, 8  (scsi_lun) */
        u8      reserved3;              /*   28, 1 */
        u8      task_attr;              /*   29, 1 */
        u8      reserved4;              /*   30, 1 */
        u8      add_cdb_len;            /*   31, 1 */
        u8      cdb[16];                /*   32, 16 */
        u8      add_data[];             /*   48, ... */
};

struct srp_rsp {                         /* 36 bytes fixed */
        u8      opcode;                 /*    0, 1 */
        u8      sol_not;                /*    1, 1 */
        u8      reserved1[2];           /*    2, 2 */
        __be32  req_lim_delta;          /*    4, 4 */
        u64     tag;                    /*    8, 8  (aligned(4)) */
        u8      reserved2[2];           /*   16, 2 */
        u8      flags;                  /*   18, 1 */
        u8      status;                 /*   19, 1  (SCSI status) */
        __be32  data_out_res_cnt;       /*   20, 4 */
        __be32  data_in_res_cnt;        /*   24, 4 */
        __be32  sense_data_len;         /*   28, 4 */
        __be32  resp_data_len;          /*   32, 4 */
        u8      data[];                /*   36, ... */
};

struct srp_cred_req {                    /* 16 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      sol_not;                /*    1, 1 */
        u8      reserved[2];            /*    2, 2 */
        __be32  req_lim_delta;          /*    4, 4 */
        u64     tag;                    /*    8, 8 */
};

struct srp_cred_rsp {                    /* 16 bytes */
        u8      opcode;                 /*    0, 1 */
        u8      reserved[7];            /*    1, 7 */
        u64     tag;                    /*    8, 8 */
};
```

## Key constants

- `SRP_BUF_FORMAT_DIRECT = 1 << 1`, `SRP_BUF_FORMAT_INDIRECT = 1 << 2`
- Data descriptor types: none = 0, direct = 1, indirect = 2
- IO classes: `SRP_REV10_IB_IO_CLASS = 0xff00`, `SRP_REV16A_IB_IO_CLASS = 0x0100`
- `srp_rsp` flags: RSPVALID 0x01, SNSVALID 0x02, DOOVER 0x04, DOUNDER 0x08,
  DIOVER 0x10, DIUNDER 0x20
- Task management functions: abort task 0x01, abort task set 0x02, LU reset
  0x04, clear task set 0x08, clear ACA 0x10, query task 0x20, query task set
  0x40, query async event 0x80

## Dissector

`lua/scsi_srp.lua`, registered under the name `scsi.srp` — the name the
exported_pdu DISSECTOR_NAME tag carries in proto-audit's UpperPDU
templates, so `find_dissector()` in packet-exported_pdu.c resolves to it.

//! PCAP and pcapng file I/O (pcap round-trip plan, Phase 1).
//!
//! Reads and writes every classic-pcap magic variant (LE/BE byte order ×
//! µs/ns timestamp precision) and pcapng (section/interface/packet blocks,
//! both byte orders), preserving all framing fields verbatim so that an
//! unmodified file reads and writes back byte-identically:
//!
//! ```text
//! let file = read_pcap(&bytes)?;
//! assert_eq!(write_pcap(&file), bytes);   // identity (Phase 1.6 acceptance)
//! ```
//!
//! Truncated record tails and trailing garbage are preserved (flagged on the
//! record / carried in `PcapFile::trailing`) so identity re-emit still holds.
//! pcapng files re-emit their original blocks verbatim.

use serde::{Deserialize, Serialize};

// ── Constants ───────────────────────────────────────────────────────────────

/// Classic pcap magic, µs timestamps. The *number* is 0xA1B2C3D4; the byte
/// order of the file determines the on-disk bytes.
pub const PCAP_MAGIC: u32 = 0xA1B2C3D4;
/// Classic pcap magic, ns timestamps (modified pcap).
pub const PCAP_NS_MAGIC: u32 = 0xA1B23C4D;
/// pcapng Section Header Block type (palindromic in bytes, by design).
pub const PCAPNG_SHB_TYPE: u32 = 0x0A0D0D0A;
/// pcapng Section Header Block byte-order magic.
pub const PCAPNG_SHB_BOM: u32 = 0x1A2B3C4D;

const PCAPNG_IDB_TYPE: u32 = 0x00000001;
const PCAPNG_EPB_TYPE: u32 = 0x00000006;
const PCAPNG_SPB_TYPE: u32 = 0x00000003;

/// pcapng Interface Description Block option code: timestamp resolution.
const PCAPNG_OPT_IF_TSRESOL: u16 = 9;

pub const PCAP_GLOBAL_HEADER_LEN: usize = 24;
pub const PCAP_RECORD_HEADER_LEN: usize = 16;

// ── Types ───────────────────────────────────────────────────────────────────

/// File byte order, determined from the magic number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn read_u16(self, b: &[u8]) -> u16 {
        match self {
            ByteOrder::Little => u16::from_le_bytes([b[0], b[1]]),
            ByteOrder::Big => u16::from_be_bytes([b[0], b[1]]),
        }
    }

    fn read_u32(self, b: &[u8]) -> u32 {
        match self {
            ByteOrder::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            ByteOrder::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        }
    }

    fn write_u16(self, v: u16) -> [u8; 2] {
        match self {
            ByteOrder::Little => v.to_le_bytes(),
            ByteOrder::Big => v.to_be_bytes(),
        }
    }

    fn write_u32(self, v: u32) -> [u8; 4] {
        match self {
            ByteOrder::Little => v.to_le_bytes(),
            ByteOrder::Big => v.to_be_bytes(),
        }
    }
}

/// Timestamp unit of the `ts_frac` record field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampPrecision {
    /// ts_frac is microseconds
    Micro,
    /// ts_frac is nanoseconds
    Nano,
}

impl TimestampPrecision {
    pub fn as_str(self) -> &'static str {
        match self {
            TimestampPrecision::Micro => "us",
            TimestampPrecision::Nano => "ns",
        }
    }
}

/// Container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileFormat {
    Pcap,
    Pcapng,
}

/// Classic-pcap global header fields, preserved verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapGlobalHeader {
    pub version_major: u16,
    pub version_minor: u16,
    pub thiszone: i32,
    pub sigfigs: u32,
    pub snaplen: u32,
    /// Full 32-bit linktype field (low 16 bits are the DLT)
    pub link_type: u32,
}

/// One captured packet record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketRecord {
    /// Timestamp seconds
    pub ts_sec: u32,
    /// Timestamp fraction — µs or ns per the file/section precision
    pub ts_frac: u32,
    /// Captured (on-disk) length
    pub incl_len: u32,
    /// Original (wire) length
    pub orig_len: u32,
    /// Captured bytes
    pub data: Vec<u8>,
    /// The file ended before `incl_len` bytes were available
    pub truncated: bool,
    /// Interface index this packet was captured on (pcapng; 0 for classic)
    pub interface: u32,
    /// Timestamp precision of `ts_frac` for this record's interface
    pub precision: TimestampPrecision,
}

/// A parsed pcap / pcapng file.
#[derive(Debug, Clone, PartialEq)]
pub struct PcapFile {
    pub format: FileFormat,
    pub byte_order: ByteOrder,
    /// File-level timestamp precision (classic pcap; pcapng uses per-interface
    /// `tsresol` and verbatim re-emit)
    pub precision: TimestampPrecision,
    /// Classic pcap: the global header. pcapng: `None` (fields live in blocks).
    pub global_header: Option<PcapGlobalHeader>,
    /// Link type of each interface (pcapng: one per IDB; pcap: single entry)
    pub link_types: Vec<u32>,
    /// pcapng: raw `if_tsresol` value per interface (default 6 → µs)
    pub tsresol: Vec<u8>,
    /// Captured packets, in file order
    pub packets: Vec<PacketRecord>,
    /// pcapng only: raw block bytes in file order, for verbatim re-emit
    pub blocks: Vec<Vec<u8>>,
    /// Bytes after the last complete record/block (preserved for identity)
    pub trailing: Vec<u8>,
}

impl PcapFile {
    /// Link type for a packet (its interface's link type).
    pub fn link_type_for(&self, packet: &PacketRecord) -> u32 {
        self.link_types
            .get(packet.interface as usize)
            .copied()
            .unwrap_or(1)
    }

    /// The file-level link type (classic pcap global header, or interface 0).
    pub fn link_type(&self) -> u32 {
        if let Some(hdr) = &self.global_header {
            return hdr.link_type;
        }
        self.link_types.first().copied().unwrap_or(1)
    }
}

// ── Reading ────────────────────────────────────────────────────────────────

/// Read a pcap or pcapng file from bytes.
///
/// Classic pcap supports all four magic variants (LE/BE × µs/ns). pcapng
/// sections, interface blocks, enhanced/simple packet blocks, and other block
/// types (parsed enough to walk; preserved verbatim).
pub fn read_pcap(bytes: &[u8]) -> Result<PcapFile, String> {
    if bytes.len() < 4 {
        return Err("file too short for a magic number".to_string());
    }
    match &bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => read_classic(bytes, ByteOrder::Little, TimestampPrecision::Micro),
        [0xa1, 0xb2, 0xc3, 0xd4] => read_classic(bytes, ByteOrder::Big, TimestampPrecision::Micro),
        [0x4d, 0x3c, 0xb2, 0xa1] => read_classic(bytes, ByteOrder::Little, TimestampPrecision::Nano),
        [0xa1, 0xb2, 0x3c, 0x4d] => read_classic(bytes, ByteOrder::Big, TimestampPrecision::Nano),
        [0x0a, 0x0d, 0x0d, 0x0a] => read_pcapng(bytes),
        _ => Err(format!(
            "not a pcap/pcapng file (leading bytes: {:02x?})",
            &bytes[0..4]
        )),
    }
}

/// Parse a classic pcap file (magic already identified).
fn read_classic(
    bytes: &[u8],
    order: ByteOrder,
    precision: TimestampPrecision,
) -> Result<PcapFile, String> {
    if bytes.len() < PCAP_GLOBAL_HEADER_LEN {
        return Err("pcap too short for a global header".to_string());
    }
    let global_header = PcapGlobalHeader {
        version_major: order.read_u16(&bytes[4..6]),
        version_minor: order.read_u16(&bytes[6..8]),
        thiszone: order.read_u32(&bytes[8..12]) as i32,
        sigfigs: order.read_u32(&bytes[12..16]),
        snaplen: order.read_u32(&bytes[16..20]),
        link_type: order.read_u32(&bytes[20..24]),
    };

    let mut packets = Vec::new();
    let mut trailing = Vec::new();
    let mut offset = PCAP_GLOBAL_HEADER_LEN;
    loop {
        let remaining = &bytes[offset..];
        if remaining.is_empty() {
            break;
        }
        if remaining.len() < PCAP_RECORD_HEADER_LEN {
            // Partial record header at the tail — preserve verbatim.
            trailing = remaining.to_vec();
            break;
        }
        let ts_sec = order.read_u32(&remaining[0..4]);
        let ts_frac = order.read_u32(&remaining[4..8]);
        let incl_len = order.read_u32(&remaining[8..12]) as usize;
        let orig_len = order.read_u32(&remaining[12..16]);
        let available = remaining.len() - PCAP_RECORD_HEADER_LEN;
        let take = incl_len.min(available);
        let truncated = take < incl_len;
        packets.push(PacketRecord {
            ts_sec,
            ts_frac,
            incl_len: incl_len as u32,
            orig_len,
            data: remaining[PCAP_RECORD_HEADER_LEN..PCAP_RECORD_HEADER_LEN + take].to_vec(),
            truncated,
            interface: 0,
            precision,
        });
        offset += PCAP_RECORD_HEADER_LEN + take;
        if truncated {
            trailing = bytes[offset..].to_vec();
            break;
        }
    }

    Ok(PcapFile {
        format: FileFormat::Pcap,
        byte_order: order,
        precision,
        global_header: Some(global_header),
        link_types: vec![order.read_u32(&bytes[20..24])],
        tsresol: vec![if precision == TimestampPrecision::Nano { 9 } else { 6 }],
        packets,
        blocks: Vec::new(),
        trailing,
    })
}

/// Parse a pcapng file.
fn read_pcapng(bytes: &[u8]) -> Result<PcapFile, String> {
    let mut byte_order: Option<ByteOrder> = None; // established by the first SHB
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut packets: Vec<PacketRecord> = Vec::new();
    let mut link_types: Vec<u32> = Vec::new();
    let mut tsresol: Vec<u8> = Vec::new();
    let mut trailing: Vec<u8> = Vec::new();

    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = &bytes[offset..];
        if remaining.len() < 12 {
            // Too short for a block header + trailing length — preserve.
            trailing = remaining.to_vec();
            break;
        }
        // The byte order comes from the first Section Header Block's
        // byte-order magic, which sits at a fixed offset (body starts at 8)
        // and can be read before any length field.
        let order = if let Some(order) = byte_order {
            order
        } else {
            if &remaining[0..4] != [0x0a, 0x0d, 0x0d, 0x0a] {
                return Err("pcapng file does not start with a Section Header Block".to_string());
            }
            let order = match &remaining[8..12] {
                [0x1a, 0x2b, 0x3c, 0x4d] => ByteOrder::Big,
                [0x4d, 0x3c, 0x2b, 0x1a] => ByteOrder::Little,
                _ => return Err("invalid Section Header Block byte-order magic".to_string()),
            };
            byte_order = Some(order);
            order
        };
        let block_type = order.read_u32(&remaining[0..4]);
        let first_len = order.read_u32(&remaining[4..8]) as usize;
        if first_len < 12 || first_len > remaining.len() || first_len % 4 != 0 {
            // Malformed length — keep the rest verbatim and stop.
            trailing = remaining.to_vec();
            break;
        }
        let block = remaining[..first_len].to_vec();
        let body = &block[8..first_len - 4];

        match block_type {
            PCAPNG_SHB_TYPE => {
                // Byte-order magic already consumed above to establish the order.
            }
            PCAPNG_IDB_TYPE => {
                // link_type (u16) + reserved (u16) + snaplen (u32) + options
                if body.len() >= 8 {
                    let link_type = order.read_u16(&body[0..2]) as u32;
                    let mut resol = 6u8; // default: µs
                    // Walk options after the fixed 8 bytes
                    let mut pos = 8usize;
                    while pos + 4 <= body.len() {
                        let code = order.read_u16(&body[pos..pos + 2]);
                        let len = order.read_u16(&body[pos + 2..pos + 4]) as usize;
                        let value_start = pos + 4;
                        if value_start + len > body.len() {
                            break; // malformed option
                        }
                        if code == PCAPNG_OPT_IF_TSRESOL && len >= 1 {
                            resol = body[value_start];
                        }
                        pos = (value_start + len + 3) & !3; // options pad to 4
                    }
                    link_types.push(link_type);
                    tsresol.push(resol);
                }
            }
            PCAPNG_EPB_TYPE => {
                // iface (u32) + ts_high (u32) + ts_low (u32) + caplen (u32)
                // + origlen (u32) + data (+ pad to 4)
                if body.len() >= 20 {
                    let interface = order.read_u32(&body[0..4]);
                    let ts_high = order.read_u32(&body[4..8]);
                    let ts_low = order.read_u32(&body[8..12]);
                    let caplen = order.read_u32(&body[12..16]) as usize;
                    let orig_len = order.read_u32(&body[16..20]);
                    let take = caplen.min(body.len() - 20);
                    let precision = tsresol
                        .get(interface as usize)
                        .map(|&r| precision_from_tsresol(r))
                        .unwrap_or(TimestampPrecision::Micro);
                    packets.push(PacketRecord {
                        ts_sec: ts_high,
                        ts_frac: ts_low,
                        incl_len: caplen as u32,
                        orig_len,
                        data: body[20..20 + take].to_vec(),
                        truncated: take < caplen,
                        interface,
                        precision,
                    });
                }
            }
            PCAPNG_SPB_TYPE => {
                // origlen (u32) + data (+ pad to 4). No interface or timestamp.
                if body.len() >= 4 {
                    let orig_len = order.read_u32(&body[0..4]);
                    let available = body.len() - 4;
                    let take = (orig_len as usize).min(available);
                    packets.push(PacketRecord {
                        ts_sec: 0,
                        ts_frac: 0,
                        incl_len: take as u32,
                        orig_len,
                        data: body[4..4 + take].to_vec(),
                        truncated: take < orig_len as usize,
                        interface: 0,
                        precision: tsresol
                            .first()
                            .map(|&r| precision_from_tsresol(r))
                            .unwrap_or(TimestampPrecision::Micro),
                    });
                }
            }
            _ => {} // other blocks (NRB, ISB, custom): preserved verbatim
        }

        blocks.push(block);
        offset += first_len;
    }

    Ok(PcapFile {
        format: FileFormat::Pcapng,
        byte_order: byte_order.unwrap_or(ByteOrder::Little),
        precision: TimestampPrecision::Micro, // per-interface in tsresol
        global_header: None,
        link_types,
        tsresol,
        packets,
        blocks,
        trailing,
    })
}

/// Map a raw `if_tsresol` value to a precision (6 → µs, 9 → ns; other powers
/// of 10 approximate to the nearest supported unit).
fn precision_from_tsresol(resol: u8) -> TimestampPrecision {
    match resol & 0x7f {
        0..=8 => TimestampPrecision::Micro, // 10^0..10^8 — µs is 10^6
        _ => TimestampPrecision::Nano,
    }
}

// ── Writing ────────────────────────────────────────────────────────────────

/// Serialize a parsed file back to bytes. For an unmodified file this is
/// byte-identical to the input (both formats; truncated tails and trailing
/// bytes included).
pub fn write_pcap(file: &PcapFile) -> Vec<u8> {
    match file.format {
        FileFormat::Pcap => {
            let mut out = Vec::new();
            let order = file.byte_order;
            let precision = file.precision;
            // The magic *number* is the same for both byte orders; the file's
            // endianness determines the on-disk bytes (LE µs: d4c3b2a1,
            // BE µs: a1b2c3d4).
            let magic = match precision {
                TimestampPrecision::Micro => PCAP_MAGIC,
                TimestampPrecision::Nano => PCAP_NS_MAGIC,
            };
            out.extend_from_slice(&order.write_u32(magic));
            let hdr = file.global_header.clone().unwrap_or(PcapGlobalHeader {
                version_major: 2,
                version_minor: 4,
                thiszone: 0,
                sigfigs: 0,
                snaplen: 65535,
                link_type: 1,
            });
            out.extend_from_slice(&order.write_u16(hdr.version_major));
            out.extend_from_slice(&order.write_u16(hdr.version_minor));
            out.extend_from_slice(&order.write_u32(hdr.thiszone as u32));
            out.extend_from_slice(&order.write_u32(hdr.sigfigs));
            out.extend_from_slice(&order.write_u32(hdr.snaplen));
            out.extend_from_slice(&order.write_u32(hdr.link_type));

            for packet in &file.packets {
                out.extend_from_slice(&order.write_u32(packet.ts_sec));
                out.extend_from_slice(&order.write_u32(packet.ts_frac));
                out.extend_from_slice(&order.write_u32(packet.incl_len));
                out.extend_from_slice(&order.write_u32(packet.orig_len));
                out.extend_from_slice(&packet.data);
            }
            out.extend_from_slice(&file.trailing);
            out
        }
        FileFormat::Pcapng => {
            // Verbatim block re-emit
            let mut out = Vec::new();
            for block in &file.blocks {
                out.extend_from_slice(block);
            }
            out.extend_from_slice(&file.trailing);
            out
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a classic pcap file for a given variant.
    fn classic_file(order: ByteOrder, precision: TimestampPrecision) -> Vec<u8> {
        let magic = match precision {
            TimestampPrecision::Micro => PCAP_MAGIC,
            TimestampPrecision::Nano => PCAP_NS_MAGIC,
        };
        let mut out = Vec::new();
        out.extend_from_slice(&order.write_u32(magic));
        out.extend_from_slice(&order.write_u16(2));
        out.extend_from_slice(&order.write_u16(4));
        out.extend_from_slice(&order.write_u32(3600)); // thiszone
        out.extend_from_slice(&order.write_u32(7)); // sigfigs
        out.extend_from_slice(&order.write_u32(9000)); // snaplen
        out.extend_from_slice(&order.write_u32(195)); // link type
        // Two records
        for (sec, frac, pkt) in [
            (1u32, 500u32, vec![0xAA, 0xBB, 0xCC]),
            (2u32, 900u32, vec![0x01; 5]),
        ] {
            out.extend_from_slice(&order.write_u32(sec));
            out.extend_from_slice(&order.write_u32(frac));
            out.extend_from_slice(&order.write_u32(pkt.len() as u32));
            out.extend_from_slice(&order.write_u32((pkt.len() + 10) as u32));
            out.extend_from_slice(&pkt);
        }
        out
    }

    #[test]
    fn test_all_magic_variants_round_trip() {
        for (order, precision) in [
            (ByteOrder::Little, TimestampPrecision::Micro),
            (ByteOrder::Big, TimestampPrecision::Micro),
            (ByteOrder::Little, TimestampPrecision::Nano),
            (ByteOrder::Big, TimestampPrecision::Nano),
        ] {
            let bytes = classic_file(order, precision);
            let file = read_pcap(&bytes).unwrap();
            assert_eq!(file.format, FileFormat::Pcap);
            assert_eq!(file.byte_order, order);
            assert_eq!(file.packets.len(), 2);
            assert_eq!(file.packets[0].precision, precision);
            // Endianness-sensitive fields parse correctly
            assert_eq!(file.global_header.unwrap().link_type, 195);
            assert_eq!(file.global_header.unwrap().snaplen, 9000);
            assert_eq!(file.packets[0].ts_sec, 1);
            assert_eq!(file.packets[0].ts_frac, 500);
            assert_eq!(file.packets[0].data, vec![0xAA, 0xBB, 0xCC]);
            assert_eq!(file.packets[0].orig_len, 13);
            assert!(!file.packets[0].truncated);
            assert_eq!(file.packets[1].data.len(), 5);
            // Identity
            assert_eq!(write_pcap(&file), bytes, "identity for {:?}", order);
        }
    }

    #[test]
    fn test_multi_record_trailing_and_identity() {
        let mut bytes = classic_file(ByteOrder::Little, TimestampPrecision::Micro);
        // Third record + trailing garbage
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&[9, 9, 9, 9]);
        bytes.extend_from_slice(&[0xEE, 0xEE]); // trailing partial header
        let file = read_pcap(&bytes).unwrap();
        assert_eq!(file.packets.len(), 3);
        assert_eq!(file.packets[2].data, vec![9, 9, 9, 9]);
        assert_eq!(file.trailing, vec![0xEE, 0xEE]);
        assert_eq!(write_pcap(&file), bytes);
    }

    #[test]
    fn test_truncated_final_record_preserved() {
        let mut bytes = classic_file(ByteOrder::Little, TimestampPrecision::Micro);
        // Record claiming 10 bytes but only 3 available
        bytes.extend_from_slice(&5u32.to_le_bytes());
        bytes.extend_from_slice(&6u32.to_le_bytes());
        bytes.extend_from_slice(&10u32.to_le_bytes());
        bytes.extend_from_slice(&10u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3]);
        let file = read_pcap(&bytes).unwrap();
        assert_eq!(file.packets.len(), 3);
        let last = &file.packets[2];
        assert!(last.truncated);
        assert_eq!(last.incl_len, 10);
        assert_eq!(last.data, vec![1, 2, 3]);
        assert_eq!(write_pcap(&file), bytes);
    }

    #[test]
    fn test_invalid_magic() {
        assert!(read_pcap(&[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]).is_err());
        assert!(read_pcap(&[0xde, 0xad]).is_err());
    }

    /// Build a pcapng block: type + length + body + length.
    fn block(order: ByteOrder, block_type: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let total = 12 + body.len() + (4 - body.len() % 4) % 4;
        // Block type is symmetric for SHB; write others in file order
        out.extend_from_slice(&block_type.to_le_bytes()); // rewritten below for BE
        out.extend_from_slice(&order.write_u32(total as u32));
        out.extend_from_slice(body);
        out.extend_from_slice(&vec![0; total - 12 - body.len()]);
        out.extend_from_slice(&order.write_u32(total as u32));
        if order == ByteOrder::Big {
            let mut fixed = out.clone();
            fixed[0..4].copy_from_slice(&block_type.to_be_bytes());
            return fixed;
        }
        out
    }

    fn shb(order: ByteOrder) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&PCAPNG_SHB_BOM.to_le_bytes()); // rewritten for BE below
        body.extend_from_slice(&order.write_u16(1)); // major
        body.extend_from_slice(&order.write_u16(0)); // minor
        body.extend_from_slice(&order.write_u32(0)); // section length: unknown
        if order == ByteOrder::Big {
            let mut body = body.clone();
            body[0..4].copy_from_slice(&PCAPNG_SHB_BOM.to_be_bytes());
            return block(order, PCAPNG_SHB_TYPE, &body);
        }
        block(order, PCAPNG_SHB_TYPE, &body)
    }

    fn idb(order: ByteOrder, link_type: u16, tsresol: Option<u8>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&order.write_u16(link_type));
        body.extend_from_slice(&order.write_u16(0)); // reserved
        body.extend_from_slice(&order.write_u32(65535)); // snaplen
        if let Some(r) = tsresol {
            body.extend_from_slice(&order.write_u16(PCAPNG_OPT_IF_TSRESOL));
            body.extend_from_slice(&order.write_u16(1));
            body.push(r);
            body.extend_from_slice(&[0; 3]); // pad
        }
        block(order, PCAPNG_IDB_TYPE, &body)
    }

    fn epb(order: ByteOrder, iface: u32, ts_sec: u32, ts_frac: u32, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&order.write_u32(iface));
        body.extend_from_slice(&order.write_u32(ts_sec));
        body.extend_from_slice(&order.write_u32(ts_frac));
        body.extend_from_slice(&order.write_u32(data.len() as u32));
        body.extend_from_slice(&order.write_u32((data.len() + 8) as u32));
        body.extend_from_slice(data);
        block(order, PCAPNG_EPB_TYPE, &body)
    }

    fn spb(order: ByteOrder, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&order.write_u32(data.len() as u32));
        body.extend_from_slice(data);
        block(order, PCAPNG_SPB_TYPE, &body)
    }

    #[test]
    fn test_pcapng_round_trip() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&shb(order));
            bytes.extend_from_slice(&idb(order, 1, Some(9))); // ns
            bytes.extend_from_slice(&epb(order, 0, 100, 42, &[0x11, 0x22]));
            bytes.extend_from_slice(&epb(order, 0, 101, 43, &[0x33]));
            bytes.extend_from_slice(&spb(order, &[0x44, 0x55]));

            let file = read_pcap(&bytes).unwrap();
            assert_eq!(file.format, FileFormat::Pcapng);
            assert_eq!(file.byte_order, order);
            assert_eq!(file.link_types, vec![1]);
            assert_eq!(file.tsresol, vec![9]);
            assert_eq!(file.packets.len(), 3);

            let p0 = &file.packets[0];
            assert_eq!(p0.ts_sec, 100);
            assert_eq!(p0.ts_frac, 42);
            assert_eq!(p0.precision, TimestampPrecision::Nano);
            assert_eq!(p0.data, vec![0x11, 0x22]);
            assert_eq!(p0.orig_len, 10);
            assert_eq!(file.link_type_for(p0), 1);

            // SPB: no timestamp, interface 0
            let p2 = &file.packets[2];
            assert_eq!((p2.ts_sec, p2.ts_frac), (0, 0));
            assert_eq!(p2.data, vec![0x44, 0x55]);

            // Identity
            assert_eq!(write_pcap(&file), bytes, "pcapng identity for {:?}", order);
        }
    }

    #[test]
    fn test_pcapng_multiple_interfaces() {
        let order = ByteOrder::Little;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&shb(order));
        bytes.extend_from_slice(&idb(order, 1, None)); // iface 0: Ethernet
        bytes.extend_from_slice(&idb(order, 253, None)); // iface 1: netlink
        bytes.extend_from_slice(&epb(order, 1, 1, 1, &[0x99])); // on iface 1
        bytes.extend_from_slice(&epb(order, 0, 2, 2, &[0x88]));

        let file = read_pcap(&bytes).unwrap();
        assert_eq!(file.link_types, vec![1, 253]);
        assert_eq!(file.link_type_for(&file.packets[0]), 253);
        assert_eq!(file.link_type_for(&file.packets[1]), 1);
        assert_eq!(file.packets[0].interface, 1);
        assert_eq!(write_pcap(&file), bytes);
    }

    #[test]
    fn test_pcapng_unknown_block_preserved() {
        let order = ByteOrder::Little;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&shb(order));
        bytes.extend_from_slice(&idb(order, 1, None));
        // Custom block type 0x00000999 with some body
        bytes.extend_from_slice(&block(order, 0x00000999, &[1, 2, 3, 4, 5]));
        bytes.extend_from_slice(&epb(order, 0, 1, 1, &[0xAB]));
        let file = read_pcap(&bytes).unwrap();
        assert_eq!(file.packets.len(), 1); // custom block is not a packet
        assert_eq!(file.blocks.len(), 4); // shb + idb + custom + epb
        assert_eq!(write_pcap(&file), bytes);
    }

    #[test]
    fn test_pcapng_malformed_length_preserved() {
        let order = ByteOrder::Little;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&shb(order));
        bytes.extend_from_slice(&idb(order, 1, None));
        bytes.extend_from_slice(&epb(order, 0, 1, 1, &[0x01]));
        // Garbage tail that claims to be a block
        bytes.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x01]);
        let file = read_pcap(&bytes).unwrap();
        assert_eq!(file.packets.len(), 1);
        assert_eq!(file.trailing.len(), 9);
        assert_eq!(write_pcap(&file), bytes);
    }

    /// Phase 1.6 acceptance: every file in pcap_templates/ parses and
    /// re-emits byte-identically. Resolves the crate's own template dir
    /// (CARGO_MANIFEST_DIR), independent of PROTO_AUDIT_PCAP_TEMPLATES —
    /// other tests temporarily point that env var at a nonexistent dir.
    #[test]
    fn test_all_repo_templates_identity() {
        let dir = std::path::PathBuf::from(
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR set by cargo"),
        )
        .join("pcap_templates");

        let mut checked = 0usize;
        let entries = std::fs::read_dir(&dir).unwrap();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("pcap") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if bytes.len() < PCAP_GLOBAL_HEADER_LEN {
                continue; // e.g. an empty placeholder
            }
            let file = read_pcap(&bytes)
                .unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
            assert!(
                !file.packets.is_empty(),
                "{}: no packets parsed",
                path.display()
            );
            assert!(
                file.packets.iter().all(|p| !p.truncated),
                "{}: truncated record",
                path.display()
            );
            let emitted = write_pcap(&file);
            assert_eq!(
                emitted, bytes,
                "{}: read → write is not byte-identical",
                path.display()
            );
            checked += 1;
        }
        assert!(checked >= 300, "expected the full template set, checked {}", checked);
    }
}

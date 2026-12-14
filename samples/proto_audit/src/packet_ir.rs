//! PacketIR: the packet-instance layer (pcap round-trip plan, §3.1).
//!
//! Distinct from the schema layer (`ir::ProtocolDef` describes a protocol's
//! *layout*), PacketIR describes one *packet*: field values, raw layer bytes,
//! and the payload not covered by any layer.
//!
//! ```text
//! pcapfile::read_pcap(bytes) → PcapFile ── framing only ──▶ PacketFile
//!                                                        (Phase 2: layers
//!                                                         + field values)
//! ```
//!
//! Phase 1 delivers framing (`PacketFile`/`PacketInstance` with the full
//! packet as payload, layers empty). Phase 2 (P1: tshark PDML) and Phase 3
//! (P2: native IR-driven parser) populate `LayerInstance`/`FieldValue`.
//!
//! Every byte of the original packet is accounted for: covered by a layer or
//! carried in `payload`. The serializer (Phase 4) writes fields from
//! `FieldValue::raw` and copies `payload` verbatim.

use serde::{Deserialize, Serialize};

use crate::pcapfile;

/// Hex-encoded byte blob, serialized as a lowercase hex string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

impl HexBytes {
    pub fn from_hex(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16)?;
            let lo = (bytes[i + 1] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
        }
        Some(HexBytes(out))
    }
}

impl Serialize for HexBytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut hex = String::with_capacity(self.0.len() * 2);
        for b in &self.0 {
            hex.push_str(&format!("{:02x}", b));
        }
        serializer.serialize_str(&hex)
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        HexBytes::from_hex(&s).ok_or_else(|| serde::de::Error::custom("invalid hex string"))
    }
}

/// One parsed packet: framing + layers + uncovered payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketInstance {
    /// Timestamp seconds (preserved verbatim from the pcap record header)
    pub ts_sec: u32,
    /// Timestamp fraction (µs or ns — see `precision`)
    pub ts_frac: u32,
    /// "us" or "ns"
    pub precision: String,
    /// Captured (on-disk) length
    pub incl_len: u32,
    /// Original (wire) length
    pub orig_len: u32,
    /// Capturing interface (pcapng; 0 for classic pcap)
    pub interface: u32,
    /// Link type the packet was captured with
    pub link_type: u32,
    /// Protocol layers in this packet, outermost first (Phase 2+)
    pub layers: Vec<LayerInstance>,
    /// Bytes not covered by any layer. Phase 1: the full packet; Phase 2+:
    /// only the trailing bytes after the last described layer.
    pub payload: HexBytes,
}

/// One protocol layer within a packet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayerInstance {
    /// Canonical protocol name (e.g. "IPv4"), or the dissector name when no
    /// canonical mapping exists (e.g. "data")
    pub protocol: String,
    /// tshark dissector / filter name for this layer (P1); absent for P2
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dissector: Option<String>,
    /// Offset of this layer within the packet
    pub offset_bytes: usize,
    /// Length of this layer's bytes
    pub len_bytes: usize,
    /// Field values, keyed to the schema layer (`ir::FieldDef`) by name +
    /// (offset_bits, size_bits)
    pub fields: Vec<FieldValue>,
    /// Raw bytes of this layer (for byte-exact re-serialization and diffing)
    pub raw: HexBytes,
}

/// One field's value within a layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldValue {
    /// Canonical field name (from the schema IR)
    pub name: String,
    /// Bit offset from the layer start (schema IR offsets)
    pub offset_bits: u32,
    /// Field width in bits
    pub size_bits: u32,
    /// Exact wire bits for this field (as captured)
    pub raw: HexBytes,
    /// P1 (tshark PDML) only: the `value` attribute when it is a masked
    /// sub-field extraction that differs from `raw` (the unmasked bytes)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// P1 (tshark PDML) only: the human-readable `show` attribute
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<String>,
}

/// One parsed pcap file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketFile {
    /// Input label (usually the source path)
    pub source: String,
    /// Container format: "pcap" | "pcapng"
    pub format: String,
    /// File-level link type (classic pcap: global header; pcapng: interface 0)
    pub link_type: u32,
    /// Parsed packets
    pub packets: Vec<PacketInstance>,
}

impl PacketFile {
    /// Build the Phase 1 framing view of a pcap file: layers empty, payload
    /// = full captured packet. Phases 2–3 fill the layers.
    pub fn from_pcap(file: &pcapfile::PcapFile, source: &str) -> Self {
        let packets = file
            .packets
            .iter()
            .map(|rec| PacketInstance {
                ts_sec: rec.ts_sec,
                ts_frac: rec.ts_frac,
                precision: rec.precision.as_str().to_string(),
                incl_len: rec.incl_len,
                orig_len: rec.orig_len,
                interface: rec.interface,
                link_type: file.link_type_for(rec),
                layers: Vec::new(),
                payload: HexBytes(rec.data.clone()),
            })
            .collect();
        PacketFile {
            source: source.to_string(),
            format: match file.format {
                pcapfile::FileFormat::Pcap => "pcap",
                pcapfile::FileFormat::Pcapng => "pcapng",
            }
            .to_string(),
            link_type: file.link_type(),
            packets,
        }
    }

    /// Total bytes covered by layers across all packets.
    pub fn layered_bytes(&self) -> usize {
        self.packets
            .iter()
            .flat_map(|p| p.layers.iter().map(|l| l.len_bytes))
            .sum()
    }

    /// Total payload (uncovered) bytes across all packets.
    pub fn payload_bytes(&self) -> usize {
        self.packets.iter().map(|p| p.payload.0.len()).sum()
    }

    /// Total field values across all layers of all packets.
    pub fn field_value_count(&self) -> usize {
        self.packets
            .iter()
            .flat_map(|p| p.layers.iter().map(|l| l.fields.len()))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pcap() -> pcapfile::PcapFile {
        let bytes = pcapfile_test_bytes();
        pcapfile::read_pcap(&bytes).unwrap()
    }

    fn pcapfile_test_bytes() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&pcapfile::PCAP_MAGIC.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // thiszone
        out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        out.extend_from_slice(&1u32.to_le_bytes()); // link type: Ethernet
        // One record
        out.extend_from_slice(&17u32.to_le_bytes()); // ts_sec
        out.extend_from_slice(&42u32.to_le_bytes()); // ts_usec
        out.extend_from_slice(&3u32.to_le_bytes()); // incl_len
        out.extend_from_slice(&3u32.to_le_bytes()); // orig_len
        out.extend_from_slice(&[0x0a, 0x0b, 0x0c]);
        out
    }

    #[test]
    fn test_from_pcap_framing() {
        let file = sample_pcap();
        let pir = PacketFile::from_pcap(&file, "test.pcap");
        assert_eq!(pir.format, "pcap");
        assert_eq!(pir.link_type, 1);
        assert_eq!(pir.packets.len(), 1);
        let p = &pir.packets[0];
        assert_eq!(p.ts_sec, 17);
        assert_eq!(p.ts_frac, 42);
        assert_eq!(p.precision, "us");
        assert_eq!(p.link_type, 1);
        assert!(p.layers.is_empty(), "Phase 1: no layer parsing yet");
        assert_eq!(p.payload, HexBytes(vec![0x0a, 0x0b, 0x0c]));
        assert_eq!(pir.payload_bytes(), 3);
        assert_eq!(pir.layered_bytes(), 0);
    }

    #[test]
    fn test_packet_ir_json_round_trip() {
        let file = sample_pcap();
        let pir = PacketFile::from_pcap(&file, "test.pcap");
        let json = serde_json::to_string_pretty(&pir).unwrap();
        let parsed: PacketFile = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, pir);
        // Payload serializes as hex
        assert!(json.contains("\"payload\": \"0a0b0c\""));
    }

    #[test]
    fn test_hex_bytes_serde() {
        let h = HexBytes(vec![0x00, 0xff, 0x10]);
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(json, "\"00ff10\"");
        let back: HexBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(back, h);
        assert!(HexBytes::from_hex("abc").is_none()); // odd length
        assert!(HexBytes::from_hex("zz").is_none()); // not hex
        assert!(HexBytes::from_hex("").is_some()); // empty is valid
    }
}

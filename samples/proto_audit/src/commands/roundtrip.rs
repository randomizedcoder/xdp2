//! `roundtrip`: PCAP → PacketIR → PCAP with byte-exact comparison.
//!
//! Phase 1 (pcap round-trip plan): parses a pcap/pcapng file into the
//! PacketIR framing view, re-serializes it from the parsed structure, and
//! byte-compares with the original — the Phase 1.6 identity guarantee.
//! Layer parsing and field values arrive with Phase 2 (P1: tshark PDML) and
//! Phase 3 (P2: native IR-driven parser).

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;

use crate::{packet_ir, pcapfile};

/// Summary of the read → write identity check.
#[derive(Serialize)]
struct IdentityCheck {
    /// Re-emitted bytes equal the input bytes
    pass: bool,
    original_bytes: usize,
    emitted_bytes: usize,
}

#[derive(Serialize)]
struct RoundtripOutput {
    source: String,
    format: &'static str,
    byte_order: &'static str,
    precision: &'static str,
    link_type: u32,
    packet_count: usize,
    truncated_records: usize,
    layer_count: usize,
    payload_bytes: usize,
    identity: IdentityCheck,
    packet_ir: packet_ir::PacketFile,
}

pub(crate) fn cmd_roundtrip(
    pcap: &Path,
    stage: &str,
    write: Option<&Path>,
    json_output: bool,
) -> Result<()> {
    match stage {
        "parse" => {}
        other => anyhow::bail!(
            "unknown stage '{}' (available: parse; serialize/compare arrive in Phase 4)",
            other
        ),
    }

    let bytes = std::fs::read(pcap)
        .with_context(|| format!("reading {}", pcap.display()))?;

    let parsed = pcapfile::read_pcap(&bytes)
        .map_err(|e| anyhow::anyhow!("parsing {}: {}", pcap.display(), e))?;

    let pir = packet_ir::PacketFile::from_pcap(&parsed, &pcap.display().to_string());

    // Re-serialize from the parsed structure and byte-compare (Phase 1.6).
    let emitted = pcapfile::write_pcap(&parsed);
    let identity = IdentityCheck {
        pass: emitted == bytes,
        original_bytes: bytes.len(),
        emitted_bytes: emitted.len(),
    };

    if let Some(path) = write {
        std::fs::write(path, &emitted)
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!("  Re-serialized PCAP written to {}", path.display());
    }

    let truncated = parsed.packets.iter().filter(|p| p.truncated).count();
    let layer_count: usize = pir.packets.iter().map(|p| p.layers.len()).sum();
    let output = RoundtripOutput {
        source: pcap.display().to_string(),
        format: match parsed.format {
            pcapfile::FileFormat::Pcap => "pcap",
            pcapfile::FileFormat::Pcapng => "pcapng",
        },
        byte_order: match parsed.byte_order {
            pcapfile::ByteOrder::Little => "little",
            pcapfile::ByteOrder::Big => "big",
        },
        precision: parsed.precision.as_str(),
        link_type: parsed.link_type(),
        packet_count: parsed.packets.len(),
        truncated_records: truncated,
        layer_count,
        payload_bytes: pir.payload_bytes(),
        identity,
        packet_ir: pir,
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Roundtrip parse: {}", output.source);
        println!("  Format:      {} ({}-endian, {} timestamps), link type {}",
            output.format, output.byte_order, output.precision, output.link_type);
        println!(
            "  Packets:     {} ({} truncated)",
            output.packet_count, output.truncated_records
        );
        println!(
            "  Layers:      {} (layer parsing arrives in Phase 2 — P1 tshark PDML)",
            output.layer_count
        );
        println!(
            "  Payload:     {} bytes (full packet until layer parsing lands)",
            output.payload_bytes
        );
        if output.identity.pass {
            println!(
                "  Identity:    PASS (read → write → {}/{} bytes)",
                output.identity.emitted_bytes, output.identity.original_bytes
            );
        } else {
            println!(
                "  Identity:    FAIL ({} bytes emitted vs {} original)",
                output.identity.emitted_bytes, output.identity.original_bytes
            );
        }
    }

    if !output.identity.pass {
        // Keep going (exit 0) in Phase 1 — a FAIL here is a pcapfile bug worth
        // seeing in full; the Phase 4 gate will make this an error.
        eprintln!(
            "  warning: read → write identity FAILED for {} — this is a pcapfile bug, please report",
            output.source
        );
    }

    Ok(())
}

//! DPDK net header extractor.
//!
//! Parses DPDK's `rte_*.h` packed struct definitions to extract protocol
//! field layouts. DPDK headers use the same C struct pattern as the Linux
//! kernel but with different type annotations (`rte_be16_t` instead of
//! `__be16`) and packing macros (`__rte_packed_begin/end`).
//!
//! We preprocess the source to normalize these differences, then reuse
//! the kernel struct parser (`parse_kernel_struct` + `to_field_defs_with`)
//! with DPDK-specific type mappings loaded from `mappings/dpdk.toml`.

use anyhow::Result;
use std::path::Path;

use crate::ir::{ProtocolDef, SourceInfo};
use crate::type_mapping::{self, KernelMappings};

use super::kernel;

/// Marker left in place of `__rte_packed_end` by the first pass.
const DPDK_PACKED_END: &str = "__DPDK_PACKED_END__";

/// Preprocess DPDK header content so the kernel C parser can handle it.
///
/// Normalizes:
/// - `__rte_packed_begin` → stripped; the outer struct's `__rte_packed_end`
///   → `__attribute__((packed))` (so the parser lays members out back to
///   back after a bitfield group instead of aligning the next multi-byte
///   member); nested ones → stripped
/// - `__rte_aligned(N)` → stripped
/// - `__extension__` → stripped
/// - `RTE_BYTE_ORDER == RTE_BIG_ENDIAN` → `__BIG_ENDIAN_BITFIELD`
/// - `RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN` → `__LITTLE_ENDIAN_BITFIELD`
fn preprocess_dpdk(content: &str) -> String {
    let mut lines: Vec<String> = Vec::new();

    for line in content.lines() {
        let mut l = line.to_string();

        // Strip DPDK packing macros; the end marker is placed in the
        // second pass, which knows the outer struct from nested ones.
        l = l.replace("__rte_packed_begin", "");
        l = l.replace("__rte_packed_end", DPDK_PACKED_END);
        l = l.replace("__extension__", "");

        // Strip __rte_aligned(N) annotations
        while let Some(start) = l.find("__rte_aligned(") {
            let end = l[start..].find(')').map(|i| start + i + 1).unwrap_or(start);
            l = format!("{}{}", &l[..start], &l[end..]);
        }

        // Normalize endian conditionals to kernel convention
        l = l.replace("RTE_BYTE_ORDER == RTE_BIG_ENDIAN", "defined(__BIG_ENDIAN_BITFIELD)");
        l = l.replace("RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN", "defined(__LITTLE_ENDIAN_BITFIELD)");

        lines.push(l);
    }

    // Second pass: strip anonymous union/struct wrappers and their closing };
    // DPDK uses these for bitfield overlays, e.g.:
    //   union { uint8_t version_ihl; struct { uint8_t ihl:4; ... }; };
    // The kernel parser skips `union` lines, so we inline the contents.
    // Within unions, drop non-bitfield members (like `version_ihl`) so only
    // the bitfield decomposition remains — avoids double-counting the same byte.
    let mut result = String::with_capacity(content.len());
    let mut anon_depth: Vec<usize> = Vec::new(); // stack of brace depths
    let mut in_union = false; // true when the outermost anonymous block is a union

    for l in &lines {
        let trimmed = l.trim();
        // `struct __rte_packed_begin {` leaves a double space once the
        // macro is stripped; compare with runs of whitespace folded.
        let folded = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
        let packed_close = format!("}} {};", DPDK_PACKED_END);
        if folded == packed_close {
            if anon_depth.is_empty() {
                result.push_str("} __attribute__((packed));\n");
            } else if let Some(depth) = anon_depth.last_mut() {
                // A nested closer: just the wrapper's `};`.
                if *depth == 0 {
                    anon_depth.pop();
                    if anon_depth.is_empty() {
                        in_union = false;
                    }
                } else {
                    *depth -= 1;
                }
            }
            continue;
        }

        // Detect anonymous union/struct opener (no field name after {)
        if folded == "union {" || folded == "struct {" {
            if anon_depth.is_empty() {
                in_union = folded == "union {";
            }
            anon_depth.push(0);
            continue; // skip this line
        }

        // Track nested braces within anonymous blocks
        if !anon_depth.is_empty() {
            if trimmed.ends_with('{') {
                if let Some(depth) = anon_depth.last_mut() {
                    *depth += 1;
                }
            }
            // A closer may carry a trailing comment (`}; /* end ... */`).
            if folded == "};" || folded.starts_with("}; ") {
                if let Some(depth) = anon_depth.last_mut() {
                    if *depth == 0 {
                        anon_depth.pop(); // closing }; matches our anonymous wrapper
                        if anon_depth.is_empty() {
                            in_union = false;
                        }
                        continue;
                    }
                    *depth -= 1;
                }
            }

            // Within a union, drop non-bitfield field declarations.
            // Keep bitfields (contain ':') — they're the decomposition we want.
            // This prevents e.g. `uint8_t version_ihl;` and `uint8_t version:4;`
            // both appearing as sequential fields.
            if in_union && anon_depth.len() == 1 && anon_depth[0] == 0 {
                // Strip trailing inline comments before checking for ';'
                let stripped = if let Some(pos) = trimmed.find("/*") {
                    trimmed[..pos].trim()
                } else if let Some(pos) = trimmed.find("//") {
                    trimmed[..pos].trim()
                } else {
                    trimmed
                };
                let is_field = stripped.ends_with(';')
                    && !stripped.starts_with('#');
                let is_bitfield = stripped.contains(':');
                if is_field && !is_bitfield {
                    continue; // skip aggregate member like `uint8_t version_ihl;`
                }
            }
        }

        result.push_str(l);
        result.push('\n');
    }

    result
}

/// Load DPDK type mappings (uses KernelMappings schema with DPDK types).
pub fn load_dpdk_mappings() -> Result<KernelMappings> {
    type_mapping::load_dpdk_mappings(None)
}

/// Extract a ProtocolDef from a DPDK header file for a given struct.
pub fn extract_protocol(
    content: &str,
    struct_name: &str,
    file_path: &str,
) -> Result<Option<ProtocolDef>> {
    let preprocessed = preprocess_dpdk(content);

    let ks = match kernel::parse_kernel_struct(&preprocessed, struct_name)? {
        Some(ks) => ks,
        None => return Ok(None),
    };

    let mappings = load_dpdk_mappings()?;
    let fields = kernel::to_field_defs_with_content(&ks, &mappings, &preprocessed);
    let total_bits: u32 = fields
        .iter()
        .map(|f| f.offset_bits + f.size_bits)
        .max()
        .unwrap_or(0);
    let field_count = fields.len() as u32;

    Ok(Some(
        ProtocolDef::new(struct_name, total_bits)
            .with_fields(fields)
            .with_source(
                "dpdk",
                SourceInfo::new(struct_name)
                    .with_file(file_path)
                    .with_field_count(field_count)
                    .with_min_header_bytes(total_bits / 8),
            ),
    ))
}

/// Scan a DPDK net headers directory for all protocol struct definitions.
///
/// Returns `(struct_name, header_file)` pairs for each struct found.
pub fn scan_dpdk_dir(dir: &Path) -> Result<Vec<(String, String)>> {
    let net_dir = dir.join("lib").join("net");
    if !net_dir.exists() {
        return Ok(Vec::new());
    }

    let mut results = Vec::new();
    let struct_re = regex::Regex::new(r"struct\s+(\w*rte_\w+_hdr\w*)\s*\{")?;

    for entry in std::fs::read_dir(&net_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().map_or(true, |e| e != "h") {
            continue;
        }
        let file_name = path.file_name().unwrap().to_string_lossy().to_string();
        let content = std::fs::read_to_string(&path)?;
        let preprocessed = preprocess_dpdk(&content);

        for cap in struct_re.captures_iter(&preprocessed) {
            let struct_name = cap[1].to_string();
            results.push((struct_name, file_name.clone()));
        }
    }

    results.sort();
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DPDK_TCP: &str = r#"
struct __rte_packed_begin rte_tcp_hdr {
	rte_be16_t src_port;
	rte_be16_t dst_port;
	rte_be32_t sent_seq;
	rte_be32_t recv_ack;
	uint8_t  data_off;
	uint8_t  tcp_flags;
	rte_be16_t rx_win;
	rte_be16_t cksum;
	rte_be16_t tcp_urp;
} __rte_packed_end;
"#;

    const DPDK_IPV4: &str = r#"
struct __rte_aligned(2) __rte_packed_begin rte_ipv4_hdr {
	__extension__
	union {
		uint8_t version_ihl;
		struct {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
			uint8_t ihl:4;
			uint8_t version:4;
#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN
			uint8_t version:4;
			uint8_t ihl:4;
#endif
		};
	};
	uint8_t  type_of_service;
	rte_be16_t total_length;
	rte_be16_t packet_id;
	rte_be16_t fragment_offset;
	uint8_t  time_to_live;
	uint8_t  next_proto_id;
	rte_be16_t hdr_checksum;
	rte_be32_t src_addr;
	rte_be32_t dst_addr;
} __rte_packed_end;
"#;

    #[test]
    fn test_extract_dpdk_tcp() {
        let def = extract_protocol(DPDK_TCP, "rte_tcp_hdr", "rte_tcp.h")
            .unwrap()
            .unwrap();
        assert_eq!(def.fields.len(), 9);
        assert_eq!(def.min_header_bits, 160);
        assert_eq!(def.fields[0].name, "src_port");
        assert_eq!(def.fields[0].size_bits, 16);
        assert_eq!(def.fields[1].name, "dst_port");
    }

    #[test]
    fn test_extract_dpdk_ipv4() {
        let def = extract_protocol(DPDK_IPV4, "rte_ipv4_hdr", "rte_ip4.h")
            .unwrap()
            .unwrap();
        // Union aggregate member (version_ihl) should be dropped; only bitfields kept
        assert_eq!(def.fields.len(), 11, "expected 11 fields (no version_ihl), got {}", def.fields.len());
        assert_eq!(def.fields[0].name, "version");
        assert_eq!(def.fields[0].size_bits, 4);
        assert_eq!(def.fields[0].offset_bits, 0);
        assert_eq!(def.fields[1].name, "ihl");
        assert_eq!(def.fields[1].size_bits, 4);
        assert_eq!(def.min_header_bits, 160);
        // Check that src_addr and dst_addr are present
        assert!(def.fields.iter().any(|f| f.name == "src_addr"));
        assert!(def.fields.iter().any(|f| f.name == "dst_addr"));
        // version_ihl aggregate should NOT be present
        assert!(!def.fields.iter().any(|f| f.name == "version_ihl"));
    }

    #[test]
    fn test_preprocess_strips_macros() {
        let input = "struct __rte_packed_begin __rte_aligned(2) rte_foo {";
        let output = preprocess_dpdk(input);
        assert!(!output.contains("__rte_packed_begin"));
        assert!(!output.contains("__rte_aligned"));
        assert!(output.contains("struct"));
        assert!(output.contains("rte_foo"));
    }
}

#[cfg(test)]
mod union_layout_tests {
    use super::*;

    /// A DPDK-style bitfield union: whole container plus an anonymous
    /// struct of bitfields whose order follows RTE_BYTE_ORDER.
    fn union(container: &str, whole: &str, bitfields: &[(&str, u32)], next: &str) -> String {
        let mut out = String::new();
        out.push_str("\t__extension__\n\tunion {\n");
        out.push_str(&format!("\t\t{} {};\n", container, whole));
        out.push_str("\t\tstruct {\n#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN\n");
        for (n, w) in bitfields.iter().rev() {
            out.push_str(&format!("\t\t\t{} {}:{};\n", container, n, w));
        }
        out.push_str("#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN\n");
        for (n, w) in bitfields {
            out.push_str(&format!("\t\t\t{} {}:{};\n", container, n, w));
        }
        out.push_str("#endif\n\t\t};\n\t};\n");
        out.push_str(next);
        out
    }

    fn layout(header_body: &str, struct_name: &str) -> Vec<(String, u32, u32)> {
        let content = format!(
            "#include <stdint.h>\n#include <rte_byteorder.h>\nstruct __rte_packed_begin {} {{\n{}}} __rte_packed_end;\n",
            struct_name, header_body
        );
        let def = extract_protocol(&content, struct_name, "rte_test.h")
            .unwrap()
            .unwrap();
        def.fields
            .iter()
            .map(|f| (f.name.clone(), f.offset_bits, f.size_bits))
            .collect()
    }

    #[test]
    fn test_union_bitfield_shapes_lay_out_compactly() {
        // IPv4 shape: 8-bit container, two bitfields, then a byte.
        let v = layout(
            &union("uint8_t", "ab", &[("a", 4), ("b", 4)], "\tuint8_t x;\n"),
            "rte_t1",
        );
        assert_eq!(
            v,
            vec![("a".into(), 0, 4), ("b".into(), 4, 4), ("x".into(), 8, 8)],
            "{v:?}"
        );
        // EAP-TLS shape: 8-bit container, four bitfields, then a 32-bit field.
        let v = layout(
            &union(
                "uint8_t",
                "c",
                &[("r", 5), ("s", 1), ("m", 1), ("l", 1)],
                "\trte_be32_t x;\n",
            ),
            "rte_t2",
        );
        assert_eq!(
            v,
            vec![
                ("r".into(), 0, 5),
                ("s".into(), 5, 1),
                ("m".into(), 6, 1),
                ("l".into(), 7, 1),
                ("x".into(), 8, 32)
            ],
            "{v:?}"
        );
        // DCBX shape: 16-bit container, 7+9 bitfields, then a 3-byte array.
        let v = layout(
            &union("uint16_t", "c", &[("t", 7), ("l", 9)], "\tuint8_t x[3];\n"),
            "rte_t3",
        );
        assert_eq!(
            v,
            vec![("t".into(), 0, 7), ("l".into(), 7, 9), ("x".into(), 16, 24)],
            "{v:?}"
        );
        // A lone bitfield with a filler: whole byte, then a byte.
        let v = layout(
            &union(
                "uint8_t",
                "a_reserved_3",
                &[("a", 3), ("reserved_3", 5)],
                "\tuint8_t x;\n",
            ),
            "rte_t4",
        );
        assert_eq!(
            v,
            vec![("a".into(), 0, 3), ("reserved_3".into(), 3, 5), ("x".into(), 8, 8)],
            "{v:?}"
        );
    }
}


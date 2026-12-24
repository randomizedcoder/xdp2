//! Mutation operators for adversarial differential testing (Wireshark
//! upstream plan Phase 4): deterministic variants of a template packet.
//!
//! The four classes from the plan:
//! - `Truncate` — cut the packet at evenly spaced points (the classic
//!   "capture stops mid-packet" fuzz case).
//! - `Zero` — zero out a single byte at evenly spaced positions.
//! - `Length` — rewrite len/count/size fields to 0, ±1, and all-ones
//!   (the class that historically drives dissector OOB reads).
//! - `Bitflip` — flip one bit at evenly spaced positions.
//!
//! Everything is deterministic (evenly spaced positions, no RNG) so a
//! finding's repro pcap can be regenerated exactly. `mutations_for` is
//! pure byte-level work and needs no IR; `length_mutations` rewrites
//! parsed fields at their bit offsets.

use crate::packet_ir::LayerInstance;

/// Mutation classes (plan Phase 4 item 1), in `--mutate` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum MutationClass {
    Truncate,
    Zero,
    Length,
    Bitflip,
}

impl MutationClass {
    pub fn as_str(self) -> &'static str {
        match self {
            MutationClass::Truncate => "truncate",
            MutationClass::Zero => "zero",
            MutationClass::Length => "length",
            MutationClass::Bitflip => "bitflip",
        }
    }

    /// Parse a `--mutate` argument; `all` selects every class.
    pub fn parse(s: &str) -> Option<Vec<MutationClass>> {
        if s == "all" {
            return Some(vec![
                MutationClass::Truncate,
                MutationClass::Zero,
                MutationClass::Length,
                MutationClass::Bitflip,
            ]);
        }
        let class = match s {
            "truncate" => MutationClass::Truncate,
            "zero" => MutationClass::Zero,
            "length" => MutationClass::Length,
            "bitflip" => MutationClass::Bitflip,
            _ => return None,
        };
        Some(vec![class])
    }
}

/// One mutant: the class it came from, a human-readable detail, and the
/// mutated packet bytes.
#[derive(Clone, Debug)]
pub struct Mutation {
    pub class: MutationClass,
    /// What was done (e.g. "cut at byte 12", "len := 0 at bit 48")
    pub detail: String,
    pub data: Vec<u8>,
}

/// Evenly spaced indices over `[0, n)` — at most `cap` of them, always
/// including both ends when `n > 0`. Deterministic.
fn sample_positions(n: usize, cap: usize) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    if n <= cap {
        return (0..n).collect();
    }
    (0..cap)
        .map(|i| i * n / cap)
        .chain(std::iter::once(n - 1))
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Truncations of `data`: cut at evenly spaced points (including 0 and
/// `len - 1`). Never more than `cap` variants.
pub fn truncate_mutations(data: &[u8], cap: usize) -> Vec<Mutation> {
    let mut out = Vec::new();
    for cut in sample_positions(data.len(), cap) {
        out.push(Mutation {
            class: MutationClass::Truncate,
            detail: format!("cut at byte {}", cut),
            data: data[..cut].to_vec(),
        });
    }
    out
}

/// Single-byte zeros at evenly spaced positions, plus one variant zeroing
/// the middle half of the packet.
pub fn zero_mutations(data: &[u8], cap: usize) -> Vec<Mutation> {
    let mut out = Vec::new();
    for pos in sample_positions(data.len(), cap) {
        let mut d = data.to_vec();
        d[pos] = 0;
        out.push(Mutation {
            class: MutationClass::Zero,
            detail: format!("byte {} := 0x00", pos),
            data: d,
        });
    }
    // Zero the middle half in one go (drives length/offset math in
    // dissectors that handle a single zeroed byte fine).
    if data.len() >= 8 {
        let lo = data.len() / 4;
        let hi = data.len() - data.len() / 4;
        let mut d = data.to_vec();
        d[lo..hi].fill(0);
        out.push(Mutation {
            class: MutationClass::Zero,
            detail: format!("bytes {}..{} := 0x00 (middle half)", lo, hi),
            data: d,
        });
    }
    out.truncate(cap);
    out
}

/// Single-bit flips at evenly spaced byte positions; the flipped bit
/// rotates with the position so a run covers several bits.
pub fn bitflip_mutations(data: &[u8], cap: usize) -> Vec<Mutation> {
    let mut out = Vec::new();
    for (k, pos) in sample_positions(data.len(), cap).into_iter().enumerate() {
        let bit = (k * 3 + 1) % 8;
        let mut d = data.to_vec();
        d[pos] ^= 1 << bit;
        out.push(Mutation {
            class: MutationClass::Bitflip,
            detail: format!("bit {} of byte {}", bit, pos),
            data: d,
        });
    }
    out
}

/// Field names that carry a length/size/count semantic — the `Length`
/// mutation class targets these. Word-boundary matches on the
/// lowercase field name.
fn is_length_field(name: &str) -> bool {
    // contains_word lowercases and splits CamelCase itself — do NOT
    // pre-lowercase here (that would erase the "HeaderLength" boundary)
    ["len", "size", "count", "length"]
        .iter()
        .any(|w| contains_word(name, w))
}

/// `hay` contains `needle` as a whole word: splits on `_`, `-`, digits,
/// and CamelCase boundaries (lower→upper transitions) before comparing
/// lowercase — `ip_len` → ["ip", "len"], `HeaderLength` →
/// ["header", "length"], `udp-length` → ["udp", "length"].
fn contains_word(hay: &str, needle: &str) -> bool {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in hay.chars() {
        if c == '_' || c == '-' || c.is_ascii_digit() {
            if !cur.is_empty() {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
        } else if !cur.is_empty()
            && !cur.ends_with(|l: char| l.is_uppercase())
            && c.is_uppercase()
        {
            // lower→upper transition: start a new word ("HeaderLength")
            words.push(cur.to_ascii_lowercase());
            cur.clear();
            cur.push(c);
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        words.push(cur.to_ascii_lowercase());
    }
    words.iter().any(|w| w == needle)
}

/// Bit-level field write: set the `size_bits` bits starting at
/// `abs_bit` (absolute within `data`) to the low `size_bits` bits of
/// `value`, big-endian within the field. Returns false when the field
/// does not fit in `data`.
fn write_field_bits(data: &mut [u8], abs_bit: usize, size_bits: usize, value: u64) -> bool {
    if size_bits == 0 || size_bits > 64 {
        return false;
    }
    if abs_bit + size_bits > data.len() * 8 {
        return false;
    }
    for i in 0..size_bits {
        let bit = abs_bit + i;
        let v = (value >> (size_bits - 1 - i)) & 1;
        let mask = 1u8 << (7 - (bit % 8));
        if v == 1 {
            data[bit / 8] |= mask;
        } else {
            data[bit / 8] &= !mask;
        }
    }
    true
}

/// Length-field corruptions: for every parsed field with a
/// len/size/count name, rewrite it to 0, all-ones, original+1, and
/// original-1 (saturating) — the values that drive length-based loops
/// and offset math off the rails. At most `cap` variants.
pub fn length_mutations(
    data: &[u8],
    layers: &[LayerInstance],
    cap: usize,
) -> Vec<Mutation> {
    let mut out = Vec::new();
    for layer in layers {
        for fv in &layer.fields {
            if out.len() >= cap {
                return out;
            }
            if !is_length_field(&fv.name) || fv.size_bits == 0 || fv.size_bits > 64 {
                continue;
            }
            let abs_bit = layer.offset_bytes * 8 + fv.offset_bits as usize;
            let orig = match crate::packet_parser::raw_to_u64(&fv.raw.0) {
                Some(v) => v,
                None => continue,
            };
            let ones = if fv.size_bits >= 64 {
                u64::MAX
            } else {
                (1u64 << fv.size_bits) - 1
            };
            for (label, value) in [
                ("0", 0u64),
                ("all-ones", ones),
                ("orig+1", orig.saturating_add(1)),
                ("orig-1", orig.saturating_sub(1)),
            ] {
                if out.len() >= cap {
                    break;
                }
                let mut d = data.to_vec();
                if !write_field_bits(&mut d, abs_bit, fv.size_bits as usize, value) {
                    continue;
                }
                if d == data {
                    continue; // value unchanged (e.g. orig was 0)
                }
                out.push(Mutation {
                    class: MutationClass::Length,
                    detail: format!("{} := {} (bit {}, {} bits)", fv.name, label, abs_bit, fv.size_bits),
                    data: d,
                });
            }
        }
    }
    out
}

/// All byte-level mutations (`Truncate`, `Zero`, `Bitflip`), each capped
/// at `cap_per_class`. The `Length` class is separate — it needs the
/// parsed layers.
pub fn byte_mutations(data: &[u8], cap_per_class: usize) -> Vec<Mutation> {
    let mut out = truncate_mutations(data, cap_per_class);
    out.extend(zero_mutations(data, cap_per_class));
    out.extend(bitflip_mutations(data, cap_per_class));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_positions_covers_ends_and_caps() {
        assert_eq!(sample_positions(0, 4), Vec::<usize>::new());
        assert_eq!(sample_positions(3, 8), vec![0, 1, 2]);
        let pos = sample_positions(100, 4);
        assert!(pos.len() <= 5);
        assert_eq!(pos.first(), Some(&0));
        assert_eq!(pos.last(), Some(&99));
        assert!(pos.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn truncate_cuts_shorter_only() {
        let data = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let m = truncate_mutations(&data, 4);
        assert!(!m.is_empty());
        for m in &m {
            assert_eq!(m.class, MutationClass::Truncate);
            assert!(m.data.len() < data.len());
            assert_eq!(&m.data[..], &data[..m.data.len()]);
        }
        // cap respected
        assert!(m.len() <= 5);
    }

    #[test]
    fn zero_flips_one_byte() {
        let data = vec![0xFFu8; 16];
        let m = zero_mutations(&data, 4);
        assert!(!m.is_empty());
        let single: Vec<_> = m
            .iter()
            .filter(|m| !m.detail.contains("middle half"))
            .collect();
        assert!(!single.is_empty());
        for m in &single {
            let diff = m
                .data
                .iter()
                .zip(data.iter())
                .filter(|(a, b)| a != b)
                .count();
            assert_eq!(diff, 1);
        }
    }

    #[test]
    fn bitflip_changes_one_bit() {
        let data = vec![0xAAu8; 16];
        let m = bitflip_mutations(&data, 6);
        assert!(!m.is_empty());
        for m in &m {
            let mut diff_bits = 0usize;
            for (a, b) in m.data.iter().zip(data.iter()) {
                diff_bits += (a ^ b).count_ones() as usize;
            }
            assert_eq!(diff_bits, 1);
            assert_eq!(m.data.len(), data.len());
        }
    }

    #[test]
    fn length_field_name_matching() {
        assert!(is_length_field("ip_len"));
        assert!(is_length_field("payload_len"));
        assert!(is_length_field("len"));
        assert!(is_length_field("HeaderLength"));
        assert!(is_length_field("frag_count"));
        assert!(is_length_field("udp-length"));
        assert!(!is_length_field("lens_flange")); // "lens" is not "len"
        assert!(!is_length_field("src_port"));
        assert!(!is_length_field("vendor_defined"));
    }

    #[test]
    fn write_field_bits_packs_big_endian() {
        // 16-bit BE write at bit 8 (byte 1)
        let mut d = vec![0x00, 0x00, 0x00];
        assert!(write_field_bits(&mut d, 8, 16, 0xABCD));
        assert_eq!(d, vec![0x00, 0xAB, 0xCD]);
        // unaligned 4-bit write at bit 4: high nibble of byte 0
        let mut d = vec![0x00];
        assert!(write_field_bits(&mut d, 4, 4, 0b1010));
        assert_eq!(d, vec![0x0A]);
        // out of range → false, no write
        let mut d = vec![0x00];
        assert!(!write_field_bits(&mut d, 8, 8, 1));
        assert_eq!(d, vec![0x00]);
    }

    #[test]
    fn length_mutations_rewrite_parsed_field() {
        use crate::packet_ir::{FieldValue, HexBytes, LayerInstance};
        let data = vec![0x45, 0x00, 0x00, 0x28, 0xAB, 0xCD, 0xEF, 0x01];
        // IPv4-like: "ip_len" at bit offset 16, 16 bits, value 0x0028
        let layer = LayerInstance {
            protocol: "IPv4".into(),
            dissector: None,
            offset_bytes: 0,
            len_bytes: data.len(),
            fields: vec![FieldValue {
                name: "ip_len".into(),
                offset_bits: 16,
                size_bits: 16,
                raw: HexBytes(vec![0x00, 0x28]),
                value: None,
                show: None,
            }],
            raw: HexBytes(data.clone()),
        };
        let m = length_mutations(&data, &[layer], 8);
        assert!(!m.is_empty());
        let zero = m.iter().find(|m| m.detail.contains(":= 0")).unwrap();
        assert_eq!(zero.data[2], 0x00);
        assert_eq!(zero.data[3], 0x00);
        assert_eq!(&zero.data[..2], &[0x45, 0x00]); // untouched bytes
        let ones = m.iter().find(|m| m.detail.contains("all-ones")).unwrap();
        assert_eq!(ones.data[2], 0xFF);
        assert_eq!(ones.data[3], 0xFF);
    }

    #[test]
    fn class_parse() {
        assert_eq!(
            MutationClass::parse("all"),
            Some(vec![
                MutationClass::Truncate,
                MutationClass::Zero,
                MutationClass::Length,
                MutationClass::Bitflip
            ])
        );
        assert_eq!(
            MutationClass::parse("zero"),
            Some(vec![MutationClass::Zero])
        );
        assert_eq!(MutationClass::parse("nonsense"), None);
    }
}

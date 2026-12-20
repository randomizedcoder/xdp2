//! `framing`: generated-vs-corpus framing comparison — validation
//! approach #5 ([docs/validation.md](validation.md)).
//!
//! For every curated protocol that has both a **generated** pcap (the same
//! template-first path `validate` uses) and **corpus** captures containing
//! its tshark layer, compare the layer chain (encapsulation framing) of the
//! generated packet against the chains tshark saw in real traffic:
//!
//! ```text
//! generated: frame → eth → ip → udp → vrrp
//! corpus:    frame → eth → ip → udp → vrrp      (exact)
//! corpus:    frame → eth → vlan → ip → vrrp      (shared suffix "ip vrrp")
//! ```
//!
//! The claim being tested ([validation.md](validation.md) #5): *our
//! generated packets are structurally valid — same framing as real
//! traffic*. Value agreement is explicitly out of scope (approaches #1–#4
//! cover it); only the encapsulation chain is compared.
//!
//! Layer names are normalized (`geninfo` and `_ws.*` pseudo-layers dropped,
//! tshark names mapped to canonical where the name table knows them) before
//! comparison, so a chain like `eth/ip/tcp` matches `Ethernet/IPv4/TCP`.
//!
//! This is a report (like `pcap-coverage`), not a gate: framing differences
//! are expected wherever a template wraps a protocol in a convenient
//! encapsulation the corpus capture used a different one for.

use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::{discovery::{self, DiscoveryState, TierFilter}, extractors, generator, name_mapping, SourcePaths};

use super::helpers::{build_proto_map, build_rich_ir};

// ── Tiers ────────────────────────────────────────────────────────────────────

/// Relationship between a generated chain and the corpus chains.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FramingTier {
    /// The generated chain equals a corpus chain
    Exact,
    /// A corpus chain ends with the whole generated chain (real traffic adds
    /// outer encapsulation: vlan, tunnels, ...)
    CorpusOuter,
    /// The generated chain ends with a whole corpus chain (we add outer
    /// encapsulation the real capture lacks)
    GeneratedOuter,
    /// Shared suffix of at least 2 layers (target + >=1 real parent)
    Partial,
    /// Only the target layer itself matches
    Diff,
    /// tshark did not dissect the target in our generated pcap
    NoLayer,
    /// The target never appears in the corpus PDMLs for its labels
    NoCorpusLayer,
}

impl FramingTier {
    /// Rank for picking the best tier across chain pairs (higher = better).
    fn rank(self) -> u8 {
        match self {
            FramingTier::Exact => 5,
            FramingTier::CorpusOuter | FramingTier::GeneratedOuter => 4,
            FramingTier::Partial => 3,
            FramingTier::Diff => 2,
            FramingTier::NoCorpusLayer => 1,
            FramingTier::NoLayer => 0,
        }
    }
    fn label(self) -> &'static str {
        match self {
            FramingTier::Exact => "exact",
            FramingTier::CorpusOuter => "corpus_outer",
            FramingTier::GeneratedOuter => "generated_outer",
            FramingTier::Partial => "partial",
            FramingTier::Diff => "diff",
            FramingTier::NoLayer => "no_layer",
            FramingTier::NoCorpusLayer => "no_corpus_layer",
        }
    }
}

// ── Chain helpers ────────────────────────────────────────────────────────────

/// Drop pseudo-layers and map tshark names to canonical where known, so
/// chains compare consistently (`eth` == `Ethernet`, `ip` == `IPv4`).
/// `geninfo` is tshark's frame metadata, `_ws.*` its expert-info
/// pseudo-protocols, and `fake-field-wrapper` the synthetic encapsulation
/// tcp reassembly adds around reassembled payloads — none of them are
/// real wire framing.
fn normalize_chain(chain: &[String]) -> Vec<String> {
    chain
        .iter()
        .filter(|n| {
            n.as_str() != "geninfo"
                && n.as_str() != "fake-field-wrapper"
                && !n.starts_with("_ws.")
        })
        .map(|n| {
            name_mapping::find_by_tshark_name(n)
                .map(|p| p.canonical.to_string())
                .unwrap_or_else(|| n.to_lowercase())
        })
        .collect()
}

/// The sub-chain of a packet's layers up to and including the first
/// occurrence of `target` (`None` when the target never appears).
fn chain_to_target(names: &[String], target: &str) -> Option<Vec<String>> {
    let pos = names.iter().position(|n| n == target)?;
    Some(names[..=pos].to_vec())
}

/// Length of the longest common suffix of `a` and `b` (0 when they share no
/// trailing element — the empty chain equals everything, so 0 means "nothing
/// matched at all" and len(a)+len(b) can't both be 0 here).
fn longest_common_suffix(a: &[String], b: &[String]) -> usize {
    let mut n = 0;
    while n < a.len() && n < b.len() && a[a.len() - 1 - n] == b[b.len() - 1 - n] {
        n += 1;
    }
    n
}

/// Classify one (generated, corpus) chain pair.
fn classify_pair(gen: &[String], corpus: &[String]) -> FramingTier {
    if gen == corpus {
        return FramingTier::Exact;
    }
    let shared = longest_common_suffix(gen, corpus);
    if shared == gen.len() {
        // corpus chain = generated chain + outer layers
        FramingTier::CorpusOuter
    } else if shared == corpus.len() {
        // generated chain = corpus chain + outer layers
        FramingTier::GeneratedOuter
    } else if shared >= 2 {
        FramingTier::Partial
    } else {
        FramingTier::Diff
    }
}

/// Best tier across every (generated, corpus) chain pair, with the pair that
/// produced it. `None` when the corpus has no chain for the layer at all.
fn classify(gen_chains: &[&[String]], corpus_chains: &[&[String]]) -> Option<(FramingTier, usize, usize)> {
    let mut best: Option<(FramingTier, usize, usize)> = None;
    for (gi, g) in gen_chains.iter().enumerate() {
        for (ci, c) in corpus_chains.iter().enumerate() {
            let t = classify_pair(g, c);
            if best.is_none() || t.rank() > best.unwrap().0.rank() {
                best = Some((t, gi, ci));
            }
        }
    }
    best
}

// ── Corpus access ────────────────────────────────────────────────────────────

/// Parsed corpus PDML cache: label → per-packet layer chains (normalized).
struct CorpusChains {
    corpus_dir: PathBuf,
    /// label → raw layer chains per packet
    cache: BTreeMap<String, Vec<Vec<String>>>,
    summary: BTreeMap<String, Vec<String>>,
}

impl CorpusChains {
    fn load() -> Option<Self> {
        // `PROTO_AUDIT_PCAP_CORPUS` points at the corpus derivation's `pdml/`
        // directory (see the proto-audit wrapper); the summary sits one level up.
        let corpus_dir = std::env::var("PROTO_AUDIT_PCAP_CORPUS").ok()?;
        let summary_path = Path::new(&corpus_dir).parent()?.join("corpus_summary.json");
        let data = std::fs::read_to_string(&summary_path).ok()?;
        let summary: serde_json::Value = serde_json::from_str(&data).ok()?;
        let mut protos = BTreeMap::new();
        if let Some(protocols) = summary.get("protocols").and_then(|p| p.as_object()) {
            for (dissector, info) in protocols {
                let pcaps: Vec<String> = info
                    .get("pcaps")
                    .and_then(|p| p.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                protos.insert(dissector.clone(), pcaps);
            }
        }
        Some(Self {
            corpus_dir: PathBuf::from(corpus_dir),
            cache: BTreeMap::new(),
            summary: protos,
        })
    }

    /// Corpus capture labels containing `layer` (bounded by `max_labels`).
    fn labels_for(&self, layer: &str, max_labels: usize) -> Vec<String> {
        self.summary
            .get(layer)
            .map(|ls| ls.iter().take(max_labels).cloned().collect())
            .unwrap_or_default()
    }

    /// Parse a capture once; return its per-packet chains (raw layer names).
    fn packet_chains(&mut self, label: &str) -> &[Vec<String>] {
        if !self.cache.contains_key(label) {
            let path = self.corpus_dir.join(format!("{}.xml", label));
            let chains = std::fs::read_to_string(&path)
                .ok()
                .and_then(|xml| extractors::tshark::parse_pdml(&xml).ok())
                .map(|packets| {
                    packets
                        .iter()
                        .map(|protos| {
                            protos
                                .iter()
                                .map(|p| p.name.clone())
                                .collect::<Vec<String>>()
                        })
                        .collect::<Vec<Vec<String>>>()
                })
                .unwrap_or_default();
            self.cache.insert(label.to_string(), chains);
        }
        &self.cache[label]
    }

    /// Every corpus chain (normalized) containing `layer`, labeled by the
    /// capture it came from. Owned data so this fits behind a shared lock.
    fn target_chains(&mut self, labels: &[String], layer: &str) -> Vec<(Vec<String>, String)> {
        let mut out = Vec::new();
        for label in labels {
            for names in self.packet_chains(label) {
                if let Some(c) = chain_to_target(names, layer) {
                    out.push((normalize_chain(&c), label.clone()));
                }
            }
        }
        out
    }
}

/// One unit of framing work: the corpus labels are resolved serially (a
/// single summary read) so the parallel pass only pays the per-protocol
/// IR build and tshark run.
struct FramingWork {
    protocol: String,
    /// Candidate layer names (validate resolution order); the first one
    /// present in the generated PDML is the compared layer
    candidates: Vec<String>,
}

// ── Report ───────────────────────────────────────────────────────────────────

/// Per-protocol framing verdict.
#[derive(Serialize)]
pub(crate) struct FramingResult {
    pub(crate) protocol: String,
    /// The tshark layer name compared
    pub(crate) layer: String,
    pub(crate) tier: FramingTier,
    /// Number of trailing layers shared with the best corpus chain
    pub(crate) shared_suffix: usize,
    /// The generated chain (normalized)
    pub(crate) generated_chain: Vec<String>,
    /// The best-matching corpus chain (normalized)
    pub(crate) corpus_chain: Vec<String>,
    /// The corpus capture the best chain came from
    pub(crate) corpus_label: String,
}

#[derive(Serialize)]
pub(crate) struct FramingReport {
    pub(crate) compared: usize,
    /// Curated protocols with corpus captures but no generation path
    pub(crate) skipped_no_generation: usize,
    pub(crate) tiers: BTreeMap<String, usize>,
    pub(crate) protocols: Vec<FramingResult>,
}

/// Candidate layer names for a protocol, in `validate`'s resolution
/// order: the name-table entry, then the tails of decode-as hints, then
/// the PDML alias (deduplicated).
fn layer_candidates(proto: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(n) = name_mapping::find_by_canonical(proto) {
        if let Some(t) = n.tshark {
            out.push(t.to_string());
        }
    }
    for h in extractors::tshark::decode_as_hints(proto) {
        if let Some(t) = h.rsplit(',').next() {
            if !out.iter().any(|c| c == t) {
                out.push(t.to_string());
            }
        }
    }
    if let Some(alias) = extractors::tshark::pdml_name_alias(proto) {
        if !out.iter().any(|c| c == alias) {
            out.push(alias.to_string());
        }
    }
    out
}

/// The candidate layer actually present in the generated PDML (the first
/// that appears in any packet — `validate` resolves the same way, so a
/// protocol whose name-table layer never dissects still validates through
/// its decode-as tail, e.g. RTP_OPUS -> "rtp", GRE_WCCPv2 -> "gre").
fn resolve_layer(gen_raw: &[Vec<String>], candidates: &[String]) -> Option<String> {
    candidates
        .iter()
        .find(|c| {
            gen_raw
                .iter()
                .any(|names| names.iter().any(|n| n == *c))
        })
        .cloned()
}

/// Run tshark on the generated pcap for `proto` (template-first, the same
/// path `validate` uses) and return every packet's layer-name chains.
fn generated_chains(
    proto: &str,
    paths: &SourcePaths,
    discovery_state: &DiscoveryState,
) -> Result<Vec<Vec<String>>> {
    let protocol_def = build_rich_ir(proto, paths)?;
    let proto_map = build_proto_map(proto, paths, discovery_state);
    let pcap_output =
        generator::generate_pcap_with_discovery(&protocol_def, &proto_map, discovery_state)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
    let tmp = std::env::temp_dir().join(format!("proto-audit-framing-{}.pcap", proto));
    std::fs::write(&tmp, &pcap_output.pcap_bytes)?;
    let hints = extractors::tshark::decode_as_hints(proto);
    let hint_refs: Vec<&str> = hints.iter().map(|s| *s).collect();
    let xml = extractors::tshark::run_tshark_with_hints(&tmp, &paths.tshark_bin, 1, &hint_refs)?;
    let _ = std::fs::remove_file(&tmp);
    let packets = extractors::tshark::parse_pdml(&xml)?;
    Ok(packets
        .iter()
        .map(|protos| {
            protos
                .iter()
                .map(|p| p.name.clone())
                .collect::<Vec<String>>()
        })
        .collect())
}

pub(crate) fn cmd_framing(
    proto_filter: Option<&str>,
    tier: &str,
    max_labels: usize,
    jobs: usize,
    output: Option<&Path>,
    json: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let tier_filter = TierFilter::from_str(tier);
    let discovery_state = DiscoveryState::load_from_env();

    let mut corpus = CorpusChains::load().context(
        "framing needs the corpus (set PROTO_AUDIT_PCAP_CORPUS to the pcap-corpus path)",
    )?;
    eprintln!("corpus: {} dissectors with captures", corpus.summary.len());

    // Candidate set: curated protocols with a routable generation path
    let candidates: Vec<String> = if let Some(p) = proto_filter {
        vec![p.to_string()]
    } else {
        discovery::all_protocols(&discovery_state)
            .iter()
            .filter(|(_, dp)| tier_filter.matches(dp.tier))
            .filter(|(name, _)| generator::stack_route_for(name).is_some())
            .map(|(name, _)| name.clone())
            .collect()
    };

    // Serial preparation: resolve the tshark layer name and the corpus
    // labels per protocol (cheap summary lookups); protocols without a
    // layer name or without corpus captures are not comparable.
    let mut work: Vec<FramingWork> = Vec::new();
    for proto in &candidates {
        let layers = layer_candidates(proto);
        if layers.is_empty() {
            // No tshark layer name at all — not comparable (mostly the
            // no-dissector protocols; validate-all already tracks them)
            continue;
        }
        if !layers
            .iter()
            .any(|l| !corpus.labels_for(l, 1).is_empty())
        {
            // No candidate layer has a corpus capture
            continue;
        }
        work.push(FramingWork {
            protocol: proto.clone(),
            candidates: layers,
        });
    }
    eprintln!("comparing {} protocols ({} with corpus captures)...", candidates.len(), work.len());

    // Parallel pass: the per-protocol cost is dominated by the rich-IR
    // build (source extraction) plus a tshark run; the corpus cache is
    // shared behind a lock (each capture parses once).
    use rayon::prelude::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    let corpus = Arc::new(Mutex::new(corpus));
    let done = AtomicUsize::new(0);
    let workers = jobs.max(1).min(32);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .expect("failed to build rayon thread pool");

    let verdicts: Vec<Option<FramingResult>> = pool.install(|| {
        work.par_iter()
            .map(|w| {
                let r = framing_one(w, &*corpus, max_labels, paths, &discovery_state);
                let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                eprint!("\r  [{}/{}] {}...", n, work.len(), w.protocol);
                r
            })
            .collect()
    });
    eprintln!("\r  done.{}", " ".repeat(40));

    // Protocols whose generation failed outright are skipped (validate-all
    // already tracks generation errors separately)
    let skipped_no_generation = verdicts.iter().filter(|v| v.is_none()).count();
    let mut results: Vec<FramingResult> = verdicts.into_iter().flatten().collect();
    results.sort_by(|a, b| a.protocol.cmp(&b.protocol));
    let mut tiers: BTreeMap<String, usize> = BTreeMap::new();
    for r in &results {
        *tiers.entry(r.tier.label().to_string()).or_insert(0) += 1;
    }

    let compared = results.len();
    // Deterministic tier order in reports
    let tier_order = [
        FramingTier::Exact,
        FramingTier::CorpusOuter,
        FramingTier::GeneratedOuter,
        FramingTier::Partial,
        FramingTier::Diff,
        FramingTier::NoLayer,
        FramingTier::NoCorpusLayer,
    ];
    let mut ordered = BTreeMap::new();
    for t in tier_order {
        if let Some(n) = tiers.get(t.label()) {
            ordered.insert(t.label().to_string(), *n);
        }
    }

    let report = FramingReport {
        compared,
        skipped_no_generation,
        tiers: ordered,
        protocols: results,
    };

    if let Some(path) = output {
        std::fs::write(path, serde_json::to_string_pretty(&report)?)?;
        eprintln!("  report written to {}", path.display());
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("\nGenerated vs corpus framing (validation approach #5)");
        println!("  compared:          {} protocols", compared);
        println!("  skipped (no gen):  {}", skipped_no_generation);
        for (t, n) in &report.tiers {
            println!("  {:<16}  {:>3}", t, n);
        }
        println!("\n  exact / corpus_outer / generated_outer = structurally valid");
    }

    Ok(())
}

/// Compare one protocol's generated framing against the corpus. `None`
/// when the generated pcap cannot be produced at all (skipped).
fn framing_one(
    w: &FramingWork,
    corpus: &std::sync::Mutex<CorpusChains>,
    max_labels: usize,
    paths: &SourcePaths,
    discovery_state: &DiscoveryState,
) -> Option<FramingResult> {
    // Generated side: tshark on our pcap (template-first)
    let gen_raw = generated_chains(&w.protocol, paths, discovery_state).ok()?;
    // The compared layer: the first candidate actually present in our
    // PDML (validate's own resolution), so e.g. RTP_OPUS compares its
    // rtp chain, not the opus payload layer tshark never dissects
    let layer = resolve_layer(&gen_raw, &w.candidates)
        .unwrap_or_else(|| w.candidates[0].clone());
    let gen_chains: Vec<Vec<String>> = gen_raw
        .iter()
        .filter_map(|names| chain_to_target(names, &layer))
        .map(|c| normalize_chain(&c))
        .collect();

    // Corpus side: chains containing the layer, labeled by capture
    let corpus_pairs = if gen_chains.is_empty() {
        // No layer to compare — keep the corpus side empty (NoLayer)
        Vec::new()
    } else {
        let mut c = corpus.lock().unwrap();
        let labels = c.labels_for(&layer, max_labels);
        c.target_chains(&labels, &layer)
    };

    let (tier, gen_idx, corpus_idx) = if gen_chains.is_empty() {
        // Our pcap was generated but tshark never dissected the target
        (FramingTier::NoLayer, 0, 0)
    } else if corpus_pairs.is_empty() {
        (FramingTier::NoCorpusLayer, 0, 0)
    } else {
        let corpus_chains: Vec<&[String]> =
            corpus_pairs.iter().map(|(c, _)| c.as_slice()).collect();
        let gen_refs: Vec<&[String]> =
            gen_chains.iter().map(|g| g.as_slice()).collect();
        match classify(&gen_refs, &corpus_chains) {
            Some(best) => best,
            None => (FramingTier::NoCorpusLayer, 0, 0),
        }
    };
    let shared_suffix = if gen_chains.is_empty() || corpus_pairs.is_empty() {
        0
    } else {
        longest_common_suffix(&gen_chains[gen_idx], &corpus_pairs[corpus_idx].0)
    };
    Some(FramingResult {
        protocol: w.protocol.clone(),
        layer,
        tier,
        shared_suffix,
        generated_chain: gen_chains.get(gen_idx).cloned().unwrap_or_default(),
        corpus_chain: corpus_pairs
            .get(corpus_idx)
            .map(|(c, _)| c.clone())
            .unwrap_or_default(),
        corpus_label: corpus_pairs
            .get(corpus_idx)
            .map(|(_, l)| l.clone())
            .unwrap_or_default(),
    })
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn common_suffix_length() {
        let a = chain(&["frame", "eth", "ip", "udp", "vrrp"]);
        let b = chain(&["frame", "eth", "ip", "udp", "vrrp"]);
        assert_eq!(longest_common_suffix(&a, &b), 5);
        let c = chain(&["frame", "eth", "vlan", "ip", "udp", "vrrp"]);
        assert_eq!(longest_common_suffix(&a, &c), 3); // ip, udp, vrrp
        let d = chain(&["frame", "eth", "ip", "tcp"]);
        assert_eq!(longest_common_suffix(&a, &d), 0); // vrrp != tcp
        assert_eq!(longest_common_suffix(&chain(&[]), &chain(&["x"])), 0);
    }

    #[test]
    fn pair_tiers() {
        let gen = chain(&["frame", "eth", "ip", "udp", "vrrp"]);
        // exact
        assert_eq!(
            classify_pair(&gen, &chain(&["frame", "eth", "ip", "udp", "vrrp"])),
            FramingTier::Exact
        );
        // corpus adds outer encapsulation: the generated chain IS the
        // corpus tail (e.g. real traffic tunneled through GRE)
        assert_eq!(
            classify_pair(
                &chain(&["eth", "ip", "udp", "vrrp"]),
                &chain(&["frame", "eth", "gre", "eth", "ip", "udp", "vrrp"])
            ),
            FramingTier::CorpusOuter
        );
        // generated adds outer encapsulation the corpus lacks
        assert_eq!(
            classify_pair(
                &chain(&["frame", "eth", "gre", "eth", "ip", "udp", "vrrp"]),
                &chain(&["eth", "ip", "udp", "vrrp"])
            ),
            FramingTier::GeneratedOuter
        );
        // shared middle (ip, udp, vrrp) but neither is a suffix of the other
        assert_eq!(
            classify_pair(
                &gen,
                &chain(&["frame", "eth", "vlan", "ip", "udp", "vrrp"])
            ),
            FramingTier::Partial
        );
        // only the target layer itself agrees
        assert_eq!(
            classify_pair(
                &chain(&["frame", "eth", "ip", "vrrp"]),
                &chain(&["frame", "eth", "vrrp"])
            ),
            FramingTier::Diff
        );
    }

    #[test]
    fn best_pair_wins() {
        let gen = chain(&["frame", "eth", "ip", "udp", "vrrp"]);
        let corpus = vec![
            chain(&["frame", "eth", "vrrp"]),              // diff
            chain(&["frame", "eth", "ip", "udp", "vrrp"]), // exact
        ];
        let (tier, _, _) = classify(
            &[gen.as_slice()],
            &corpus.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(tier, FramingTier::Exact);
    }

    #[test]
    fn normalize_maps_known_layers_and_drops_pseudo() {
        let raw = chain(&["geninfo", "frame", "_ws.malformed", "fake-field-wrapper", "eth", "ip", "tcp"]);
        let norm = normalize_chain(&raw);
        // geninfo, _ws.* and fake-field-wrapper dropped; eth/ip/tcp map to
        // canonical names
        assert_eq!(norm[0], "frame");
        assert_eq!(norm[1], "Ethernet");
        assert_eq!(norm[2], "IPv4");
        assert_eq!(norm[3], "TCP");
        // unknown layers survive, lowercased
        let raw2 = chain(&["Frame", "FancyEncap"]);
        let norm2 = normalize_chain(&raw2);
        assert_eq!(norm2, chain(&["frame", "fancyencap"]));
    }

    #[test]
    fn chain_stops_at_first_target_occurrence() {
        let names = chain(&["frame", "eth", "ip", "ip", "icmp"]);
        let c = chain_to_target(&names, "ip").unwrap();
        assert_eq!(c, chain(&["frame", "eth", "ip"]));
        assert!(chain_to_target(&names, "vrrp").is_none());
    }

    #[test]
    fn framing_tier_labels_and_rank() {
        assert!(FramingTier::Exact.rank() > FramingTier::CorpusOuter.rank());
        assert_eq!(FramingTier::CorpusOuter.rank(), FramingTier::GeneratedOuter.rank());
        assert!(FramingTier::GeneratedOuter.rank() > FramingTier::Partial.rank());
        assert!(FramingTier::Partial.rank() > FramingTier::Diff.rank());
        assert_eq!(FramingTier::Exact.label(), "exact");
        assert_eq!(FramingTier::NoCorpusLayer.label(), "no_corpus_layer");
    }

    #[test]
    fn layer_candidates_follow_validate_resolution_order() {
        // RTP_OPUS: name-table entry "opus" first, then the decode-as tail
        let c = layer_candidates("RTP_OPUS");
        assert_eq!(c[0], "opus");
        assert!(c.contains(&"rtp".to_string()));
        // GRE_WCCPv2: name-table "wccp", alias "gre"
        let c = layer_candidates("GRE_WCCPv2");
        assert_eq!(c[0], "wccp");
        assert!(c.contains(&"gre".to_string()));
    }

    #[test]
    fn resolve_layer_picks_first_present_candidate() {
        let gen = vec![chain(&["frame", "eth", "ip", "udp", "rtp"])];
        // opus absent, rtp present -> resolves rtp (validate's fallback:
        // the opus payload layer needs SDP negotiation)
        let cands = vec!["opus".to_string(), "rtp".to_string()];
        assert_eq!(resolve_layer(&gen, &cands).as_deref(), Some("rtp"));
        // first candidate present wins even if a later one also is
        let both = vec!["rtp".to_string(), "udp".to_string()];
        assert_eq!(resolve_layer(&gen, &both).as_deref(), Some("rtp"));
        // nothing present -> None (NoLayer)
        let none = vec!["opus".to_string(), "dns".to_string()];
        assert!(resolve_layer(&gen, &none).is_none());
    }
}

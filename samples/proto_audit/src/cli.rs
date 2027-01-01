//! CLI argument definitions for proto-audit.
//!
//! Contains the clap-derived `Cli`, `SourcePaths`, and `Commands` types.
//! Separated from `main.rs` to keep the entry point focused on dispatch.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "proto-audit")]
#[command(about = "Multi-source protocol definition audit & generation tool")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Common source path options shared by compare, audit, and extract.
#[derive(clap::Args, Clone, Default)]
pub(crate) struct SourcePaths {
    /// Path to XDP2 proto_defs directory
    #[arg(long, env = "PROTO_AUDIT_PROTO_DEFS_DIR")]
    pub(crate) proto_defs_dir: Option<PathBuf>,

    /// Path to kernel source tree (include/ + drivers/net/ + net/)
    #[arg(long, env = "PROTO_AUDIT_KERNEL_SRC")]
    pub(crate) kernel_src: Option<PathBuf>,

    /// Path to DPDK net headers (lib/net/*.h packed protocol structs)
    #[arg(long, env = "PROTO_AUDIT_DPDK_SRC")]
    pub(crate) dpdk_src: Option<PathBuf>,
    /// Hand-written DPDK header to compare in place of the generated
    /// scaffold (cross-gen --target dpdk)
    #[arg(long)]
    pub(crate) dpdk_header: Option<PathBuf>,

    /// Path to nDPI headers (ndpi_typedefs.h packed protocol structs)
    #[arg(long, env = "PROTO_AUDIT_NDPI_SRC")]
    pub(crate) ndpi_src: Option<PathBuf>,

    /// Path to pppd source (PPP control protocol headers and constants)
    #[arg(long, env = "PROTO_AUDIT_PPPD_SRC")]
    pub(crate) pppd_src: Option<PathBuf>,

    /// Path to rdma-core headers (libibverbs/libibmad IB protocol structs)
    #[arg(long, env = "PROTO_AUDIT_RDMA_SRC")]
    pub(crate) rdma_src: Option<PathBuf>,

    /// Path to pcap file (for tshark)
    #[arg(long, env = "PROTO_AUDIT_PCAP")]
    pub(crate) pcap: Option<PathBuf>,

    /// Path to scapy_dump.py helper
    #[arg(long, env = "PROTO_AUDIT_SCAPY_HELPER")]
    pub(crate) scapy_helper: Option<PathBuf>,

    /// Path to the curated spec files (specs/*.md; used by
    /// `generate --family` for the opcode tables)
    #[arg(long, env = "PROTO_AUDIT_SPECS_DIR")]
    pub(crate) specs_dir: Option<PathBuf>,

    /// Python binary
    #[arg(long, env = "PROTO_AUDIT_PYTHON", default_value = "python3")]
    pub(crate) python: String,

    /// tshark binary
    #[arg(long, env = "PROTO_AUDIT_TSHARK_BIN", default_value = "tshark")]
    pub(crate) tshark_bin: String,

    /// Path to etherparse source tree
    #[arg(long, env = "PROTO_AUDIT_ETHERPARSE_SRC")]
    pub(crate) etherparse_src: Option<PathBuf>,

    /// Path to libpcap source tree
    #[arg(long, env = "PROTO_AUDIT_LIBPCAP_SRC")]
    pub(crate) libpcap_src: Option<PathBuf>,

    /// Path to Kaitai Struct formats directory
    #[arg(long, env = "PROTO_AUDIT_KAITAI_DIR")]
    pub(crate) kaitai_dir: Option<PathBuf>,

    /// Path to Suricata Rust source directory
    #[arg(long, env = "PROTO_AUDIT_SURICATA_DIR")]
    pub(crate) suricata_dir: Option<PathBuf>,

    /// Path to OMI c-structs source tree
    #[arg(long, env = "PROTO_AUDIT_OMI_CSTRUCTS_DIR")]
    pub(crate) omi_cstructs_dir: Option<PathBuf>,

    /// Path to OMI Wireshark Lua dissector tree (root of `wireshark-lua` repo).
    /// When set alongside `omi_pcaps_dir`, enables tshark-based verification
    /// of OMI trading protocols by loading the per-protocol Lua dissector.
    #[arg(long, env = "PROTO_AUDIT_OMI_LUA_DIR")]
    pub(crate) omi_lua_dir: Option<PathBuf>,

    /// Path to OMI sample PCAPs tree (root of `omi-data-packets` repo).
    #[arg(long, env = "PROTO_AUDIT_OMI_PCAPS_DIR")]
    pub(crate) omi_pcaps_dir: Option<PathBuf>,

    /// Path to xtcp2 Go source tree (pkg/xtcpnl/*.go netlink parsers)
    #[arg(long, env = "PROTO_AUDIT_XTCP2_SRC")]
    pub(crate) xtcp2_src: Option<PathBuf>,

    /// Path to xtcp2 PCAP testdata directory (pkg/xtcpnl/testdata)
    #[arg(long, env = "PROTO_AUDIT_XTCP2_PCAPS")]
    pub(crate) xtcp2_pcaps: Option<PathBuf>,

    /// Path to XDP2 native headers directory (src/include/ with uet/, sunh/, sue/)
    #[arg(long, env = "PROTO_AUDIT_XDP2_HEADERS_DIR")]
    pub(crate) xdp2_headers_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Extract protocol definition from a single source
    Extract {
        /// Source to extract from: xdp2, kernel, scapy, tshark
        #[arg(long)]
        source: String,

        /// Protocol name (canonical: IPv4, TCP, etc.)
        #[arg(long)]
        proto: String,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Compare a protocol across available sources
    Compare {
        /// Protocol name (canonical: IPv4, TCP, etc.)
        #[arg(long)]
        proto: String,

        /// Only use these sources (comma-separated: xdp2,kernel,scapy,tshark)
        #[arg(long)]
        sources: Option<String>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Audit all mapped protocols across available sources
    Audit {
        /// Only audit these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Only use these sources (comma-separated)
        #[arg(long)]
        sources: Option<String>,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Omit protocols with no extracted fields (for large output)
        #[arg(long)]
        compact: bool,

        /// Limit output to first N protocols
        #[arg(long)]
        limit: Option<usize>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Scan XDP2 proto_defs directory
    Scan {
        /// Path to proto_defs directory
        #[arg(long, env = "PROTO_AUDIT_PROTO_DEFS_DIR")]
        proto_defs_dir: PathBuf,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Batch generate code for all discoverable protocols
    GenerateAll {
        /// Target output format: etherparse, scapy
        #[arg(long, default_value = "etherparse")]
        target: String,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "all")]
        tier: String,

        /// Output directory for generated files
        #[arg(long)]
        output_dir: Option<PathBuf>,

        /// Only count translatable protocols, don't generate code
        #[arg(long)]
        count_only: bool,

        /// Minimum number of fields to include a protocol
        #[arg(long)]
        min_fields: Option<usize>,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Generate libpcap overlay patches from corpus PDML data
    #[command(name = "generate-libpcap-patches")]
    GenerateLibpcapPatches {
        /// Output directory for patch files (default: patches/libpcap)
        #[arg(long)]
        output_dir: Option<PathBuf>,

        /// Only generate for these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Minimum number of fields to include a protocol
        #[arg(long, default_value = "2")]
        min_fields: usize,

        /// Print to stdout without writing files
        #[arg(long)]
        dry_run: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Generate etherparse Rust struct patches from corpus PDML data
    #[command(name = "generate-etherparse-patches")]
    GenerateEtherparsePatches {
        /// Output directory for patch files (default: patches/etherparse)
        #[arg(long)]
        output_dir: Option<PathBuf>,

        /// Only generate for these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Minimum number of fields to include a protocol
        #[arg(long, default_value = "2")]
        min_fields: usize,

        /// Print to stdout without writing files
        #[arg(long)]
        dry_run: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Generate code from IR (C header, etherparse Rust struct, or Scapy class)
    Generate {
        /// Protocol name or path to IR JSON
        #[arg(long)]
        proto: Option<String>,

        /// Opcode-dispatch family (tshark layer, e.g. "scsi.srp"):
        /// generate ONE merged wireshark-c scaffold for every protocol
        /// mapping to that layer (alternative to --proto)
        #[arg(long, conflicts_with = "proto")]
        family: Option<String>,

        /// Path to IR JSON file (alternative to --proto)
        #[arg(long)]
        from_json: Option<PathBuf>,

        /// Target output format: c, etherparse, scapy, kaitai, pcap, wireshark,
        /// wireshark-c, xdp2-rs, dpdk (DPDK lib/net header scaffold),
        /// dpdk-check (C program proving that scaffold's layout at run time)
        #[arg(long, default_value = "c")]
        target: String,

        /// Print to stdout without writing
        #[arg(long)]
        dry_run: bool,

        /// Output file path
        #[arg(long, short)]
        output: Option<PathBuf>,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// List known protocols from the name mapping table
    List {
        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show source × protocol coverage matrix
    Matrix {
        /// Only audit these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Only use these sources (comma-separated)
        #[arg(long)]
        sources: Option<String>,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Omit protocols with no extracted fields
        #[arg(long)]
        compact: bool,

        /// Limit output to first N protocols
        #[arg(long)]
        limit: Option<usize>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show detailed cross-source disagreements and findings
    Findings {
        /// Only audit these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Only use these sources (comma-separated)
        #[arg(long)]
        sources: Option<String>,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Omit protocols with no findings
        #[arg(long)]
        compact: bool,

        /// Limit output to first N protocols
        #[arg(long)]
        limit: Option<usize>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Auto-match protocols across tshark, Scapy, and kernel registries
    AutoMatch {
        /// Minimum confidence threshold (0.0–1.0)
        #[arg(long, default_value = "0.8")]
        min_confidence: f32,

        /// Output file for auto_mappings.json (default: stdout)
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Output as JSON (always JSON, this controls pretty-print)
        #[arg(long)]
        json: bool,
    },

    /// Show PCAP corpus coverage (which protocols have PDML data)
    Corpus {
        /// Filter to show only protocols matching this name
        #[arg(long)]
        proto: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Show cross-source coverage gaps and improvement opportunities
    Coverage {
        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Show comprehensive system statistics
    Stats {
        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Show RFC/IEEE/IANA standards references for protocols
    Standards {
        /// Protocol name (or "all" for summary)
        #[arg(long, default_value = "all")]
        proto: String,

        /// Validate dispatch tables against IANA registries
        #[arg(long)]
        validate: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Rank protocols by XDP2 relevance, source coverage, and parseability
    Prioritize {
        /// Show top N protocols (default: 100)
        #[arg(long, default_value = "100")]
        top: usize,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "all")]
        tier: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Show protocol quality breakdown (confidence, source coverage, categories)
    Quality {
        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "all")]
        tier: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Search protocols by keyword (name, tshark filter, description)
    Search {
        /// Search query (case-insensitive substring match)
        #[arg(long)]
        query: String,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "all")]
        tier: String,

        /// Limit output to first N results
        #[arg(long)]
        limit: Option<usize>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Parse PCAP through tshark and Scapy, compare field values across parsers
    CorpusParse {
        /// Path to PCAP file (or directory of PCAP files)
        #[arg(long)]
        pcap: PathBuf,

        /// Protocol name to compare (optional, compares all layers if omitted)
        #[arg(long)]
        proto: Option<String>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Pipeline coverage matrix: run pipeline across all protocols × all targets
    #[command(name = "pipeline-matrix")]
    PipelineMatrix {
        /// Only these protocols (comma-separated)
        #[arg(long)]
        protos: Option<String>,

        /// Only these targets (comma-separated: etherparse,c,scapy,kaitai,pcap,libpcap)
        #[arg(long)]
        targets: Option<String>,

        /// Number of parallel workers (default: 10)
        #[arg(long, default_value = "10")]
        workers: usize,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Auto-generate PCAP templates for protocols that lack them
    #[command(name = "generate-templates")]
    GenerateTemplates {
        /// "missing" for protocols without templates, or comma-separated list
        #[arg(long, default_value = "missing")]
        protos: String,

        /// Output directory for generated PCAP templates
        #[arg(long, default_value = "pcap_templates")]
        output_dir: PathBuf,

        /// Dry-run: report what would be generated without writing
        #[arg(long)]
        dry_run: bool,

        /// Number of parallel workers (default: 10)
        #[arg(long, default_value = "10")]
        workers: usize,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Cross-generator round-trip: generate code → re-extract → compare to original IR
    CrossGen {
        /// Protocol name (canonical: IPv4, TCP, etc.) or "all"
        #[arg(long)]
        proto: String,

        /// Target: etherparse, c, scapy, scapy-stack, scapy-build, pcap, or all
        #[arg(long, default_value = "all")]
        target: String,

        /// Tier filter for --proto all (curated|discovered|all)
        #[arg(long, default_value = "curated")]
        tier: String,
        /// Build the IR from this one source only (kernel, scapy, tshark,
        /// ...) instead of the richest definition found (single --proto)
        #[arg(long)]
        ir_source: Option<String>,

        /// Write the triage report to this path (a .json sibling is
        /// written too); buckets every scapy failure into classes A–G
        /// (scapy-generation-plan.md §2) + other
        #[arg(long)]
        report: Option<PathBuf>,

        /// Ratchet floor: minimum fully-passing protocol count for
        /// --proto all to exit 0 (0 = skip; the checked-in
        /// scapy_crossgen_baseline)
        #[arg(long, default_value = "0")]
        min_pass: usize,

        /// Write per-protocol results to the scapy crossgen cache
        /// (PROTO_AUDIT_SCAPY_CROSSGEN_CACHE, default
        /// scapy_crossgen_cache.json)
        #[arg(long)]
        update_cache: bool,

        /// Regression gate: fail when any protocol measured worse than the
        /// checked-in scapy crossgen cache (the baseline is read BEFORE
        /// --update-cache can overwrite it)
        #[arg(long)]
        no_regressions: bool,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate upstream patches from in-tree IR (no corpus PDML required).
    ///
    /// Unlike `generate-libpcap-patches` / `generate-etherparse-patches`, which
    /// rely on corpus PDML from tshark, this command extracts IR directly from
    /// a structured source (currently `omi`) and pipes it through the
    /// existing patch generators. Used to ship trading-protocol patches to
    /// libpcap / etherparse upstreams without needing live packet captures.
    #[command(name = "gen-patches")]
    GenPatches {
        /// Patch target: libpcap or etherparse
        #[arg(long)]
        target: String,

        /// Source to extract IR from: omi (others may be added later)
        #[arg(long, default_value = "omi")]
        source: String,

        /// Only generate for these protocols (comma-separated canonical names)
        #[arg(long)]
        protos: Option<String>,

        /// Output directory for patch files
        #[arg(long)]
        out: Option<PathBuf>,

        /// Print to stdout without writing files
        #[arg(long)]
        dry_run: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Generate the importable scapy/proto_audit package (Phase 4 of
    /// scapy-generation-plan.md): one module per scapy-gap-set protocol plus
    /// an __init__.py class registry, from in-tree IR. The committed tree is
    /// the source for upstream PRs; the proto-audit-scapy-pkg nix gate fails
    /// when it drifts from a fresh generation.
    #[command(name = "gen-scapy-pkg")]
    GenScapyPkg {
        /// Output directory for the package (default: samples/proto_audit/scapy/proto_audit)
        #[arg(long)]
        outdir: Option<PathBuf>,

        /// Print what would be written without touching the tree
        #[arg(long)]
        dry_run: bool,

        #[command(flatten)]
        paths: SourcePaths,
    },

    /// Full pipeline: PCAP → IR → code → IR → PCAP → compare (PCAP-level verification)
    #[command(name = "pipeline")]
    Pipeline {
        /// Protocol name (canonical: IPv4, TCP, etc.)
        #[arg(long)]
        proto: String,

        /// Target: etherparse, c, scapy, kaitai, pcap, or all
        #[arg(long, default_value = "all")]
        target: String,

        /// Input PCAP file (optional, auto-finds from templates/corpus)
        #[arg(long)]
        input_pcap: Option<PathBuf>,

        /// Keep generated output PCAPs for inspection
        #[arg(long)]
        keep_pcap: bool,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate PCAP, feed to tshark, compare IR vs tshark round-trip
    Validate {
        /// Protocol name (canonical: IPv4, TCP, etc.)
        #[arg(long)]
        proto: String,

        /// Protocol tier: curated, discovered, or all
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Save generated PCAP to this path (otherwise uses a temp file)
        #[arg(long)]
        keep_pcap: Option<PathBuf>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Check xdp2-rs ProtocolOps coverage against C proto_defs.
    /// Reports C protocols that have no Rust ProtocolOps implementation.
    /// Exits non-zero if any Gold-tier protocol is missing (CI gate).
    #[command(name = "check-rs")]
    CheckRs {
        /// Path to xdp2-rs crate root (crates/xdp2-protocols/src/)
        #[arg(long)]
        rs_src: PathBuf,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Validate netlink protocols against real xtcp2 PCAPs using binary parsing + generated Lua dissectors
    #[command(name = "validate-netlink")]
    ValidateNetlink {
        /// Protocol name (e.g., NL_Diag_BBRInfo) or "all" for all netlink protocols
        #[arg(long, default_value = "all")]
        proto: String,

        /// Save generated Lua dissector to this path
        #[arg(long)]
        keep_lua: Option<PathBuf>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Per-protocol PCAP coverage manifest (pcap round-trip plan, Phase 0)
    #[command(name = "pcap-coverage")]
    PcapCoverage {
        /// Write the full manifest JSON to this path
        #[arg(long)]
        output: Option<PathBuf>,

        /// Write the text report to this path
        #[arg(long)]
        report: Option<PathBuf>,

        /// Fail if routable protocols have no pcap source at all (CI gate)
        #[arg(long)]
        fail_on_missing: bool,

        /// Tolerate up to N routable protocols without pcaps (baseline mode)
        #[arg(long)]
        max_missing: Option<usize>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Generated-vs-corpus framing comparison (validation approach #5)
    #[command(name = "framing")]
    Framing {
        /// Compare only this protocol (default: all curated)
        #[arg(long)]
        proto: Option<String>,

        /// Curated tier filter (curated/discovered/all)
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Maximum corpus captures to dissect per protocol
        #[arg(long, default_value = "40")]
        max_labels: usize,

        /// Parallel workers (each builds the generated pcap + runs tshark)
        #[arg(long, default_value = "8")]
        jobs: usize,

        /// Write the full report JSON to this path
        #[arg(long)]
        output: Option<PathBuf>,

        #[command(flatten)]
        paths: SourcePaths,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// PCAP → PacketIR → PCAP round trip with byte-exact comparison
    /// (pcap round-trip plan Phase 1+)
    Roundtrip {
        /// Pipeline stage: parse (framing identity) or serialize (Phase 4:
        /// value-driven P2 parse → preserve-mode serialize → byte-exact
        /// comparison with per-record tier + first-diff report)
        #[arg(long, default_value = "parse")]
        stage: String,

        /// Round trip one protocol's template, or `all` for every curated
        /// protocol with a template (Phase 4 acceptance). Wins over
        /// --scan-templates/--corpus-sample/--pcap
        #[arg(long)]
        proto: Option<String>,

        /// Phase 5.3: regenerate preamble-only exported_pdu stub templates
        /// with def-driven payload fixtures into --output (default
        /// pcap_templates/). Never touches files a def can already parse
        #[arg(long)]
        synthesize_fixtures: bool,

        /// Output directory for --synthesize-fixtures
        #[arg(long, default_value = "pcap_templates")]
        output: PathBuf,

        /// Report what --synthesize-fixtures would do without writing
        #[arg(long)]
        dry_run: bool,

        /// Tier filter for --proto all (curated|gold|silver|discovered)
        #[arg(long, default_value = "curated")]
        tier: String,

        /// Minimum ByteExact share (%) for --proto all to pass
        #[arg(long, default_value = "80.0")]
        gate: f64,

        /// Ratchet floor: minimum ByteExact protocol count (the checked-in
        /// roundtrip_baseline; pass 0 to skip)
        #[arg(long, default_value = "0")]
        min_byte_exact: usize,

        /// Write the per-protocol results to the roundtrip cache
        /// (PROTO_AUDIT_ROUNDTRIP_CACHE, default roundtrip_cache.json)
        #[arg(long)]
        update_cache: bool,

        /// Phase 6.2 regression gate: fail when any protocol measures worse
        /// than the checked-in roundtrip cache (the baseline is read BEFORE
        /// --update-cache can overwrite it); improvements are reported on
        /// stderr
        #[arg(long)]
        no_regressions: bool,

        /// Write the re-serialized PCAP to this path
        #[arg(long)]
        write: Option<PathBuf>,

        /// Scan all pcap templates with tshark and report per-protocol
        /// field-value coverage (Phase 2 acceptance)
        #[arg(long)]
        scan_templates: bool,

        /// Adversarial mutation corpus (upstream-plan Phase 4): deterministic
        /// truncate/zero/length/bitflip variants of every template packet,
        /// P2 parse+serialize under catch_unwind, optionally stock tshark
        /// (`--tshark-scan`). `all` or one class; wins over the other modes
        #[arg(long)]
        mutate: Option<String>,

        /// With --mutate: also run the pinned stock tshark (-V, no Lua) over
        /// each protocol's mutant pcap — signal deaths and hangs are
        /// findings (Wireshark crash-repro pcaps)
        #[arg(long)]
        tshark_scan: bool,

        /// With --mutate: exit 0 even when findings exist (local triage;
        /// the Nix gate runs zero-tolerance)
        #[arg(long)]
        allow_findings: bool,

        /// With --mutate: where repro pcaps land (default `mutants/`)
        #[arg(long, default_value = "mutants")]
        findings_dir: PathBuf,

        /// Build PacketIR from N corpus PDML files (Phase 2 acceptance)
        #[arg(long)]
        corpus_sample: Option<usize>,

        /// Write the scan report to this path (a .json sibling is written too)
        #[arg(long)]
        report: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[clap(flatten)]
        paths: SourcePaths,
    },

    /// Cross-check the tshark oracle (P1) against the native IR parser (P2)
    /// on a capture, or measure the Phase 3 acceptance gate over every
    /// Gold-tier protocol's template (--gold-scan)
    Crosscheck {
        /// Restrict the report to one protocol's layer
        #[arg(long)]
        protocol: Option<String>,

        /// Phase 3 acceptance: scan every Gold-tier protocol's template and
        /// measure target-layer field-value agreement
        #[arg(long)]
        gold_scan: bool,

        /// Batch 13: rebuild every conditional Gold template's layer once
        /// per discriminator value of its modelled conditions (scapy) and
        /// crosscheck each instance — the non-template message types the
        /// gold scan never sees
        #[arg(long)]
        variant_scan: bool,

        /// Minimum aggregate P2 coverage for --gold-scan to pass (percent)
        #[arg(long, default_value = "95.0")]
        gate: f64,

        /// Write the report to this path (a .json sibling is written too)
        #[arg(long)]
        report: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        #[clap(flatten)]
        paths: SourcePaths,
    },
}

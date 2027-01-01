//! proto-audit: Multi-source protocol definition audit & generation tool.
//!
//! Compares protocol definitions across XDP2, Linux kernel, Scapy, and
//! tshark to audit correctness, find bugs, and auto-generate proto_defs.

mod cli;
mod commands;
mod comparator;
mod discovery;
mod extractors;
mod generator;
mod ir;
mod name_mapping;
mod netlink;
mod mutation;
mod packet_ir;
pub mod packet_parser;
mod pcapfile;
mod report;
mod type_mapping;

#[cfg(test)]
mod test_data;
#[cfg(test)]
mod roundtrip_tests;
#[cfg(test)]
mod crossgen_tests;

use anyhow::Result;
use clap::Parser;
use cli::*;
use commands::*;

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Extract {
            source,
            proto,
            paths,
            json,
        } => cmd_extract(&source, &proto, &paths, json),
        Commands::Compare {
            proto,
            sources,
            paths,
            json,
        } => cmd_compare(&proto, sources.as_deref(), &paths, json),
        Commands::Audit {
            protos,
            sources,
            tier,
            compact,
            limit,
            paths,
            json,
        } => cmd_audit(protos.as_deref(), sources.as_deref(), &tier, compact, limit, &paths, json),
        Commands::Scan { proto_defs_dir, json } => cmd_scan(&proto_defs_dir, json),
        Commands::GenerateAll {
            target,
            tier,
            output_dir,
            count_only,
            min_fields,
            json,
            paths,
        } => cmd_generate_all(&target, &tier, output_dir, count_only, min_fields, json, &paths),
        Commands::GenerateLibpcapPatches {
            output_dir,
            protos,
            min_fields,
            dry_run,
            paths,
        } => cmd_generate_libpcap_patches(output_dir, protos.as_deref(), min_fields, dry_run, &paths),
        Commands::GenerateEtherparsePatches {
            output_dir,
            protos,
            min_fields,
            dry_run,
            paths,
        } => cmd_generate_etherparse_patches(output_dir, protos.as_deref(), min_fields, dry_run, &paths),
        Commands::Generate {
            proto,
            family,
            from_json,
            target,
            dry_run,
            output,
            paths,
        } => cmd_generate(
            proto.as_deref(),
            family.as_deref(),
            from_json,
            &target,
            dry_run,
            output,
            &paths,
        ),
        Commands::List { tier, json } => cmd_list(&tier, json),
        Commands::Matrix {
            protos,
            sources,
            tier,
            compact,
            limit,
            paths,
            json,
        } => cmd_matrix(protos.as_deref(), sources.as_deref(), &tier, compact, limit, &paths, json),
        Commands::Findings {
            protos,
            sources,
            tier,
            compact,
            limit,
            paths,
            json,
        } => cmd_findings(protos.as_deref(), sources.as_deref(), &tier, compact, limit, &paths, json),
        Commands::AutoMatch {
            min_confidence,
            output,
            json,
        } => cmd_auto_match(min_confidence, output, json),
        Commands::Corpus { proto, json } => cmd_corpus(proto.as_deref(), json),
        Commands::Coverage { tier, json, paths } => cmd_coverage(&tier, json, &paths),
        Commands::Stats { json, paths } => cmd_stats(json, &paths),
        Commands::Standards {
            proto,
            validate,
            json,
        } => cmd_standards(&proto, validate, json),
        Commands::Prioritize {
            top,
            tier,
            json,
            paths,
        } => cmd_prioritize(top, &tier, json, &paths),
        Commands::Quality { tier, json } => cmd_quality(&tier, json),
        Commands::Search {
            query,
            tier,
            limit,
            json,
        } => cmd_search(&query, &tier, limit, json),
        Commands::CorpusParse {
            pcap,
            proto,
            paths,
            json,
        } => cmd_corpus_parse(&pcap, proto.as_deref(), json, &paths),
        Commands::CrossGen {
            proto,
            target,
            tier,
            ir_source,
            report,
            min_pass,
            update_cache,
            no_regressions,
            paths,
            json,
        } => cmd_crossgen(
            &proto, &target, &tier, report.as_deref(), min_pass,
            update_cache, no_regressions, json, ir_source.as_deref(), &paths,
        ),
        Commands::GenPatches {
            target,
            source,
            protos,
            out,
            dry_run,
            paths,
        } => cmd_gen_patches(&target, &source, protos.as_deref(), out, dry_run, &paths),
        Commands::GenScapyPkg {
            outdir,
            dry_run,
            paths,
        } => cmd_gen_scapy_pkg(outdir, dry_run, &paths),
        Commands::Pipeline {
            proto,
            target,
            input_pcap,
            keep_pcap: _,
            paths,
            json,
        } => cmd_pipeline(&proto, &target, input_pcap.as_deref(), json, &paths),
        Commands::PipelineMatrix {
            protos,
            targets,
            workers,
            paths,
            json,
        } => cmd_pipeline_matrix(protos.as_deref(), targets.as_deref(), json, workers, &paths),
        Commands::GenerateTemplates {
            protos,
            output_dir,
            dry_run,
            workers,
            paths,
        } => cmd_generate_templates(&protos, &output_dir, dry_run, workers, &paths),
        Commands::Validate {
            proto,
            tier,
            keep_pcap,
            paths,
            json,
        } => cmd_validate(&proto, &tier, keep_pcap, json, &paths),
        Commands::CheckRs {
            rs_src,
            paths,
            json,
        } => cmd_check_rs(&rs_src, json, &paths),
        Commands::ValidateNetlink {
            proto,
            keep_lua,
            paths,
            json,
        } => cmd_validate_netlink(&proto, keep_lua, json, &paths),
        Commands::PcapCoverage {
            output,
            report,
            fail_on_missing,
            max_missing,
            paths,
            json,
        } => cmd_pcap_coverage(
            output.as_deref(),
            report.as_deref(),
            fail_on_missing,
            max_missing,
            json,
            &paths,
        ),
        Commands::Framing {
            proto,
            tier,
            max_labels,
            jobs,
            output,
            json,
            paths,
        } => cmd_framing(
            proto.as_deref(),
            &tier,
            max_labels,
            jobs,
            output.as_deref(),
            json,
            &paths,
        ),
        Commands::Roundtrip {
            stage,
            proto,
            synthesize_fixtures,
            output,
            dry_run,
            tier,
            gate,
            min_byte_exact,
            update_cache,
            no_regressions,
            write,
            scan_templates,
            corpus_sample,
            report,
            json,
            mutate,
            tshark_scan,
            allow_findings,
            findings_dir,
            paths,
        } => cmd_roundtrip(
            paths.pcap.as_deref(),
            &stage,
            proto.as_deref(),
            synthesize_fixtures,
            &output,
            dry_run,
            &tier,
            gate,
            min_byte_exact,
            update_cache,
            no_regressions,
            write.as_deref(),
            json,
            scan_templates,
            corpus_sample.unwrap_or(0),
            report.as_deref(),
            mutate.as_deref(),
            tshark_scan,
            allow_findings,
            &findings_dir,
            &paths,
        ),

        Commands::Crosscheck {
            protocol,
            gold_scan,
            variant_scan,
            gate,
            report,
            json,
            paths,
        } => cmd_crosscheck(
            paths.pcap.as_deref(),
            protocol.as_deref(),
            gold_scan,
            variant_scan,
            gate,
            report.as_deref(),
            json,
            &paths,
        ),
    }
}

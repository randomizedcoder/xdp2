//! PCAP generator: IR ProtocolDef → wire bytes in PCAP format.
//!
//! Generates a complete PCAP file containing one minimal packet for a target
//! protocol, building the full encapsulation stack (Ethernet → IPv4 → TCP, etc.).
//! The generated PCAP can be fed back to tshark for round-trip validation.

mod embedded;
pub(crate) mod routing;
mod serialize;

#[cfg(test)]
mod tests;

// Public API (what external callers already use)
pub use embedded::{embedded_proto, walk_authored_proto};
pub use routing::{is_root, load_pcap_template, stack_route_for, template_filename_candidates, upper_pdu_dissectors, PcapTemplate};
pub use serialize::{
    generate_pcap, generate_pcap_with_discovery, hex_dump, ipv4_checksum, pack_field,
    serialize_header, serialize_header_build_reference, PcapOutput,
};
pub(crate) use routing::upper_pdu_preamble;

#[cfg(test)]
pub(crate) mod test_util {
    /// Serialize tests that modify PROTO_AUDIT_PCAP_TEMPLATES: env::set_var
    /// is process-global, so concurrent tests race without this. Both the
    /// generator tests and roundtrip_tests::pcap_generate_* use this guard —
    /// two separate mutexes would not serialize them.
    pub(crate) static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Temporarily redirect PROTO_AUDIT_PCAP_TEMPLATES to a non-existent
    /// directory so generate_pcap uses synthetic stack construction instead
    /// of template lookup. Restores the previous value on drop (an unrestored
    /// set_var leaks the fake value into whichever test runs next).
    pub(crate) struct NoTemplatesGuard {
        prev: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }
    impl NoTemplatesGuard {
        pub(crate) fn new() -> Self {
            let lock = ENV_MUTEX.lock().unwrap();
            let prev = std::env::var("PROTO_AUDIT_PCAP_TEMPLATES").ok();
            std::env::set_var("PROTO_AUDIT_PCAP_TEMPLATES", "/nonexistent_pcap_templates");
            Self { prev, _lock: lock }
        }
    }
    impl Drop for NoTemplatesGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var("PROTO_AUDIT_PCAP_TEMPLATES", v),
                None => std::env::remove_var("PROTO_AUDIT_PCAP_TEMPLATES"),
            }
        }
    }
}

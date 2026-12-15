pub mod accumulator;
pub mod model;
pub mod parsers;
pub mod readers;

use binray_core::AnalyzerRegistry;

pub use model::{CaptureDetails, DnsRecord, FlowSummary, TlsSession};
pub use readers::pcap::PcapAnalyzer;
pub use readers::pcapng::PcapNgAnalyzer;

/// Registers PCAP and PCAPNG network capture analyzers into the registry.
pub fn register_net_analyzers(registry: &mut AnalyzerRegistry) {
    registry.register(Box::new(PcapAnalyzer));
    registry.register(Box::new(PcapNgAnalyzer));
}

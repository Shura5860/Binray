use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};

use crate::model::{read_up_to, CaptureAccumulator};

const MAX_PACKET_CAPTURE_BYTES: usize = 65_536;

pub struct PcapAnalyzer;

impl FormatAnalyzer for PcapAnalyzer {
    fn name(&self) -> &'static str {
        "pcap"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::Pcap
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let mut gh = [0u8; 24];
        let gh_read = read_up_to(ctx.source, 0, &mut gh)?;
        if gh_read < 24 {
            return Err(AnalysisError::new("truncated PCAP global header"));
        }

        let little_endian = match [gh[0], gh[1], gh[2], gh[3]] {
            [0xD4, 0xC3, 0xB2, 0xA1] | [0x4D, 0x3C, 0xB2, 0xA1] => true,
            [0xA1, 0xB2, 0xC3, 0xD4] | [0xA1, 0xB2, 0x3C, 0x4D] => false,
            _ => return Err(AnalysisError::new("invalid PCAP magic header")),
        };

        let link_type = read_u32(&gh[20..24], little_endian);
        let mut acc = CaptureAccumulator::new("pcap");
        acc.record_link_type(link_type);

        let total_len = ctx.source.len();
        let mut offset = 24u64;
        let mut rec_hdr = [0u8; 16];
        let mut pkt_buf = Vec::new();

        while offset < total_len {
            let hdr_read = read_up_to(ctx.source, offset, &mut rec_hdr)?;
            if hdr_read == 0 {
                break;
            }
            if hdr_read < 16 {
                return Err(AnalysisError::new("truncated PCAP packet record header"));
            }
            offset += 16;

            let incl_len = read_u32(&rec_hdr[8..12], little_endian);
            let orig_len = read_u32(&rec_hdr[12..16], little_endian);
            let incl_u64 = u64::from(incl_len);
            let next_offset = offset
                .checked_add(incl_u64)
                .ok_or_else(|| AnalysisError::new("PCAP packet offset overflow"))?;
            if next_offset > total_len {
                return Err(AnalysisError::new("truncated PCAP packet payload"));
            }

            let to_read = (incl_len as usize).min(MAX_PACKET_CAPTURE_BYTES);
            pkt_buf.resize(to_read, 0);
            if to_read > 0 {
                let got = read_up_to(ctx.source, offset, &mut pkt_buf[..to_read])?;
                if got < to_read {
                    return Err(AnalysisError::new("unexpected EOF reading PCAP packet"));
                }
            }

            acc.observe_frame(link_type, &pkt_buf[..to_read], u64::from(orig_len));
            offset = next_offset;
        }

        acc.into_output()
    }
}

fn read_u32(bytes: &[u8], little_endian: bool) -> u32 {
    let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if little_endian {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

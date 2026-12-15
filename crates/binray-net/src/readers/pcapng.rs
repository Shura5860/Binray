use binray_core::{AnalysisContext, AnalysisError, FileKind, FormatAnalyzer, FormatOutput};

use crate::model::{read_up_to, CaptureAccumulator};

const BLOCK_SHB: u32 = 0x0A0D_0D0A;
const BLOCK_IDB: u32 = 0x0000_0001;
const BLOCK_SPB: u32 = 0x0000_0003;
const BLOCK_EPB: u32 = 0x0000_0006;
const MAX_BLOCK_READ_BYTES: usize = 128 * 1024;

pub struct PcapNgAnalyzer;

impl FormatAnalyzer for PcapNgAnalyzer {
    fn name(&self) -> &'static str {
        "pcapng"
    }

    fn supports(&self, kind: FileKind) -> bool {
        kind == FileKind::PcapNg
    }

    fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<FormatOutput, AnalysisError> {
        let total_len = ctx.source.len();
        if total_len < 28 {
            return Err(AnalysisError::new("truncated PCAPNG section header block"));
        }

        let mut offset = 0u64;
        let mut little_endian = true;
        let mut interfaces: Vec<u32> = Vec::new();
        let mut acc = CaptureAccumulator::new("pcapng");
        let mut hdr = [0u8; 12];
        let mut block_buf = Vec::new();

        while offset < total_len {
            let n = read_up_to(ctx.source, offset, &mut hdr[..8])?;
            if n == 0 {
                break;
            }
            if n < 8 {
                return Err(AnalysisError::new("truncated PCAPNG block header"));
            }

            let is_shb = hdr[0..4] == BLOCK_SHB.to_le_bytes();
            if is_shb {
                let bom_n = read_up_to(ctx.source, offset + 8, &mut hdr[8..12])?;
                if bom_n < 4 {
                    return Err(AnalysisError::new("truncated PCAPNG byte-order magic"));
                }
                little_endian = match [hdr[8], hdr[9], hdr[10], hdr[11]] {
                    [0x4D, 0x3C, 0x2B, 0x1A] => true,
                    [0x1A, 0x2B, 0x3C, 0x4D] => false,
                    _ => return Err(AnalysisError::new("invalid PCAPNG byte-order magic")),
                };
                interfaces.clear();
            } else if offset == 0 {
                return Err(AnalysisError::new(
                    "PCAPNG must begin with Section Header Block",
                ));
            }

            let block_type = read_u32(&hdr[0..4], little_endian);
            let block_len = read_u32(&hdr[4..8], little_endian);
            if block_len < 12 || !block_len.is_multiple_of(4) {
                return Err(AnalysisError::new("invalid PCAPNG block total length"));
            }
            let block_len_u64 = u64::from(block_len);
            let block_end = offset
                .checked_add(block_len_u64)
                .ok_or_else(|| AnalysisError::new("PCAPNG block offset overflow"))?;
            if block_end > total_len {
                return Err(AnalysisError::new("truncated PCAPNG block payload"));
            }

            if matches!(block_type, BLOCK_IDB | BLOCK_EPB | BLOCK_SPB) {
                let to_read = (block_len as usize).min(MAX_BLOCK_READ_BYTES);
                block_buf.resize(to_read, 0);
                let got = read_up_to(ctx.source, offset, &mut block_buf[..to_read])?;
                if got < to_read {
                    return Err(AnalysisError::new("unexpected EOF reading PCAPNG block"));
                }
                handle_block(
                    block_type,
                    &block_buf[..to_read],
                    little_endian,
                    &mut interfaces,
                    &mut acc,
                )?;
            }

            offset = block_end;
        }

        acc.into_output()
    }
}

fn handle_block(
    block_type: u32,
    block: &[u8],
    little_endian: bool,
    interfaces: &mut Vec<u32>,
    acc: &mut CaptureAccumulator,
) -> Result<(), AnalysisError> {
    match block_type {
        BLOCK_IDB => {
            if block.len() < 16 {
                return Err(AnalysisError::new(
                    "truncated PCAPNG Interface Description Block",
                ));
            }
            let link_type = u32::from(read_u16(&block[8..10], little_endian));
            interfaces.push(link_type);
            acc.record_link_type(link_type);
        }
        BLOCK_EPB => {
            if block.len() < 32 {
                return Err(AnalysisError::new("truncated PCAPNG Enhanced Packet Block"));
            }
            let iface_id = read_u32(&block[8..12], little_endian) as usize;
            let cap_len = read_u32(&block[20..24], little_endian) as usize;
            let orig_len = u64::from(read_u32(&block[24..28], little_endian));
            let link_type = *interfaces.get(iface_id).unwrap_or(&1);
            let avail = block.len().saturating_sub(28);
            let slice_len = cap_len.min(avail);
            acc.observe_frame(link_type, &block[28..28 + slice_len], orig_len);
        }
        BLOCK_SPB => {
            if block.len() < 16 {
                return Err(AnalysisError::new("truncated PCAPNG Simple Packet Block"));
            }
            let orig_len = u64::from(read_u32(&block[8..12], little_endian));
            let link_type = *interfaces.first().unwrap_or(&1);
            let avail = block.len().saturating_sub(16);
            let slice_len = (orig_len as usize).min(avail);
            acc.observe_frame(link_type, &block[12..12 + slice_len], orig_len);
        }
        _ => {}
    }
    Ok(())
}

fn read_u16(bytes: &[u8], little_endian: bool) -> u16 {
    let arr = [bytes[0], bytes[1]];
    if little_endian {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

fn read_u32(bytes: &[u8], little_endian: bool) -> u32 {
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if little_endian {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

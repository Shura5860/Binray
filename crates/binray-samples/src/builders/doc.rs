#[must_use]
pub fn build_sample_pdf() -> Vec<u8> {
    b"%PDF-1.7\n\
1 0 obj\n\
<< /Type /Catalog /Pages 3 0 R /OpenAction 2 0 R /Producer (Binray Sample Generator) >>\n\
endobj\n\
2 0 obj\n\
<< /S /#4aavaScript /JS (app.alert('binray-demo')) /URI (https://sample.binray.dev/audit) >>\n\
endobj\n\
3 0 obj\n\
<< /Type /Pages /Count 1 /Kids [4 0 R] >>\n\
endobj\n\
%%EOF\n\
4 0 obj\n\
<< /Type /Page /Parent 3 0 R >>\n\
endobj\n\
%%EOF\n"
        .to_vec()
}

#[must_use]
pub fn build_sample_zip() -> Vec<u8> {
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");

    let cd_offset = zip.len() as u32;
    push_zip_cd_entry(&mut zip, "readme.txt", 128, 256, 8);
    push_zip_cd_entry(&mut zip, "../../etc/cron.d/demo_pwn", 64, 64, 0);
    push_zip_cd_entry(&mut zip, "bomb_ratio.bin", 1024, 200_000_000, 8);
    let cd_size = (zip.len() as u32) - cd_offset;

    zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&3u16.to_le_bytes());
    zip.extend_from_slice(&3u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn push_zip_cd_entry(
    out: &mut Vec<u8>,
    name: &str,
    compressed_size: u32,
    uncompressed_size: u32,
    method: u16,
) {
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&compressed_size.to_le_bytes());
    out.extend_from_slice(&uncompressed_size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
}

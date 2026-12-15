#[must_use]
pub fn build_sample_elf() -> Vec<u8> {
    // ELF64 LE ET_DYN with PT_GNU_STACK (NX), PT_GNU_RELRO, .text, .packed, and .shstrtab
    let mut elf = vec![0u8; 1024];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&176u64.to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // 2 phdrs
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&4u16.to_le_bytes()); // 4 shdrs
    elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // .shstrtab index

    // PT_GNU_STACK (RW, NX enabled) + PT_GNU_RELRO
    elf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    elf[68..72].copy_from_slice(&6u32.to_le_bytes());
    elf[120..124].copy_from_slice(&0x6474_e552u32.to_le_bytes());
    elf[124..128].copy_from_slice(&4u32.to_le_bytes());

    // Shdrs start at 176 (4 * 64 = 256 -> ends at 432)
    let sh_text = 176 + 64;
    elf[sh_text..sh_text + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sh_text + 4..sh_text + 8].copy_from_slice(&1u32.to_le_bytes());
    elf[sh_text + 8..sh_text + 16].copy_from_slice(&6u64.to_le_bytes()); // R-X
    elf[sh_text + 16..sh_text + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[sh_text + 24..sh_text + 32].copy_from_slice(&448u64.to_le_bytes());
    elf[sh_text + 32..sh_text + 40].copy_from_slice(&48u64.to_le_bytes());

    let sh_packed = 176 + 128;
    elf[sh_packed..sh_packed + 4].copy_from_slice(&7u32.to_le_bytes());
    elf[sh_packed + 4..sh_packed + 8].copy_from_slice(&1u32.to_le_bytes());
    elf[sh_packed + 8..sh_packed + 16].copy_from_slice(&2u64.to_le_bytes()); // R--
    elf[sh_packed + 16..sh_packed + 24].copy_from_slice(&0x2000u64.to_le_bytes());
    elf[sh_packed + 24..sh_packed + 32].copy_from_slice(&512u64.to_le_bytes());
    elf[sh_packed + 32..sh_packed + 40].copy_from_slice(&512u64.to_le_bytes());

    let sh_strtab = 176 + 192;
    let strtab = b"\0.text\0.packed\0.shstrtab\0";
    elf[sh_strtab..sh_strtab + 4].copy_from_slice(&15u32.to_le_bytes());
    elf[sh_strtab + 4..sh_strtab + 8].copy_from_slice(&3u32.to_le_bytes());
    elf[sh_strtab + 24..sh_strtab + 32].copy_from_slice(&432u64.to_le_bytes());
    elf[sh_strtab + 32..sh_strtab + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
    elf[432..432 + strtab.len()].copy_from_slice(strtab);

    elf[sh_text + 24..sh_text + 32].copy_from_slice(&464u64.to_le_bytes());
    let text_msg = b"http://sample.binray.dev/beacon\0";
    elf[464..464 + text_msg.len()].copy_from_slice(text_msg);

    for i in 0..512 {
        elf[512 + i] = (i % 256) as u8;
    }
    elf
}

#[must_use]
pub fn build_sample_wasm() -> Vec<u8> {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm");
    wasm.extend_from_slice(&1u32.to_le_bytes());

    push_wasm_section(&mut wasm, 1, &[0x01, 0x60, 0x00, 0x00]);

    let mut import_sec = vec![0x01];
    push_wasm_name(&mut import_sec, "wasi_snapshot_preview1");
    push_wasm_name(&mut import_sec, "proc_exit");
    import_sec.push(0x00);
    import_sec.push(0x00);
    push_wasm_section(&mut wasm, 2, &import_sec);

    let mut export_sec = vec![0x01];
    push_wasm_name(&mut export_sec, "main");
    export_sec.push(0x00);
    export_sec.push(0x00);
    push_wasm_section(&mut wasm, 7, &export_sec);

    let mut custom_sec = Vec::new();
    push_wasm_name(&mut custom_sec, "packed_payload");
    for _ in 0..2 {
        for b in 0..=255u8 {
            custom_sec.push(b);
        }
    }
    push_wasm_section(&mut wasm, 0, &custom_sec);
    wasm
}

fn push_wasm_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb128(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn push_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_wasm_name(out: &mut Vec<u8>, s: &str) {
    push_uleb128(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

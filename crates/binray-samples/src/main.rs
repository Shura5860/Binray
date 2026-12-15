use std::path::PathBuf;

use binray_samples::write_all;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut out_dir = PathBuf::from("samples/generated");

    while let Some(arg) = args.next() {
        if arg == "--out" {
            if let Some(dir) = args.next() {
                out_dir = PathBuf::from(dir);
            }
        }
    }

    let manifest = write_all(&out_dir).expect("failed to generate Binray sample files");
    println!(
        "Generated {} deterministic sample files + manifest.json in {}",
        manifest.len(),
        out_dir.display()
    );
    for entry in &manifest {
        println!(
            "  - {:20} ({:4} bytes) -> {}",
            entry.file_name, entry.size_bytes, entry.route
        );
    }
}

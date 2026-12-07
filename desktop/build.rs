fn main() {
    // Generate a deterministic Windows icon before Tauri compiles resources.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("icons");
    std::fs::create_dir_all(&dir).expect("create icon directory");
    let mut ico = vec![0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0];
    let size = 40u32 + 32 * 32 * 4 + 32 * 4;
    ico.extend_from_slice(&size.to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    for n in [40u32, 32, 64] {
        ico.extend_from_slice(&n.to_le_bytes());
    }
    ico.extend_from_slice(&[1, 0, 32, 0]);
    for n in [0u32, 4096, 0, 0, 0, 0] {
        ico.extend_from_slice(&n.to_le_bytes());
    }
    for y in 0..32 {
        for x in 0..32 {
            let lock = ((8..24).contains(&x) && (7..19).contains(&y))
                || ((11..21).contains(&x) && (19..26).contains(&y)
                    && (x < 14 || x > 17 || y > 23));
            ico.extend_from_slice(if lock { &[245, 245, 245, 255] } else { &[94, 103, 18, 255] });
        }
    }
    ico.extend_from_slice(&[0; 128]);
    let path = dir.join("icon.ico");
    if std::fs::read(&path).ok().as_deref() != Some(ico.as_slice()) {
        std::fs::write(path, ico).expect("write Windows icon");
    }
    tauri_build::build();
}

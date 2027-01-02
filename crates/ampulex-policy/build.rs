//! Compresses the catalog of services, which a program that does not use it
//! should not have in memory.

use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=src/services.txt");
    println!("cargo:rerun-if-changed=build.rs");
    let catalog = fs::read_to_string("src/services.txt").unwrap();
    let lines = catalog.lines().filter(|line| !line.starts_with('#'));
    let catalog = lines.fold(String::new(), |text, line| text + line + "\n");
    // Its length, which tells how much memory to take, and then the text.
    let mut packed = Vec::with_capacity(4 + catalog.len());
    packed.extend((catalog.len() as u32).to_le_bytes());
    let status = flate2::Compress::new(flate2::Compression::best(), false)
        .compress_vec(catalog.as_bytes(), &mut packed, flate2::FlushCompress::Finish)
        .unwrap();
    assert_eq!(status, flate2::Status::StreamEnd, "the catalog did not get smaller");
    fs::write(Path::new(&env::var("OUT_DIR").unwrap()).join("services.deflate"), packed).unwrap();
}

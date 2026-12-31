//! The panel's files: embedded in the binary, or read from a directory when
//! the panel ships as a separate package.

use bytes::Bytes;
use std::{
    io::Read,
    path::{Component, Path, PathBuf},
};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>Ampulex</title>\
<p>This build has no panel. The API is available under <code>/api/v1</code>.";

#[derive(Clone, Default)]
pub struct Assets {
    directory: Option<PathBuf>,
}

pub struct Asset {
    pub body: Bytes,
    pub content_type: &'static str,
    pub gzip: bool,
    /// The name contains a content hash, so the file never changes.
    pub immutable: bool,
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "json" | "webmanifest" => "application/json",
        _ => "application/octet-stream",
    }
}

impl Assets {
    /// `directory` is used only when the build embeds no panel.
    pub fn new(directory: Option<PathBuf>) -> Self {
        Self { directory }
    }

    /// A file from the directory, compressed with gzip if it ends in `.gz` there.
    /// A packed panel takes a third of the space on a router and on the way.
    fn read(&self, name: &str) -> Option<(Bytes, bool)> {
        let relative = Path::new(name);
        // Only plain names: no `..`, drive letters or absolute paths.
        if !relative.components().all(|c| matches!(c, Component::Normal(_))) {
            return None;
        }
        let path = self.directory.as_ref()?.join(relative);
        let mut packed = path.clone().into_os_string();
        packed.push(".gz");
        let packed = std::fs::read(packed).map(|body| (body.into(), true));
        packed.or_else(|_| std::fs::read(path).map(|body| (body.into(), false))).ok()
    }

    /// `None` means the file does not exist.
    pub fn get(&self, path: &str, accepts_gzip: bool) -> Option<Asset> {
        let name = match path.trim_start_matches('/') {
            "" => "index.html",
            name => name,
        };
        let asset = |body, gzip| Asset {
            body,
            content_type: content_type(name),
            gzip,
            immutable: name.starts_with("assets/"),
        };
        let found = if embedded::ASSETS.is_empty() {
            let placeholder =
                || (name == "index.html").then(|| (Bytes::from_static(PLACEHOLDER.as_bytes()), false));
            self.read(name).or_else(placeholder)
        } else {
            let mut assets = embedded::ASSETS.iter();
            assets.find(|(n, _)| *n == name).map(|(_, packed)| (Bytes::from_static(packed), true))
        };
        let (body, is_packed) = found?;
        if !is_packed || accepts_gzip {
            return Some(asset(body, is_packed));
        }
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(&*body).read_to_end(&mut plain).ok()?;
        Some(asset(plain.into(), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_always_exists_and_traversal_never_works() {
        let assets = Assets::new(Some(env!("CARGO_MANIFEST_DIR").into()));
        assert!(assets.get("/", true).unwrap().content_type.starts_with("text/html"));
        for path in
            ["/../Cargo.toml", "/src/../../Cargo.toml", "//etc/passwd", "/C:/Windows/win.ini", "/missing.js"]
        {
            assert!(assets.get(path, true).is_none(), "{path}");
        }
    }

    #[test]
    fn a_directory_can_have_packed_files() {
        // Builds with an embedded panel use no directory.
        if !embedded::ASSETS.is_empty() {
            return;
        }
        let directory = std::env::temp_dir().join(format!("ampulex-packed-panel-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("assets")).unwrap();
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut packed, b"packed").unwrap();
        std::fs::write(directory.join("assets/a.js.gz"), packed.finish().unwrap()).unwrap();
        std::fs::write(directory.join("icon.svg"), "plain").unwrap();
        let assets = Assets::new(Some(directory.clone()));
        let read = |path, accepts_gzip| {
            let asset = assets.get(path, accepts_gzip).unwrap();
            (asset.body, asset.gzip, asset.content_type, asset.immutable)
        };
        let (packed, plain) = (read("/assets/a.js", true), read("/assets/a.js", false));
        let icon = read("/icon.svg", true);
        std::fs::remove_dir_all(directory).unwrap();
        let script = "text/javascript; charset=utf-8";
        assert_eq!((&packed.0[..2], packed.1, packed.2, packed.3), (&[0x1f, 0x8b][..], true, script, true));
        assert_eq!((&plain.0[..], plain.1, plain.2, plain.3), (&b"packed"[..], false, script, true));
        assert_eq!((&icon.0[..], icon.1), (&b"plain"[..], false));
    }
}

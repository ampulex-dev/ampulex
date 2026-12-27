//! Where the daemon and the `tipiti` command find the same files.

use std::path::{Path, PathBuf};

/// The service of the OpenWrt package keeps its data here, because `/var` is in
/// memory there.
const IN_FLASH: &str = "etc/tipiti/data";
const USUAL: &str = "var/lib/tipiti";

/// The directory with the password, tokens and lists, unless an option names one.
pub fn default_data() -> PathBuf {
    if let Some(data) = std::env::var_os("TIPITI_DATA") {
        return data.into();
    }
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map_or_else(|| "C:\\ProgramData".into(), PathBuf::from);
        return base.join("Tipiti").join("data");
    }
    data_below(Path::new("/"))
}

fn data_below(root: &Path) -> PathBuf {
    let in_flash = root.join(IN_FLASH);
    if in_flash.is_dir() { in_flash } else { root.join(USUAL) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_directory_of_the_openwrt_service_is_found() {
        let root = std::env::temp_dir().join(format!("tipiti-paths-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc/tipiti")).unwrap();
        assert_eq!(data_below(&root), root.join(USUAL), "with only a configuration");
        std::fs::create_dir(root.join(IN_FLASH)).unwrap();
        assert_eq!(data_below(&root), root.join(IN_FLASH), "after the service has started");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_openwrt_service_uses_that_directory() {
        let service = include_str!("../../../packaging/openwrt/tipiti/files/tipitid.init");
        assert!(
            service.contains(&format!("--data /{IN_FLASH} ")),
            "expected: --data /{IN_FLASH} in\n{service}"
        );
    }
}

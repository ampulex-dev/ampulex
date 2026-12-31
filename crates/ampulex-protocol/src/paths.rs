//! Where the daemon and the `ampulex` command find the same files.

use std::path::{Path, PathBuf};

/// The service of the OpenWrt package keeps its data here, because `/var` is in
/// memory there.
const IN_FLASH: &str = "etc/ampulex/data";
const USUAL: &str = "var/lib/ampulex";

/// In the data directory: address and token of the API for the command.
pub const LOCAL_ACCESS: &str = "local.json";
/// In the data directory: where the running daemon answers DNS.
pub const DNS_ADDRESS: &str = "dns.addr";

/// Where programs keep their files on Windows.
pub fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(|| "C:\\ProgramData".into(), PathBuf::from).join("Ampulex")
}

/// The directory with the password, tokens and lists, unless an option names one.
pub fn default_data() -> PathBuf {
    if let Some(data) = std::env::var_os("AMPULEX_DATA") {
        return data.into();
    }
    if cfg!(windows) {
        return program_data().join("data");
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
        let root = std::env::temp_dir().join(format!("ampulex-paths-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc/ampulex")).unwrap();
        assert_eq!(data_below(&root), root.join(USUAL), "with only a configuration");
        std::fs::create_dir(root.join(IN_FLASH)).unwrap();
        assert_eq!(data_below(&root), root.join(IN_FLASH), "after the service has started");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_openwrt_service_uses_that_directory() {
        let service = include_str!("../../../packaging/openwrt/ampulex/files/ampulexd.init");
        assert!(
            service.contains(&format!("--data /{IN_FLASH} ")),
            "expected: --data /{IN_FLASH} in\n{service}"
        );
    }
}

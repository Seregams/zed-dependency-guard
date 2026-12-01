use zed_extension_api::{Architecture, DownloadedFileType, Os};

use crate::constants::{INSTALL_DIR_PREFIX, SERVER_BINARY};
use crate::types::ServerAsset;

pub fn server_asset(os: Os, architecture: Architecture) -> Option<ServerAsset> {
    let arch = match architecture {
        Architecture::Aarch64 => "arm64",
        Architecture::X8664 => "amd64",
        Architecture::X86 => return None,
    };
    Some(match os {
        Os::Mac => tar_gz_asset("darwin", arch),
        Os::Linux => tar_gz_asset("linux", arch),
        Os::Windows => zip_asset("windows", arch),
    })
}

pub fn install_dir(version: &str) -> Option<String> {
    let is_file_name = !version.is_empty() && !version.contains(['/', '\\']);
    is_file_name.then(|| format!("{INSTALL_DIR_PREFIX}{version}"))
}

pub fn newest_install_dir(entries: &[String]) -> Option<&str> {
    entries
        .iter()
        .filter_map(|entry| {
            let version = entry.strip_prefix(INSTALL_DIR_PREFIX)?;
            (!version.is_empty()).then(|| (version_order(version), entry.as_str()))
        })
        .max()
        .map(|(_, entry)| entry)
}

pub fn old_install_dirs<'a>(entries: &'a [String], current: &str) -> Vec<&'a str> {
    entries
        .iter()
        .map(String::as_str)
        .filter(|entry| entry.starts_with(INSTALL_DIR_PREFIX) && *entry != current)
        .collect()
}

fn tar_gz_asset(os: &str, arch: &str) -> ServerAsset {
    ServerAsset {
        name: format!("{SERVER_BINARY}_{os}_{arch}.tar.gz"),
        file_type: DownloadedFileType::GzipTar,
        binary: SERVER_BINARY.to_string(),
    }
}

fn zip_asset(os: &str, arch: &str) -> ServerAsset {
    ServerAsset {
        name: format!("{SERVER_BINARY}_{os}_{arch}.zip"),
        file_type: DownloadedFileType::Zip,
        binary: format!("{SERVER_BINARY}.exe"),
    }
}

fn version_order(version: &str) -> Option<Vec<u64>> {
    version
        .trim_start_matches('v')
        .split('.')
        .map(|part| part.parse().ok())
        .collect()
}

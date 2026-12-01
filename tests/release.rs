use dependency_guard_lsp::release::{
    install_dir, newest_install_dir, old_install_dirs, server_asset,
};
use dependency_guard_lsp::types::ServerAsset;
use zed_extension_api::{Architecture, DownloadedFileType, Os};

fn entries(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn server_asset_matches_release_archives() {
    let cases = [
        (
            Os::Mac,
            Architecture::Aarch64,
            "dependency-guard-lsp_darwin_arm64.tar.gz",
        ),
        (
            Os::Mac,
            Architecture::X8664,
            "dependency-guard-lsp_darwin_amd64.tar.gz",
        ),
        (
            Os::Linux,
            Architecture::Aarch64,
            "dependency-guard-lsp_linux_arm64.tar.gz",
        ),
        (
            Os::Linux,
            Architecture::X8664,
            "dependency-guard-lsp_linux_amd64.tar.gz",
        ),
    ];
    for (os, architecture, name) in cases {
        assert_eq!(
            server_asset(os, architecture),
            Some(ServerAsset {
                name: name.to_string(),
                file_type: DownloadedFileType::GzipTar,
                binary: "dependency-guard-lsp".to_string(),
            }),
            "{name}"
        );
    }
}

#[test]
fn server_asset_on_windows_is_zip_with_exe() {
    let cases = [
        (
            Architecture::Aarch64,
            "dependency-guard-lsp_windows_arm64.zip",
        ),
        (
            Architecture::X8664,
            "dependency-guard-lsp_windows_amd64.zip",
        ),
    ];
    for (architecture, name) in cases {
        assert_eq!(
            server_asset(Os::Windows, architecture),
            Some(ServerAsset {
                name: name.to_string(),
                file_type: DownloadedFileType::Zip,
                binary: "dependency-guard-lsp.exe".to_string(),
            }),
            "{name}"
        );
    }
}

#[test]
fn server_asset_is_missing_for_32_bit_x86() {
    for os in [Os::Mac, Os::Linux, Os::Windows] {
        assert_eq!(server_asset(os, Architecture::X86), None);
    }
}

#[test]
fn install_dir_is_named_after_release_tag() {
    let cases = [
        ("v0.1.0", Some("dependency-guard-lsp-v0.1.0")),
        ("v0.2.0-beta.1", Some("dependency-guard-lsp-v0.2.0-beta.1")),
        ("", None),
        ("v0.1.0/../..", None),
        ("release/v0.1.0", None),
        ("v0.1.0\\..", None),
    ];
    for (version, want) in cases {
        assert_eq!(install_dir(version).as_deref(), want, "{version:?}");
    }
}

#[test]
fn newest_install_dir_compares_versions_numerically() {
    let cases: [(&[&str], Option<&str>); 6] = [
        (&[], None),
        (
            &[
                "dependency-guard-lsp.download",
                "dependency-guard-lsp-",
                "other",
            ],
            None,
        ),
        (
            &["dependency-guard-lsp-v0.1.0"],
            Some("dependency-guard-lsp-v0.1.0"),
        ),
        (
            &[
                "dependency-guard-lsp-v0.10.0",
                "dependency-guard-lsp-v0.9.0",
            ],
            Some("dependency-guard-lsp-v0.10.0"),
        ),
        (
            &[
                "dependency-guard-lsp-v0.9.0",
                "dependency-guard-lsp-v0.10.0",
            ],
            Some("dependency-guard-lsp-v0.10.0"),
        ),
        (
            &[
                "dependency-guard-lsp-v0.1.0",
                "dependency-guard-lsp-v0.2.0-beta.1",
            ],
            Some("dependency-guard-lsp-v0.1.0"),
        ),
    ];
    for (names, want) in cases {
        assert_eq!(newest_install_dir(&entries(names)), want, "{names:?}");
    }
}

#[test]
fn old_install_dirs_keeps_current_and_foreign_entries() {
    let cases: [(&[&str], &[&str]); 4] = [
        (&[], &[]),
        (&["dependency-guard-lsp-v0.2.0"], &[]),
        (
            &[
                "dependency-guard-lsp-v0.1.0",
                "dependency-guard-lsp-v0.2.0",
                "dependency-guard-lsp-v0.3.0",
            ],
            &["dependency-guard-lsp-v0.1.0", "dependency-guard-lsp-v0.3.0"],
        ),
        (
            &[
                "dependency-guard-lsp.download",
                "dependency-guard-lsp-v0.2.0",
                "notes.txt",
            ],
            &[],
        ),
    ];
    for (names, want) in cases {
        let names = entries(names);
        assert_eq!(
            old_install_dirs(&names, "dependency-guard-lsp-v0.2.0"),
            want,
            "{names:?}"
        );
    }
}

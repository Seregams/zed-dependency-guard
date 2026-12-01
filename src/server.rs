use std::fs;
use std::io::ErrorKind;

use zed_extension_api::{
    self as zed, GithubRelease, GithubReleaseOptions, LanguageServerId,
    LanguageServerInstallationStatus, Result,
};

use crate::constants::{DOWNLOAD_DIR, GITHUB_REPOSITORY, SERVER_BINARY, WORK_DIR};
use crate::release::{install_dir, newest_install_dir, old_install_dirs, server_asset};
use crate::types::{DependencyGuardExtension, ServerAsset};

impl DependencyGuardExtension {
    pub(crate) fn get_or_install_server(
        &mut self,
        language_server_id: &LanguageServerId,
    ) -> Result<String> {
        if let Some(path) = self.server_path.as_ref().filter(|path| is_file(path)) {
            return Ok(path.clone());
        }
        let path = install_latest_server(language_server_id)?;
        self.server_path = Some(path.clone());
        Ok(path)
    }
}

fn install_latest_server(language_server_id: &LanguageServerId) -> Result<String> {
    let (os, architecture) = zed::current_platform();
    let asset = server_asset(os, architecture).ok_or_else(|| {
        format!(
            "`{SERVER_BINARY}` has no release build for this platform: build it from source and set `lsp.{language_server_id}.binary.path` in Zed settings"
        )
    })?;

    zed::set_language_server_installation_status(
        language_server_id,
        &LanguageServerInstallationStatus::CheckingForUpdate,
    );
    let options = GithubReleaseOptions {
        require_assets: true,
        pre_release: false,
    };
    match zed::latest_github_release(GITHUB_REPOSITORY, options) {
        Ok(release) => install_release(language_server_id, &release, &asset),
        Err(release_err) => installed_server(&asset).map_err(|installed_err| {
            format!(
                "find the latest release of {GITHUB_REPOSITORY}: {release_err}; no downloaded `{SERVER_BINARY}` to fall back on: {installed_err}"
            )
        }),
    }
}

fn install_release(
    language_server_id: &LanguageServerId,
    release: &GithubRelease,
    asset: &ServerAsset,
) -> Result<String> {
    let dir = install_dir(&release.version).ok_or_else(|| {
        format!(
            "release tag `{}` of {GITHUB_REPOSITORY} is not a valid directory name",
            release.version
        )
    })?;
    let path = format!("{dir}/{}", asset.binary);
    if !is_file(&path) {
        let download = release
            .assets
            .iter()
            .find(|candidate| candidate.name == asset.name)
            .ok_or_else(|| {
                format!(
                    "release {} of {GITHUB_REPOSITORY} has no asset `{}`",
                    release.version, asset.name
                )
            })?;
        zed::set_language_server_installation_status(
            language_server_id,
            &LanguageServerInstallationStatus::Downloading,
        );
        download_server(&download.download_url, asset, &dir)?;
    }
    let _ = remove_old_installs(&dir);
    Ok(path)
}

fn download_server(url: &str, asset: &ServerAsset, dir: &str) -> Result<()> {
    remove_dir_if_exists(DOWNLOAD_DIR)?;
    zed::download_file(url, DOWNLOAD_DIR, asset.file_type)
        .map_err(|err| format!("download {url}: {err}"))?;

    let downloaded = format!("{DOWNLOAD_DIR}/{}", asset.binary);
    if !is_file(&downloaded) {
        return Err(format!("{} has no `{}`", asset.name, asset.binary));
    }
    zed::make_file_executable(&downloaded)
        .map_err(|err| format!("make {downloaded} executable: {err}"))?;

    remove_dir_if_exists(dir)?;
    fs::rename(DOWNLOAD_DIR, dir).map_err(|err| format!("move {DOWNLOAD_DIR} to {dir}: {err}"))
}

fn installed_server(asset: &ServerAsset) -> Result<String> {
    let entries = work_dir_entries()?;
    let dir =
        newest_install_dir(&entries).ok_or_else(|| "nothing was downloaded before".to_string())?;
    let path = format!("{dir}/{}", asset.binary);
    if !is_file(&path) {
        return Err(format!("{path} is missing"));
    }
    Ok(path)
}

fn remove_old_installs(current: &str) -> Result<()> {
    for dir in old_install_dirs(&work_dir_entries()?, current) {
        fs::remove_dir_all(dir).map_err(|err| format!("remove {dir}: {err}"))?;
    }
    Ok(())
}

fn work_dir_entries() -> Result<Vec<String>> {
    fs::read_dir(WORK_DIR)
        .map_err(|err| format!("list the extension directory: {err}"))?
        .map(|entry| {
            entry
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .map_err(|err| format!("list the extension directory: {err}"))
        })
        .collect()
}

fn remove_dir_if_exists(path: &str) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() != ErrorKind::NotFound => Err(format!("remove {path}: {err}")),
        _ => Ok(()),
    }
}

fn is_file(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

use zed_extension_api::DownloadedFileType;

#[derive(Default)]
pub struct DependencyGuardExtension {
    pub(crate) server_path: Option<String>,
}

#[derive(Debug, PartialEq)]
pub struct ServerAsset {
    pub name: String,
    pub file_type: DownloadedFileType,
    pub binary: String,
}

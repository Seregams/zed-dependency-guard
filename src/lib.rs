mod constants;
mod types;

use zed_extension_api::{self as zed, LanguageServerId, Result, settings::LspSettings};

use constants::SERVER_BINARY;
use types::DependencyGuardExtension;

impl zed::Extension for DependencyGuardExtension {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<zed::Command> {
        if let Some(command) = command_from_settings(language_server_id, worktree)? {
            return Ok(command);
        }

        let path = worktree.which(SERVER_BINARY).ok_or_else(|| {
            format!(
                "`{SERVER_BINARY}` not found: add it to PATH or set `lsp.{language_server_id}.binary.path` in Zed settings"
            )
        })?;

        Ok(zed::Command {
            command: path,
            args: Vec::new(),
            env: worktree.shell_env(),
        })
    }

    fn language_server_workspace_configuration(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<Option<zed::serde_json::Value>> {
        Ok(lsp_settings(language_server_id, worktree)?.settings)
    }
}

fn lsp_settings(
    language_server_id: &LanguageServerId,
    worktree: &zed::Worktree,
) -> Result<LspSettings> {
    LspSettings::for_worktree(language_server_id.as_ref(), worktree)
        .map_err(|err| format!("read `lsp.{language_server_id}` settings: {err}"))
}

fn command_from_settings(
    language_server_id: &LanguageServerId,
    worktree: &zed::Worktree,
) -> Result<Option<zed::Command>> {
    let Some(binary) = lsp_settings(language_server_id, worktree)?.binary else {
        return Ok(None);
    };
    let Some(path) = binary.path else {
        return Ok(None);
    };

    Ok(Some(zed::Command {
        command: path,
        args: binary.arguments.unwrap_or_default(),
        env: worktree.shell_env(),
    }))
}

zed::register_extension!(DependencyGuardExtension);

//! HTTP reload policy and its app-owned, non-cancelling admission boundary.

use std::path::{Component, Path};

use mihomo_api::{ConfigReloadError, ConfigReloadReceipt, ConfigReloadRequest, ConfigReloader};
use mihomo_config::{parse_config_str, Config, General};

use crate::{ReloadError, ReloadHandle};

impl ConfigReloader for ReloadHandle {
    fn reload(
        &self,
        request: ConfigReloadRequest,
    ) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        let receipt = self.http_request(request).map_err(api_error)?;
        // The receipt owns no preparation/commit job. The serving supervisor
        // continues accepted work if the HTTP peer or its deadline disappears.
        Ok(Box::pin(async move { receipt.await.map_err(api_error) }))
    }
}

fn api_error(error: ReloadError) -> ConfigReloadError {
    match error {
        ReloadError::Busy => ConfigReloadError::Busy,
        ReloadError::Stopped => ConfigReloadError::Stopped,
        ReloadError::RequiresRestart => ConfigReloadError::RequiresRestart,
        ReloadError::InvalidConfig => ConfigReloadError::InvalidConfig,
        ReloadError::InvalidPath => ConfigReloadError::InvalidPath,
        ReloadError::PreparationFailed => ConfigReloadError::PreparationFailed,
        ReloadError::CommitFailed => ConfigReloadError::CommitFailed,
        ReloadError::Stale => ConfigReloadError::Stale,
        ReloadError::RetainedLimit => ConfigReloadError::RetainedLimit,
        ReloadError::RecoveryRequired => ConfigReloadError::RecoveryRequired,
        ReloadError::Unavailable => ConfigReloadError::Unavailable,
        ReloadError::CommittedButStopped => ConfigReloadError::CommittedButStopped,
    }
}

pub(crate) fn prepare_config(
    current: &Config,
    directory: &Path,
    request: ConfigReloadRequest,
) -> Result<(Config, bool), ReloadError> {
    let mut config = if request.payload.is_empty() {
        read_config(directory, &request.path)?
    } else {
        // A nonempty payload wins before any path validation or filesystem IO.
        parse_config_str(&request.payload).map_err(|_| ReloadError::InvalidConfig)?
    };
    // Go HTTP ApplyConfig does not recreate the hub's controller routes. Keep
    // the effective controller policy rather than advertise unused new secrets.
    config.controller = current.controller.clone();
    if !request.force {
        preserve_listeners(&current.general, &mut config.general);
    }
    Ok((config, request.force))
}

fn preserve_listeners(current: &General, config: &mut General) {
    config.port = current.port;
    config.socks_port = current.socks_port;
    config.mixed_port = current.mixed_port;
    config.redir_port = current.redir_port;
    config.tproxy_port = current.tproxy_port;
    config.allow_lan = current.allow_lan;
    config.bind_address.clone_from(&current.bind_address);
}

fn read_config(directory: &Path, requested: &str) -> Result<Config, ReloadError> {
    let root = directory
        .canonicalize()
        .map_err(|_| ReloadError::InvalidPath)?;
    let relative = if requested.is_empty() {
        Path::new("config.yaml")
    } else {
        let path = Path::new(requested);
        if !path.is_absolute()
            || requested.len() > 4096
            || requested.chars().any(char::is_control)
            || path.components().any(|part| part == Component::ParentDir)
        {
            return Err(ReloadError::InvalidPath);
        }
        path.strip_prefix(directory)
            .or_else(|_| path.strip_prefix(&root))
            .map_err(|_| ReloadError::InvalidPath)?
    };
    // Reuse the existing openat/O_NOFOLLOW/O_NONBLOCK regular-file reader.
    // This bounds allocation and avoids symlink/FIFO traversal without a new
    // path-validation abstraction or opening arbitrary authenticated paths.
    let source = crate::provider_store::read(&root, relative, 4 * 1024 * 1024)
        .map_err(|_| ReloadError::InvalidPath)?;
    let text = std::str::from_utf8(&source.bytes).map_err(|_| ReloadError::InvalidConfig)?;
    parse_config_str(text).map_err(|_| ReloadError::InvalidConfig)
}

pub(crate) fn validate(
    current: &Config,
    candidate: &Config,
    directory: &Path,
    rebind: bool,
) -> Result<(), ReloadError> {
    if !rebind {
        return crate::reload_policy::validate(current, candidate, directory);
    }
    let mut comparable = current.clone();
    comparable.general.port = candidate.general.port;
    comparable.general.socks_port = candidate.general.socks_port;
    comparable.general.mixed_port = candidate.general.mixed_port;
    comparable.general.allow_lan = candidate.general.allow_lan;
    comparable
        .general
        .bind_address
        .clone_from(&candidate.general.bind_address);
    // Transparent loop guards currently contain the initial socket plan.
    // Changing conventional endpoints while they are active needs their own
    // dynamic guard transaction; never silently permit a new proxy loop.
    let transparent = |config: &Config| {
        [config.general.redir_port, config.general.tproxy_port]
            .into_iter()
            .any(|port| port.is_some_and(|port| port != 0))
    };
    if (transparent(current) || transparent(candidate))
        && crate::reload_policy::validate(current, &comparable, directory).is_err()
    {
        return Err(ReloadError::RequiresRestart);
    }
    crate::reload_policy::validate(&comparable, candidate, directory)
}

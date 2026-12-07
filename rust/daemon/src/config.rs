use std::{ffi::OsString, path::PathBuf, time::Duration};

use anyhow::{bail, Result};
use clap::Parser;

#[derive(Clone, Debug, Parser)]
#[command(name = "sshpiperd", version = env!("SSHPIPERD_VERSION"), trailing_var_arg = true)]
pub struct Config {
    #[arg(
        long,
        short = 'l',
        env = "SSHPIPERD_ADDRESS",
        default_value = "0.0.0.0"
    )]
    pub address: String,
    #[arg(long, short = 'p', env = "SSHPIPERD_PORT", default_value_t = 2222)]
    pub port: u16,
    #[arg(
        long,
        short = 'i',
        env = "SSHPIPERD_SERVER_KEY",
        default_value = "/etc/ssh/ssh_host_ed25519_key"
    )]
    pub server_key: String,
    #[arg(long, env = "SSHPIPERD_SERVER_KEY_DATA")]
    pub server_key_data: Option<String>,
    #[arg(long, env = "SSHPIPERD_SERVER_CERT")]
    pub server_cert: Option<String>,
    #[arg(long, env = "SSHPIPERD_SERVER_CERT_DATA")]
    pub server_cert_data: Option<String>,
    #[arg(long, env = "SSHPIPERD_SERVER_KEY_GENERATE_MODE", default_value = "disable",
        value_parser = ["disable", "notexist", "always"])]
    pub server_key_generate_mode: String,
    #[arg(long, env = "SSHPIPERD_SERVER_KEY_GENERATE_TYPE", default_value = "ed25519",
        value_parser = ["ed25519", "ssh-mldsa44-ed25519"])]
    pub server_key_generate_type: String,
    #[arg(long, env = "SSHPIPERD_LOGIN_GRACE_TIME", default_value = "30s", value_parser = humantime::parse_duration)]
    pub login_grace_time: Duration,
    #[arg(long, env = "SSHPIPERD_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
    #[arg(long, env = "SSHPIPERD_LOG_FORMAT", default_value = "text", value_parser = ["text", "json"])]
    pub log_format: String,
    #[arg(long, env = "SSHPIPERD_SCREEN_RECORDING_DIR")]
    pub screen_recording_dir: Option<String>,
    #[arg(long, env = "SSHPIPERD_SCREEN_RECORDING_FORMAT", default_value = "asciicast",
        value_parser = ["asciicast", "typescript"])]
    pub screen_recording_format: String,
    #[arg(long, env = "SSHPIPERD_USERNAME_AS_RECORDDIR", default_value_t = false,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub username_as_recorddir: bool,
    /// Grant one peer access to established SSH messages: INSTANCE:filter|observe:up|down:TYPE[,TYPE...].
    #[arg(
        long = "packet-hook",
        env = "SSHPIPERD_PACKET_HOOK",
        value_delimiter = ';'
    )]
    pub packet_hooks: Vec<crate::packet_hooks::Grant>,
    #[arg(long, env = "SSHPIPERD_BANNERTEXT")]
    pub banner_text: Option<String>,
    #[arg(long, env = "SSHPIPERD_BANNERFILE")]
    pub banner_file: Option<String>,
    #[arg(long, env = "SSHPIPERD_UPSTREAM_BANNER_MODE", default_value = "passthrough",
        value_parser = ["passthrough", "ignore", "dedup", "first-only"])]
    pub upstream_banner_mode: String,
    #[arg(long, env = "SSHPIPERD_DROP_HOSTKEYS_MESSAGE", default_value_t = false,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub drop_hostkeys_message: bool,
    #[arg(long, env = "SSHPIPERD_REPLY_PING", default_value_t = true,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub reply_ping: bool,
    #[arg(long, env = "SSHPIPERD_DISABLE_LOCAL_FORWARDING", default_value_t = false,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub disable_local_forwarding: bool,
    #[arg(long, env = "SSHPIPERD_DISABLE_REMOTE_FORWARDING", default_value_t = false,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub disable_remote_forwarding: bool,
    #[arg(long, env = "SSHPIPERD_ALLOWED_CHANNEL_TYPES", value_delimiter = ',')]
    pub allowed_channel_types: Vec<String>,
    #[arg(long, env = "SSHPIPERD_DENIED_CHANNEL_TYPES", value_delimiter = ',')]
    pub denied_channel_types: Vec<String>,
    #[arg(long, env = "SSHPIPERD_ALLOWED_GLOBAL_REQUESTS", value_delimiter = ',')]
    pub allowed_global_requests: Vec<String>,
    #[arg(long, env = "SSHPIPERD_DENIED_GLOBAL_REQUESTS", value_delimiter = ',')]
    pub denied_global_requests: Vec<String>,
    #[arg(long, env = "SSHPIPERD_INJECT_ENV", value_delimiter = ',')]
    pub inject_env: Vec<String>,
    #[arg(long, env = "SSHPIPERD_ALLOWED_PROXY_ADDRESSES", value_delimiter = ',')]
    pub allowed_proxy_addresses: Vec<ipnet::IpNet>,
    #[arg(long, env = "SSHPIPERD_PROXY_READ_HEADER_TIMEOUT", default_value = "200ms", value_parser = humantime::parse_duration)]
    pub proxy_read_header_timeout: Duration,
    #[arg(
        long,
        env = "SSHPIPERD_ALLOWED_DOWNSTREAM_KEYEXCHANGE_ALGOS",
        value_delimiter = ','
    )]
    pub allowed_downstream_keyexchange_algos: Vec<String>,
    #[arg(
        long,
        env = "SSHPIPERD_ALLOWED_DOWNSTREAM_CIPHERS_ALGOS",
        value_delimiter = ','
    )]
    pub allowed_downstream_ciphers_algos: Vec<String>,
    #[arg(
        long,
        env = "SSHPIPERD_ALLOWED_DOWNSTREAM_MACS_ALGOS",
        value_delimiter = ','
    )]
    pub allowed_downstream_macs_algos: Vec<String>,
    #[arg(
        long,
        env = "SSHPIPERD_ALLOWED_DOWNSTREAM_PUBKEY_ALGOS",
        value_delimiter = ','
    )]
    pub allowed_downstream_pubkey_algos: Vec<String>,
    #[arg(
        long,
        env = "SSHPIPERD_ADMIN_GRPC_ADDRESS",
        default_value = "127.0.0.1"
    )]
    pub admin_grpc_address: String,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_PORT", default_value_t = 0)]
    pub admin_grpc_port: u16,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_ID")]
    pub admin_grpc_id: Option<String>,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_INSECURE", default_value_t = false,
        action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub admin_grpc_insecure: bool,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_TLS_CERT")]
    pub admin_grpc_tls_cert: Option<String>,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_TLS_KEY")]
    pub admin_grpc_tls_key: Option<String>,
    #[arg(long, env = "SSHPIPERD_ADMIN_GRPC_TLS_CACERT")]
    pub admin_grpc_tls_cacert: Option<String>,
    #[arg(allow_hyphen_values = true)]
    pub plugins: Vec<OsString>,
}

impl Config {
    pub fn log_filter(&self) -> Result<tracing_subscriber::EnvFilter> {
        let level = match self.log_level.to_ascii_lowercase().as_str() {
            "fatal" | "panic" => "error",
            _ => &self.log_level,
        };
        Ok(tracing_subscriber::EnvFilter::try_new(format!(
            "warn,sshpiperd={level},sshpiper_transport={level}"
        ))?)
    }

    pub fn validate(&self) -> Result<()> {
        self.transport_algorithms()?;
        self.channel_policy()?;
        self.global_request_policy()?;
        for algorithm in &self.allowed_downstream_pubkey_algos {
            if !crate::auth::SUPPORTED_SIGNATURE_ALGORITHMS.contains(&algorithm.as_str()) {
                bail!("unsupported downstream public-key algorithm {algorithm:?}");
            }
        }
        if self.admin_grpc_port != 0 {
            let has_tls = self.admin_grpc_tls_cert.is_some()
                || self.admin_grpc_tls_key.is_some()
                || self.admin_grpc_tls_cacert.is_some();
            if self.admin_grpc_insecure && has_tls {
                bail!("--admin-grpc-insecure cannot be combined with TLS options");
            }
            if !self.admin_grpc_insecure
                && (self.admin_grpc_tls_cert.is_none() || self.admin_grpc_tls_key.is_none())
            {
                bail!("admin gRPC API requires --admin-grpc-tls-cert and --admin-grpc-tls-key (or pass --admin-grpc-insecure to disable TLS)");
            }
        }
        for entry in &self.inject_env {
            if !entry
                .split_once('=')
                .is_some_and(|(key, _)| !key.is_empty())
            {
                bail!("invalid --inject-env {entry:?}: expected KEY=VALUE");
            }
        }
        Ok(())
    }

    pub(crate) fn channel_policy(&self) -> Result<crate::typepolicy::TypePolicy> {
        crate::typepolicy::TypePolicy::new(
            "channel-types",
            &self.allowed_channel_types,
            &self.denied_channel_types,
            if self.disable_local_forwarding {
                &["direct-tcpip", "direct-streamlocal@openssh.com"]
            } else {
                &[]
            },
        )
    }

    pub(crate) fn global_request_policy(&self) -> Result<crate::typepolicy::TypePolicy> {
        crate::typepolicy::TypePolicy::new(
            "global-requests",
            &self.allowed_global_requests,
            &self.denied_global_requests,
            if self.disable_remote_forwarding {
                &[
                    "tcpip-forward",
                    "cancel-tcpip-forward",
                    "streamlocal-forward@openssh.com",
                    "cancel-streamlocal-forward@openssh.com",
                ]
            } else {
                &[]
            },
        )
    }

    pub fn transport_algorithms(&self) -> Result<sshpiper_transport::Algorithms> {
        Ok(sshpiper_transport::Algorithms::new(
            &self.allowed_downstream_keyexchange_algos,
            &self.allowed_downstream_ciphers_algos,
            &self.allowed_downstream_macs_algos,
        )?)
    }

    pub(crate) fn recorder_command(&self) -> Result<Option<Vec<OsString>>> {
        let Some(dir) = &self.screen_recording_dir else {
            return Ok(None);
        };
        let bundled = std::env::current_exe()?
            .with_file_name("plugins")
            .join("screenrecorder");
        let binary = plugin_executable(bundled).or_else(|| {
            std::env::var_os("SSHPIPERD_PLUGIN_PATH").and_then(|path| plugin_executable(PathBuf::from(path).join("screenrecorder")))
        }).ok_or_else(|| anyhow::anyhow!("screen recording requires the bundled screenrecorder plugin (or SSHPIPERD_PLUGIN_PATH)"))?;
        let mut args = vec![
            binary.into_os_string(),
            "--dir".into(),
            dir.into(),
            "--format".into(),
            (&self.screen_recording_format).into(),
        ];
        if self.username_as_recorddir {
            args.push("--username-as-recorddir".into());
        }
        Ok(Some(args))
    }

    pub fn plugin_commands(&self) -> Result<Vec<Vec<OsString>>> {
        let mut arguments = self.plugins.clone();
        if arguments.is_empty() {
            if let Some(plugin) = std::env::var_os("PLUGIN") {
                let mut directories = vec![std::env::current_exe()?
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("executable has no parent directory"))?
                    .join("plugins")];
                if let Some(path) = std::env::var_os("SSHPIPERD_PLUGIN_PATH") {
                    directories.push(path.into());
                }
                let found = directories
                    .iter()
                    .map(|dir| dir.join(&plugin))
                    .find_map(plugin_executable);
                arguments.push(found.map(|path| path.into_os_string()).unwrap_or(plugin));
            }
        }
        let commands: Vec<_> = arguments
            .split(|arg| arg == "--")
            .filter(|command| !command.is_empty())
            .map(|command| command.to_vec())
            .collect();
        if commands.is_empty() {
            bail!("at least one plugin is required");
        }
        Ok(commands)
    }
}

fn plugin_executable(path: PathBuf) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path);
    }
    #[cfg(windows)]
    if path.extension().is_none() {
        let exe = path.with_extension("exe");
        return exe.is_file().then_some(exe);
    }
    None
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn resolves_extensionless_plugin_executables() {
        let directory = tempfile::tempdir().unwrap();
        let name = directory.path().join("workingdir");
        let exe = name.with_extension("exe");
        std::fs::write(&exe, []).unwrap();
        assert_eq!(plugin_executable(name.clone()), Some(exe.clone()));
        assert_eq!(plugin_executable(exe.clone()), Some(exe));
        std::fs::write(&name, []).unwrap();
        assert_eq!(plugin_executable(name.clone()), Some(name));
    }
}

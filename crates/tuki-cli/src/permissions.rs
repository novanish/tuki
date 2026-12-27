//! CLI permissions are opt-in. The terminal only prompts when both stdin and
//! stderr are interactive. Configuration paths are relative to their file.
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use serde::Deserialize;
use tuki_runtime::permissions::{
    PermissionDecision, PermissionDescriptor, PermissionKind, PermissionPrompter,
    PermissionRequest, PermissionsBuilder, PermissionsContainer,
};

#[derive(Args, Debug, Default)]
pub struct PermissionFlags {
    /// Enable the permission model
    #[arg(long, short = 'P', alias = "permission")]
    permissions: bool,
    /// Grant all permissions except explicit denials
    #[arg(long, short = 'A')]
    allow_all: bool,
    /// Deny all permissions
    #[arg(long)]
    deny_all: bool,
    /// Do not prompt for permission
    #[arg(long)]
    no_prompt: bool,
    /// Allow read permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_read: Vec<String>,
    /// Deny read permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_read: Vec<String>,
    /// Allow write permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_write: Vec<String>,
    /// Deny write permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_write: Vec<String>,
    /// Allow net permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_net: Vec<String>,
    /// Deny net permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_net: Vec<String>,
    /// Allow outbound network access, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_net_connect: Vec<String>,
    /// Deny outbound network access, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_net_connect: Vec<String>,
    /// Allow listening network access, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_net_listen: Vec<String>,
    /// Deny listening network access, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_net_listen: Vec<String>,
    /// Allow env permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_env: Vec<String>,
    /// Deny env permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_env: Vec<String>,
    /// Allow run permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_run: Vec<String>,
    /// Deny run permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_run: Vec<String>,
    /// Allow sys permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_sys: Vec<String>,
    /// Deny sys permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_sys: Vec<String>,
    /// Allow ffi permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_ffi: Vec<String>,
    /// Deny ffi permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_ffi: Vec<String>,
    /// Allow addons permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_addons: Vec<String>,
    /// Deny addons permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_addons: Vec<String>,
    /// Allow import permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    allow_import: Vec<String>,
    /// Deny import permission, optionally scoped to comma-separated resources
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    deny_import: Vec<String>,
    /// Allow worker permission
    #[arg(long)]
    allow_worker: bool,
    /// Deny worker permission
    #[arg(long)]
    deny_worker: bool,
    /// Allow inspector permission
    #[arg(long)]
    allow_inspector: bool,
    /// Deny inspector permission
    #[arg(long)]
    deny_inspector: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Scope {
    All(bool),
    Resources(Vec<String>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Rule {
    Scope(Scope),
    Combined {
        allow: Option<Scope>,
        deny: Option<Scope>,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionConfig {
    pub prompt: Option<bool>,
    pub allow_all: Option<bool>,
    pub deny_all: Option<bool>,
    pub read: Option<Rule>,
    pub write: Option<Rule>,
    pub net: Option<Rule>,
    pub net_connect: Option<Rule>,
    pub net_listen: Option<Rule>,
    pub env: Option<Rule>,
    pub run: Option<Rule>,
    pub sys: Option<Rule>,
    pub ffi: Option<Rule>,
    pub addons: Option<Rule>,
    pub import: Option<Rule>,
    pub worker: Option<Rule>,
    pub inspector: Option<Rule>,
}

fn descriptor(
    kind: PermissionKind,
    value: &str,
    base: &Path,
    deny: bool,
) -> Result<PermissionDescriptor, String> {
    if value.is_empty() {
        return Ok(PermissionDescriptor::category(kind));
    }
    let path = match kind {
        PermissionKind::Read
        | PermissionKind::Write
        | PermissionKind::Run
        | PermissionKind::Ffi
        | PermissionKind::Addons
        | PermissionKind::Import => {
            if let Some(rest) = value.strip_prefix("~/") {
                let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                    .ok_or("Cannot expand ~ without a home directory")?;
                Some(PathBuf::from(home).join(rest))
            } else {
                None
            }
        }
        _ => None,
    };
    let value = match &path {
        Some(path) => path.to_str().ok_or("Permission path must be Unicode")?,
        None => value,
    };
    if deny {
        PermissionDescriptor::new_denial_at(kind, value, base)
    } else {
        PermissionDescriptor::new_at(kind, value, base)
    }
    .map_err(|error| format!("Invalid {} permission: {error}", kind.as_str()))
}

fn rule(
    builder: PermissionsBuilder,
    descriptor: PermissionDescriptor,
    deny: bool,
) -> PermissionsBuilder {
    if deny {
        builder.deny(descriptor)
    } else {
        builder.allow(descriptor)
    }
}

fn add_scope(
    mut builder: PermissionsBuilder,
    kind: PermissionKind,
    scope: &Scope,
    deny: bool,
    base: &Path,
) -> Result<PermissionsBuilder, String> {
    match scope {
        Scope::All(true) => builder = rule(builder, PermissionDescriptor::category(kind), deny),
        Scope::All(false) => {}
        Scope::Resources(values) => {
            for value in values {
                if value.is_empty() {
                    return Err("Empty permission resource".into());
                }
                builder = rule(builder, descriptor(kind, value, base, deny)?, deny);
            }
        }
    };
    Ok(builder)
}

fn add_cli(
    mut builder: PermissionsBuilder,
    kind: PermissionKind,
    values: &[String],
    deny: bool,
    base: &Path,
) -> Result<PermissionsBuilder, String> {
    for values in values {
        if values.is_empty() {
            builder = rule(builder, PermissionDescriptor::category(kind), deny);
        } else {
            let resources = if values.starts_with('"') {
                vec![
                    serde_json::from_str::<String>(values)
                        .map_err(|error| format!("Invalid quoted permission resource: {error}"))?,
                ]
            } else {
                values.split(',').map(str::to_owned).collect()
            };
            for value in resources {
                if value.is_empty() {
                    return Err("Empty permission resource".into());
                }
                builder = rule(builder, descriptor(kind, &value, base, deny)?, deny);
            }
        }
    }
    Ok(builder)
}

impl PermissionFlags {
    pub fn enabled(&self) -> bool {
        self.permissions
            || self.allow_all
            || self.deny_all
            || self.no_prompt
            || !self.allow_read.is_empty()
            || !self.deny_read.is_empty()
            || !self.allow_write.is_empty()
            || !self.deny_write.is_empty()
            || !self.allow_net.is_empty()
            || !self.deny_net.is_empty()
            || !self.allow_net_connect.is_empty()
            || !self.deny_net_connect.is_empty()
            || !self.allow_net_listen.is_empty()
            || !self.deny_net_listen.is_empty()
            || !self.allow_env.is_empty()
            || !self.deny_env.is_empty()
            || !self.allow_run.is_empty()
            || !self.deny_run.is_empty()
            || !self.allow_sys.is_empty()
            || !self.deny_sys.is_empty()
            || !self.allow_ffi.is_empty()
            || !self.deny_ffi.is_empty()
            || !self.allow_addons.is_empty()
            || !self.deny_addons.is_empty()
            || !self.allow_import.is_empty()
            || !self.deny_import.is_empty()
            || self.allow_worker
            || self.deny_worker
            || self.allow_inspector
            || self.deny_inspector
    }

    pub fn build(
        &self,
        config: Option<(&PermissionConfig, &Path)>,
    ) -> Result<PermissionsContainer, String> {
        if !self.enabled() && config.is_none() {
            return Ok(PermissionsContainer::default());
        }
        let mut builder = PermissionsContainer::builder();
        if let Some((config, base)) = config {
            if config.allow_all == Some(true) {
                builder = builder.allow_all();
            }
            if config.deny_all == Some(true) {
                builder = builder.deny_all();
            }
            let base = std::path::absolute(base).map_err(|error| error.to_string())?;
            for (kind, value) in [
                (PermissionKind::Read, &config.read),
                (PermissionKind::Write, &config.write),
                (PermissionKind::Net, &config.net),
                (PermissionKind::NetConnect, &config.net_connect),
                (PermissionKind::NetListen, &config.net_listen),
                (PermissionKind::Env, &config.env),
                (PermissionKind::Run, &config.run),
                (PermissionKind::Sys, &config.sys),
                (PermissionKind::Ffi, &config.ffi),
                (PermissionKind::Addons, &config.addons),
                (PermissionKind::Import, &config.import),
                (PermissionKind::Worker, &config.worker),
                (PermissionKind::Inspector, &config.inspector),
            ] {
                match value {
                    Some(Rule::Scope(Scope::All(false))) => {
                        builder = builder.deny(PermissionDescriptor::category(kind))
                    }
                    Some(Rule::Scope(scope)) => {
                        builder = add_scope(builder, kind, scope, false, &base)?
                    }
                    Some(Rule::Combined { allow, deny }) => {
                        if let Some(allow) = allow {
                            builder = add_scope(builder, kind, allow, false, &base)?;
                        }
                        if let Some(deny) = deny {
                            builder = add_scope(builder, kind, deny, true, &base)?;
                        }
                    }
                    None => {}
                }
            }
        }
        if self.allow_all {
            builder = builder.allow_all();
        }
        if self.deny_all {
            builder = builder.deny_all();
        }
        let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
        builder = add_cli(builder, PermissionKind::Read, &self.allow_read, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Read, &self.deny_read, true, &cwd)?;
        builder = add_cli(
            builder,
            PermissionKind::Write,
            &self.allow_write,
            false,
            &cwd,
        )?;
        builder = add_cli(builder, PermissionKind::Write, &self.deny_write, true, &cwd)?;
        builder = add_cli(builder, PermissionKind::Net, &self.allow_net, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Net, &self.deny_net, true, &cwd)?;
        builder = add_cli(
            builder,
            PermissionKind::NetConnect,
            &self.allow_net_connect,
            false,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::NetConnect,
            &self.deny_net_connect,
            true,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::NetListen,
            &self.allow_net_listen,
            false,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::NetListen,
            &self.deny_net_listen,
            true,
            &cwd,
        )?;
        builder = add_cli(builder, PermissionKind::Env, &self.allow_env, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Env, &self.deny_env, true, &cwd)?;
        builder = add_cli(builder, PermissionKind::Run, &self.allow_run, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Run, &self.deny_run, true, &cwd)?;
        builder = add_cli(builder, PermissionKind::Sys, &self.allow_sys, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Sys, &self.deny_sys, true, &cwd)?;
        builder = add_cli(builder, PermissionKind::Ffi, &self.allow_ffi, false, &cwd)?;
        builder = add_cli(builder, PermissionKind::Ffi, &self.deny_ffi, true, &cwd)?;
        builder = add_cli(
            builder,
            PermissionKind::Addons,
            &self.allow_addons,
            false,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::Addons,
            &self.deny_addons,
            true,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::Import,
            &self.allow_import,
            false,
            &cwd,
        )?;
        builder = add_cli(
            builder,
            PermissionKind::Import,
            &self.deny_import,
            true,
            &cwd,
        )?;
        if self.allow_worker {
            builder = rule(
                builder,
                PermissionDescriptor::category(PermissionKind::Worker),
                false,
            );
        }
        if self.deny_worker {
            builder = rule(
                builder,
                PermissionDescriptor::category(PermissionKind::Worker),
                true,
            );
        }
        if self.allow_inspector {
            builder = rule(
                builder,
                PermissionDescriptor::category(PermissionKind::Inspector),
                false,
            );
        }
        if self.deny_inspector {
            builder = rule(
                builder,
                PermissionDescriptor::category(PermissionKind::Inspector),
                true,
            );
        }

        if !self.no_prompt
            && config.is_none_or(|(config, _)| config.prompt != Some(false))
            && io::stdin().is_terminal()
            && io::stderr().is_terminal()
        {
            builder = builder.prompter(TerminalPrompter);
        }
        Ok(builder.build())
    }
}

/// Shared by workers through the parent policy. Render untrusted strings with
/// visible escaping so module names cannot inject terminal control sequences.
struct TerminalPrompter;

fn scoped_flag(kind: PermissionKind, resource: &str) -> String {
    // A JSON string keeps commas and control characters in one resource. The
    // shell receives it as a literal argument and the CLI decodes it once.
    let mut encoded = serde_json::Value::String(resource.to_owned()).to_string();
    for character in resource
        .chars()
        .filter(|character| crate::diagnostics::is_format_control(*character))
    {
        encoded = encoded.replace(character, &format!("\\u{:04x}", character as u32));
    }
    let flag = format!("--allow-{}={encoded}", kind.as_str());
    let quoted = if cfg!(windows) {
        flag.replace('\'', "''")
    } else {
        flag.replace('\'', "'\"'\"'")
    };
    format!("'{quoted}'")
}

impl PermissionPrompter for TerminalPrompter {
    fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return PermissionDecision::Deny;
        }
        let result = (|| -> io::Result<PermissionDecision> {
            let input = tuki_runtime::terminal_input::PromptInput::acquire_cancellable(
                &request.cancellation,
            )?;
            let mut mode = crate::terminal::Mode::acquire()?;
            let _stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            let escape = crate::diagnostics::metadata;
            let paint = crate::diagnostics::paint;
            writeln!(
                stderr,
                "┏ {} Tuki requests {} access{}.",
                paint("⚠", "33;1"),
                paint(request.descriptor.kind().as_str(), "35;1"),
                request
                    .descriptor
                    .resource()
                    .map(|resource| {
                        format!(
                            " to {}",
                            paint(
                                &escape(&serde_json::Value::String(resource).to_string()),
                                "36;1"
                            )
                        )
                    })
                    .unwrap_or_default(),
            )?;
            if let Some(api) = &request.api_name {
                writeln!(stderr, "┠─ Requested by `{}` API.", escape(api))?;
            }
            if std::env::var("TUKI_TRACE_PERMISSIONS").as_deref() == Ok("1") {
                for frame in &request.stack {
                    if let Some(file) = &frame.file {
                        writeln!(
                            stderr,
                            "┃  at {} ({}:{}:{})",
                            escape(frame.function.as_deref().unwrap_or("<anonymous>")),
                            escape(file),
                            frame.line.unwrap_or(0),
                            frame.column.unwrap_or(0)
                        )?;
                    }
                }
            } else {
                writeln!(
                    stderr,
                    "┠─ Set TUKI_TRACE_PERMISSIONS=1 to see a stack trace."
                )?;
            }
            writeln!(
                stderr,
                "┠─ Learn more at: https://tuki.js.org/docs/permissions#{}",
                match request.descriptor.kind() {
                    PermissionKind::Read | PermissionKind::Write | PermissionKind::Import =>
                        "filesystem",
                    PermissionKind::Net
                    | PermissionKind::NetConnect
                    | PermissionKind::NetListen => "network",
                    PermissionKind::Env | PermissionKind::Sys => "environment-and-system",
                    PermissionKind::Worker => "worker-permissions",
                    PermissionKind::Inspector => "permission-categories",
                    PermissionKind::Run | PermissionKind::Addons | PermissionKind::Ffi =>
                        "subprocesses-native-code-and-storage",
                }
            )?;
            if let Some(resource) = request.descriptor.resource() {
                let flag = scoped_flag(request.descriptor.kind(), &resource);
                writeln!(stderr, "┠─ Run again with {flag} to bypass this prompt.")?;
            }
            writeln!(stderr, "┠─ y: allow this resource; A: allow this category.")?;
            writeln!(stderr, "┠─ n: deny this resource; N: deny this category.")?;
            write!(stderr, "┗ Allow? {} > ", paint("[y/A/n/N]", "32;1"))?;
            stderr.flush()?;
            let bytes = input.read_cancellable(&request.cancellation, || {
                crate::terminal::read(&request.cancellation)
            })?;
            let answer = bytes
                .strip_suffix(b"\r\n")
                .or_else(|| bytes.strip_suffix(b"\r"))
                .or_else(|| bytes.strip_suffix(b"\n"))
                .unwrap_or(&bytes);
            let decision = match answer {
                [b'y' | b'Y'] => PermissionDecision::Allow,
                [b'A'] => PermissionDecision::AllowAll,
                [b'N'] => PermissionDecision::DenyAll,
                _ => PermissionDecision::Deny,
            };
            writeln!(stderr)?;
            mode.restore()?;
            Ok(decision)
        })();
        result.unwrap_or(PermissionDecision::Deny)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        flags: PermissionFlags,
        script: Option<String>,
    }

    #[test]
    fn directional_flags_and_config_merge() {
        let cli = Cli::try_parse_from([
            "tuki",
            "--allow-net",
            "--deny-net-connect=:443",
            "--allow-net-listen=:3000,localhost:8080",
            "--no-prompt",
            "main.js",
        ])
        .unwrap();
        let config = PermissionConfig {
            net_listen: Some(Rule::Combined {
                allow: None,
                deny: Some(Scope::Resources(vec!["localhost:3000".into()])),
            }),
            ..Default::default()
        };
        let policy = cli
            .flags
            .build(Some((&config, &std::env::current_dir().unwrap())))
            .unwrap();
        let has = |kind, resource| {
            policy
                .query(&PermissionDescriptor::new(kind, resource).unwrap())
                .granted()
        };
        assert!(!has(PermissionKind::NetConnect, "localhost:443"));
        assert!(has(PermissionKind::NetListen, "localhost:443"));
        assert!(!has(PermissionKind::NetListen, "localhost:3000"));
        assert!(has(PermissionKind::NetListen, "localhost:8080"));
        assert!(has(PermissionKind::NetConnect, "localhost:8080"));
    }

    #[test]
    fn repeated_flags_and_denials() {
        let cli = Cli::try_parse_from([
            "tuki",
            "-A",
            "--deny-env=SECRET",
            "--deny-env=TOKEN,OTHER",
            "main.js",
        ])
        .unwrap();
        let permissions = cli.flags.build(None).unwrap();
        assert!(permissions.is_enabled());
        for name in ["SECRET", "TOKEN", "OTHER"] {
            let descriptor = PermissionDescriptor::new(PermissionKind::Env, name).unwrap();
            assert!(!permissions.query(&descriptor).granted());
        }
        assert!(permissions.allows_all(PermissionKind::Read));
        assert_eq!(cli.script.as_deref(), Some("main.js"));
    }

    #[test]
    fn quoted_resources_round_trip_without_expanding_the_grant() {
        for resource in [
            "comma,name",
            "quote\"name",
            "line\nbreak",
            "apostrophe'name",
            "\u{202e}name",
        ] {
            let encoded = serde_json::to_string(resource).unwrap();
            let argument = format!("--allow-env={encoded}");
            let cli = Cli::try_parse_from(["tuki", &argument, "--no-prompt"]).unwrap();
            let policy = cli.flags.build(None).unwrap();
            let descriptor = PermissionDescriptor::new(PermissionKind::Env, resource).unwrap();
            assert!(policy.query(&descriptor).granted());
            assert!(!policy.allows_all(PermissionKind::Env));
            assert!(
                !policy
                    .query(&PermissionDescriptor::new(PermissionKind::Env, "OTHER").unwrap())
                    .granted()
            );

            let flag = scoped_flag(PermissionKind::Env, resource);
            assert!(!flag.chars().any(char::is_control));
            assert!(!flag.contains('\u{202e}'));
            assert!(flag.starts_with("'--allow-env="));
        }
    }

    #[test]
    fn malformed_or_empty_quoted_resources_are_rejected() {
        for argument in [
            "--allow-env=\"\"",
            "--allow-env=\"unterminated",
            "--allow-env=\"one\",two",
        ] {
            let cli = Cli::try_parse_from(["tuki", argument]).unwrap();
            assert!(cli.flags.build(None).is_err());
        }
    }

    #[test]
    fn default_is_unrestricted_and_scoped_flags_enable_policy() {
        let cli = Cli::try_parse_from(["tuki", "main.js"]).unwrap();
        assert!(!cli.flags.build(None).unwrap().is_enabled());
        let cli = Cli::try_parse_from([
            "tuki",
            "--no-prompt",
            "--allow-net=example.com:443",
            "main.js",
        ])
        .unwrap();
        let policy = cli.flags.build(None).unwrap();
        assert!(
            policy
                .query(&PermissionDescriptor::new(PermissionKind::Net, "example.com:443").unwrap())
                .granted()
        );
        assert!(
            !policy
                .query(&PermissionDescriptor::new(PermissionKind::Net, "example.com:80").unwrap())
                .granted()
        );
    }
}

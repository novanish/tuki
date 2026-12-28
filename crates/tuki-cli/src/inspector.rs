use clap::{Args, ValueEnum};
use tuki_runtime::inspector::{InspectorOptions, Protocol};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    host: String,
    port: u16,
}

impl std::str::FromStr for Address {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (host, port) = if let Some(bracketed) = value.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .ok_or("Missing IPv6 closing bracket")?;
            host.parse::<std::net::Ipv6Addr>()
                .map_err(|_| "Invalid IPv6 inspector host")?;
            let port = if suffix.is_empty() {
                "9229"
            } else {
                suffix
                    .strip_prefix(':')
                    .ok_or("Unexpected text after IPv6 inspector host")?
            };
            (host, port)
        } else if let Some((host, port)) = value.rsplit_once(':') {
            if host.contains(':') {
                return Err("Enclose IPv6 inspector hosts in brackets".into());
            }
            (if host.is_empty() { "127.0.0.1" } else { host }, port)
        } else if value.bytes().all(|byte| byte.is_ascii_digit()) && !value.is_empty() {
            ("127.0.0.1", value)
        } else {
            (value, "9229")
        };
        if host.is_empty()
            || host
                .chars()
                .any(|ch| ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#'))
        {
            return Err("Invalid inspector host".into());
        }
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Inspector port must be 0 or between 1024 and 65535".into());
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| "Inspector port must be 0 or between 1024 and 65535")?;
        if port != 0 && port < 1024 {
            return Err("Inspector port must be 0 or between 1024 and 65535".into());
        }
        Ok(Self {
            host: host.into(),
            port,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum InspectorProtocol {
    #[default]
    Rdp,
}

#[derive(Args, Debug, Default)]
pub struct InspectorFlags {
    /// Listen for Firefox RDP debugger connections (default: 127.0.0.1:9229)
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "127.0.0.1:9229",
        value_name = "[HOST:]PORT",
        conflicts_with = "inspect_brk",
    )]
    inspect: Option<Address>,

    /// Listen for Firefox RDP and pause before executing user code
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "127.0.0.1:9229",
        value_name = "[HOST:]PORT",
    )]
    inspect_brk: Option<Address>,

    /// Inspector wire protocol (default: rdp)
    #[arg(long, value_enum, value_name = "PROTOCOL")]
    inspect_protocol: Option<InspectorProtocol>,
}

impl InspectorFlags {
    pub fn options(&self, file: Option<&str>) -> Option<InspectorOptions> {
        let address = self.inspect_brk.as_ref().or(self.inspect.as_ref())?;
        Some(InspectorOptions {
            host: address.host.clone(),
            port: address.port,
            break_on_start: self.inspect_brk.is_some(),
            protocol: Protocol::Rdp,
            title: file.unwrap_or("Tuki").into(),
        })
    }

    pub fn switches(&self) -> Vec<String> {
        let Some(options) = self.options(None) else {
            return Vec::new();
        };
        let host = if options.host.contains(':') {
            format!("[{}]", options.host)
        } else {
            options.host
        };
        vec![
            format!(
                "{}={host}:{}",
                if options.break_on_start {
                    "--inspect-brk"
                } else {
                    "--inspect"
                },
                options.port
            ),
            "--inspect-protocol=rdp".into(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::Address;

    #[test]
    fn node_inspector_addresses() {
        for (input, host, port) in [
            ("9229", "127.0.0.1", 9229),
            ("0", "127.0.0.1", 0),
            ("localhost", "localhost", 9229),
            ("127.0.0.1:65535", "127.0.0.1", 65535),
            ("[::1]:9229", "::1", 9229),
        ] {
            let address: Address = input.parse().unwrap();
            assert_eq!(address.host, host);
            assert_eq!(address.port, port);
        }
        for input in [
            "",
            "1023",
            "65536",
            "host:no",
            "::1:9229",
            "host:",
            "http://localhost:9229",
        ] {
            assert!(input.parse::<Address>().is_err(), "{input}");
        }
    }
}

//! Settings from the command line and the optional `ceky.toml`.

use anyhow::{Context, Result};
use ceky_node::NodeConfig;
use clap::Parser;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

const DEFAULT_CONFIG: &str = "ceky.toml";
const DEFAULT_API_PORT: u16 = 9743;

/// Decentralized P2P network node.
///
/// Command line options take precedence over the config file.
#[derive(Parser, Debug, Default)]
#[command(name = "ceky-node", version)]
pub struct Cli {
    /// Config file [default: ceky.toml, if it exists]
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Address to accept connections on [default: 0.0.0.0:9741]
    #[arg(short, long, value_name = "ADDR")]
    tcp_addr: Option<SocketAddr>,

    /// Identity file, created on first start [default: identity.key]
    #[arg(short, long, value_name = "FILE")]
    key_file: Option<PathBuf>,

    /// Nodes to join the network through, separated by commas
    #[arg(short, long, value_name = "ADDR", value_delimiter = ',')]
    seeds: Option<Vec<SocketAddr>>,

    /// Directory for received files [default: downloads]
    #[arg(long, value_name = "DIR")]
    download_dir: Option<PathBuf>,

    /// Maximum number of connections [default: 1024]
    #[arg(long, value_name = "N")]
    max_connections: Option<usize>,

    /// Do not forward traffic between other peers
    #[arg(long)]
    no_relay: bool,

    /// Do not contact STUN servers
    #[arg(long)]
    skip_nat: bool,

    /// Log level: error, warn, info, debug or trace [default: info]
    #[arg(short, long, value_name = "LEVEL")]
    log_level: Option<String>,

    /// Log to the console instead of showing the dashboard
    #[arg(long)]
    daemon: bool,

    /// Port of the HTTP API on localhost [default: 9743]
    #[arg(long, value_name = "PORT")]
    api_port: Option<u16>,

    /// Enable the HTTP API, protected by this key
    #[arg(long, value_name = "KEY", env = "CEKY_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct ConfigFile {
    network: Network,
    bootstrap: Bootstrap,
    node: Node,
    api: Api,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct Network {
    tcp_addr: Option<SocketAddr>,
    max_connections: Option<usize>,
    relay: Option<bool>,
    skip_nat: Option<bool>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct Bootstrap {
    seeds: Option<Vec<SocketAddr>>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct Node {
    key_file: Option<PathBuf>,
    download_dir: Option<PathBuf>,
    log_level: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
struct Api {
    port: Option<u16>,
    key: Option<String>,
}

/// The result of combining all sources.
#[derive(Debug)]
pub struct Settings {
    pub node: NodeConfig,
    pub log_level: String,
    pub daemon: bool,
    pub api_port: u16,
    pub api_key: Option<String>,
}

impl Settings {
    pub fn load(cli: Cli) -> Result<Self> {
        // A file that was asked for has to exist, the default one does not.
        let path = cli.config.clone().unwrap_or_else(|| DEFAULT_CONFIG.into());
        let file = if cli.config.is_some() || path.exists() {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            toml::from_str(&text).with_context(|| format!("invalid {}", path.display()))?
        } else {
            ConfigFile::default()
        };
        Self::merge(cli, file)
    }

    fn merge(cli: Cli, file: ConfigFile) -> Result<Self> {
        let key_file = cli.key_file.or(file.node.key_file);
        let mut node = NodeConfig::new(key_file.unwrap_or_else(|| "identity.key".into()));
        node.listen = cli.tcp_addr.or(file.network.tcp_addr).unwrap_or(node.listen);
        node.seeds = cli.seeds.or(file.bootstrap.seeds).unwrap_or_default();
        node.download_dir =
            cli.download_dir.or(file.node.download_dir).unwrap_or(node.download_dir);
        node.max_connections =
            cli.max_connections.or(file.network.max_connections).unwrap_or(node.max_connections);
        node.relay = !cli.no_relay && file.network.relay.unwrap_or(true);
        node.detect_nat = !cli.skip_nat && !file.network.skip_nat.unwrap_or(false);

        let api_key = cli.api_key.or(file.api.key);
        anyhow::ensure!(api_key.as_deref() != Some(""), "the API key must not be empty");
        Ok(Self {
            node,
            log_level: cli.log_level.or(file.node.log_level).unwrap_or_else(|| "info".into()),
            daemon: cli.daemon,
            api_port: cli.api_port.or(file.api.port).unwrap_or(DEFAULT_API_PORT),
            api_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
        [network]
        tcp_addr = "127.0.0.1:1000"
        relay = false
        [bootstrap]
        seeds = ["10.0.0.1:9741"]
        [node]
        log_level = "debug"
        [api]
        key = "from-file"
    "#;

    fn cli(args: &[&str]) -> Cli {
        Cli::parse_from(["ceky-node"].iter().chain(args))
    }

    #[test]
    fn defaults() {
        let settings = Settings::merge(cli(&[]), ConfigFile::default()).unwrap();
        assert_eq!(settings.node.listen, "0.0.0.0:9741".parse().unwrap());
        assert!(settings.node.relay && settings.node.detect_nat);
        assert_eq!(settings.log_level, "info");
    }

    #[test]
    fn command_line_wins_over_file() {
        let args = ["--tcp-addr", "127.0.0.1:2000", "--skip-nat", "-s", "1.1.1.1:1,2.2.2.2:2"];
        let settings = Settings::merge(cli(&args), toml::from_str(FILE).unwrap()).unwrap();
        assert_eq!(settings.node.listen.port(), 2000);
        assert_eq!(settings.node.seeds.len(), 2);
        assert!(!settings.node.relay);
        assert!(!settings.node.detect_nat);
        assert_eq!(settings.log_level, "debug");
        assert_eq!(settings.api_key.as_deref(), Some("from-file"));
    }

    #[test]
    fn mistakes_are_not_ignored() {
        assert!(Settings::load(cli(&["--config", "/does/not/exist.toml"])).is_err());
        assert!(Settings::merge(cli(&["--api-key", ""]), ConfigFile::default()).is_err());
    }
}

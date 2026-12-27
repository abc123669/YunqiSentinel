use crate::crypto::ed25519::random_nonce_b64url;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_HOST: &str = "0.0.0.0";
pub const DEFAULT_PORT: u16 = 18080;
pub const DEFAULT_HUB_NAME: &str = "YunqiSentinel Federation Hub";
pub const DEFAULT_CORS_ALLOW_ORIGIN: &str = "*";
pub const DEFAULT_IP_REFRESH_MINUTES: i32 = 360;
pub const DEFAULT_REVIEW_QUORUM: i32 = 1;
pub const HUB_VERSION: &str = "1.1.0";
pub const LEGACY_COMPAT_BASE_PATH: &str = "/sentinel";

const CONFIG_FILENAME: &str = "hub.properties";
const PASSPHRASE_FILENAME: &str = ".hub-key-passphrase";
const KEY_FILENAME: &str = "hub-identity.key.json";
const BOOTSTRAP_FILENAME: &str = "bootstrap-credentials.txt";

#[derive(Debug, Clone)]
pub struct HubConfig {
    pub data_dir: PathBuf,
    pub host: String,
    pub port: u16,
    pub hub_name: String,
    pub public_url: String,
    pub db_url: String,
    pub db_user: String,
    pub db_password: String,
    pub key_passphrase: String,
    pub auto_refresh_ip_feeds: bool,
    pub ip_feed_refresh_minutes: i32,
    pub cors_allow_origin: String,
    pub github_mirror_prefix: String,
    pub enable_large_asn_feed: bool,
    pub review_quorum: i32,
}

#[derive(Debug, Clone)]
pub struct CliOptions {
    pub config: Option<HubConfig>,
    pub init_only: bool,
    pub show_help: bool,
}

impl HubConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        data_dir: PathBuf,
        host: String,
        port: u16,
        hub_name: String,
        public_url: String,
        db_url: String,
        db_user: String,
        db_password: String,
        key_passphrase: String,
        auto_refresh_ip_feeds: bool,
        ip_feed_refresh_minutes: i32,
        cors_allow_origin: String,
        github_mirror_prefix: String,
        enable_large_asn_feed: bool,
        review_quorum: i32,
    ) -> Result<Self, String> {
        let host = if host.trim().is_empty() {
            DEFAULT_HOST.to_string()
        } else {
            host.trim().to_string()
        };
        let hub_name = if hub_name.trim().is_empty() {
            DEFAULT_HUB_NAME.to_string()
        } else {
            hub_name.trim().to_string()
        };
        let public_url = normalize_public_url(&public_url, port);
        let db_url = if db_url.trim().is_empty() {
            default_sqlite_url(&data_dir)
        } else {
            db_url.trim().to_string()
        };
        let db_user = db_user.trim().to_string();
        if key_passphrase.trim().is_empty() {
            return Err("keyPassphrase must not be blank".to_string());
        }
        let cors_allow_origin = if cors_allow_origin.trim().is_empty() {
            DEFAULT_CORS_ALLOW_ORIGIN.to_string()
        } else {
            cors_allow_origin.trim().to_string()
        };
        Ok(Self {
            data_dir,
            host,
            port,
            hub_name,
            public_url,
            db_url,
            db_user,
            db_password,
            key_passphrase,
            auto_refresh_ip_feeds,
            ip_feed_refresh_minutes: ip_feed_refresh_minutes.max(5),
            cors_allow_origin,
            github_mirror_prefix: github_mirror_prefix.trim().to_string(),
            enable_large_asn_feed,
            review_quorum: review_quorum.max(1),
        })
    }

    pub fn key_file(&self) -> PathBuf {
        self.data_dir.join(KEY_FILENAME)
    }

    pub fn ipdb_cache_dir(&self) -> PathBuf {
        self.data_dir.join("ipdb-cache")
    }

    pub fn bootstrap_credentials_file(&self) -> PathBuf {
        self.data_dir.join(BOOTSTRAP_FILENAME)
    }

    pub fn properties_file(&self) -> PathBuf {
        self.data_dir.join(CONFIG_FILENAME)
    }

    pub fn is_postgres(&self) -> bool {
        let lower = self.db_url.to_ascii_lowercase();
        lower.starts_with("jdbc:postgresql:")
            || lower.starts_with("postgres://")
            || lower.starts_with("postgresql://")
    }

    pub fn is_sqlite(&self) -> bool {
        let lower = self.db_url.to_ascii_lowercase();
        lower.starts_with("jdbc:sqlite:") || lower.starts_with("sqlite:")
    }

    /// Extracts the normalized URL path prefix from `public_url` (or `YS_BASE_PATH` override),
    /// e.g. `https://sentinel.yunqimc.cn` -> `""`, `https://yunqimc.cn/sentinel` -> `"/sentinel"`,
    /// `http://localhost:18080` -> `""`.
    pub fn base_path(&self) -> String {
        if let Ok(explicit) = std::env::var("YS_BASE_PATH") {
            let norm = normalize_base_path(&explicit);
            if !norm.is_empty() {
                return norm;
            }
        }
        extract_url_path_prefix(&self.public_url)
    }

    /// Returns all non-empty URL path prefixes that should be mounted alongside root (`/`):
    /// - The configured `base_path()` (when non-empty), AND
    /// - The legacy `/sentinel` compatibility prefix so root-domain deployments
    ///   (`https://sentinel.yunqimc.cn`) remain seamlessly compatible with legacy `/sentinel/*`
    ///   reverse proxies and v1.0.0 clients.
    pub fn mount_prefixes(&self) -> Vec<String> {
        let mut prefixes = Vec::with_capacity(2);
        let primary = self.base_path();
        if !primary.is_empty() {
            prefixes.push(primary);
        }
        if !prefixes.iter().any(|p| p == LEGACY_COMPAT_BASE_PATH) {
            prefixes.push(LEGACY_COMPAT_BASE_PATH.to_string());
        }
        prefixes
    }

    pub fn with_effective_port(&self, bound_port: u16) -> Self {
        let mut updated = self.clone();
        if self.port == 0
            && bound_port > 0
            && (updated.public_url.ends_with(":0") || updated.public_url == "http://localhost:0")
        {
            updated.public_url = format!("http://localhost:{bound_port}");
        }
        updated.port = bound_port;
        updated
    }

    pub fn for_test(temp_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(temp_dir)?;
        let abs = fs::canonicalize(temp_dir).unwrap_or_else(|_| temp_dir.to_path_buf());
        let pass = resolve_or_generate_passphrase(&abs, "")?;
        Ok(Self {
            data_dir: abs.clone(),
            host: "127.0.0.1".to_string(),
            port: 0,
            hub_name: "YunqiSentinel Test Hub".to_string(),
            public_url: "http://127.0.0.1:0".to_string(),
            db_url: default_sqlite_url(&abs),
            db_user: String::new(),
            db_password: String::new(),
            key_passphrase: pass,
            auto_refresh_ip_feeds: false,
            ip_feed_refresh_minutes: DEFAULT_IP_REFRESH_MINUTES,
            cors_allow_origin: "*".to_string(),
            github_mirror_prefix: String::new(),
            enable_large_asn_feed: false,
            review_quorum: DEFAULT_REVIEW_QUORUM,
        })
    }

    pub fn from_cli_args(args: &[String]) -> Result<CliOptions, String> {
        let mut data_dir = PathBuf::from("hub-data");
        let mut cli_host: Option<String> = None;
        let mut cli_port: Option<u16> = None;
        let mut cli_hub_name: Option<String> = None;
        let mut cli_public_url: Option<String> = None;
        let mut cli_auto_refresh: Option<bool> = None;
        let mut init_only = false;
        let mut show_help = false;

        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            match arg {
                "--init" => init_only = true,
                "--no-ip-refresh" => cli_auto_refresh = Some(false),
                "--help" | "-h" => show_help = true,
                "--port" => {
                    i += 1;
                    let val = require_arg_value(args, i, "--port")?;
                    cli_port = Some(parse_port(&val)?);
                }
                "--host" => {
                    i += 1;
                    cli_host = Some(require_arg_value(args, i, "--host")?);
                }
                "--data-dir" => {
                    i += 1;
                    data_dir = PathBuf::from(require_arg_value(args, i, "--data-dir")?);
                }
                "--hub-name" => {
                    i += 1;
                    cli_hub_name = Some(require_arg_value(args, i, "--hub-name")?);
                }
                "--public-url" => {
                    i += 1;
                    cli_public_url = Some(require_arg_value(args, i, "--public-url")?);
                }
                other => {
                    if let Some(v) = other.strip_prefix("--port=") {
                        cli_port = Some(parse_port(v)?);
                    } else if let Some(v) = other.strip_prefix("--host=") {
                        cli_host = Some(v.to_string());
                    } else if let Some(v) = other.strip_prefix("--data-dir=") {
                        data_dir = PathBuf::from(v);
                    } else if let Some(v) = other.strip_prefix("--hub-name=") {
                        cli_hub_name = Some(v.to_string());
                    } else if let Some(v) = other.strip_prefix("--public-url=") {
                        cli_public_url = Some(v.to_string());
                    } else {
                        return Err(format!("Unknown CLI flag: {other}"));
                    }
                }
            }
            i += 1;
        }

        if show_help {
            return Ok(CliOptions {
                config: None,
                init_only: false,
                show_help: true,
            });
        }

        let base = Self::load_or_create(&data_dir).map_err(|e| e.to_string())?;
        let host = cli_host.unwrap_or(base.host);
        let port = cli_port.unwrap_or(base.port);
        let hub_name = cli_hub_name.unwrap_or(base.hub_name);
        let public_url = match cli_public_url {
            Some(u) => u,
            None => {
                if cli_port.is_some() {
                    format!("http://localhost:{port}")
                } else {
                    base.public_url
                }
            }
        };
        let auto_refresh = cli_auto_refresh.unwrap_or(base.auto_refresh_ip_feeds);

        let effective = Self::new(
            base.data_dir,
            host,
            port,
            hub_name,
            public_url,
            base.db_url,
            base.db_user,
            base.db_password,
            base.key_passphrase,
            auto_refresh,
            base.ip_feed_refresh_minutes,
            base.cors_allow_origin,
            base.github_mirror_prefix,
            base.enable_large_asn_feed,
            base.review_quorum,
        )?;
        Ok(CliOptions {
            config: Some(effective),
            init_only,
            show_help: false,
        })
    }

    pub fn load_or_create(data_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let abs_dir = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let props_file = abs_dir.join(CONFIG_FILENAME);

        let props = if props_file.is_file() {
            let content = fs::read_to_string(&props_file)?;
            parse_java_properties(&content)
        } else {
            let default_db = default_sqlite_url(&abs_dir);
            let mut m = HashMap::new();
            m.insert("host".to_string(), DEFAULT_HOST.to_string());
            m.insert("port".to_string(), DEFAULT_PORT.to_string());
            m.insert("hubName".to_string(), DEFAULT_HUB_NAME.to_string());
            m.insert(
                "publicUrl".to_string(),
                format!("http://localhost:{DEFAULT_PORT}"),
            );
            m.insert("dbUrl".to_string(), default_db.clone());
            m.insert("dbUser".to_string(), String::new());
            m.insert("dbPassword".to_string(), String::new());
            m.insert("keyPassphrase".to_string(), String::new());
            m.insert("autoRefreshIpFeeds".to_string(), "true".to_string());
            m.insert(
                "ipFeedRefreshMinutes".to_string(),
                DEFAULT_IP_REFRESH_MINUTES.to_string(),
            );
            m.insert(
                "corsAllowOrigin".to_string(),
                DEFAULT_CORS_ALLOW_ORIGIN.to_string(),
            );
            m.insert("githubMirrorPrefix".to_string(), String::new());
            m.insert("enableLargeAsnFeed".to_string(), "false".to_string());
            m.insert("reviewQuorum".to_string(), DEFAULT_REVIEW_QUORUM.to_string());

            let rendered = format!(
                "# YunqiSentinel Federation Hub Configuration (supports SQLite WAL & PostgreSQL)\n\
                 host={DEFAULT_HOST}\n\
                 port={DEFAULT_PORT}\n\
                 hubName={DEFAULT_HUB_NAME}\n\
                 publicUrl=http\\://localhost\\:{DEFAULT_PORT}\n\
                 dbUrl={}\n\
                 dbUser=\n\
                 dbPassword=\n\
                 keyPassphrase=\n\
                 autoRefreshIpFeeds=true\n\
                 ipFeedRefreshMinutes={DEFAULT_IP_REFRESH_MINUTES}\n\
                 corsAllowOrigin={DEFAULT_CORS_ALLOW_ORIGIN}\n\
                 githubMirrorPrefix=\n\
                 enableLargeAsnFeed=false\n\
                 reviewQuorum={DEFAULT_REVIEW_QUORUM}\n",
                escape_java_prop_value(&default_db)
            );
            fs::write(&props_file, rendered)?;
            m
        };

        let host = prop_or_env(&props, "host", "YS_HUB_HOST", DEFAULT_HOST);
        let port = prop_or_env(&props, "port", "YS_HUB_PORT", &DEFAULT_PORT.to_string())
            .parse::<u16>()
            .unwrap_or(DEFAULT_PORT);
        let hub_name = prop_or_env(&props, "hubName", "YS_HUB_NAME", DEFAULT_HUB_NAME);
        let default_pub = format!("http://localhost:{port}");
        let public_url = prop_or_env(&props, "publicUrl", "YS_PUBLIC_URL", &default_pub);
        let default_db = default_sqlite_url(&abs_dir);
        let db_url = prop_or_env(&props, "dbUrl", "YS_DB_URL", &default_db);
        let db_user = prop_or_env(&props, "dbUser", "YS_DB_USER", "");
        let db_password = prop_or_env(&props, "dbPassword", "YS_DB_PASSWORD", "");
        let configured_pass = prop_or_env(&props, "keyPassphrase", "YS_KEY_PASSPHRASE", "");
        let key_passphrase = resolve_or_generate_passphrase(&abs_dir, &configured_pass)?;
        let auto_refresh = prop_or_env(
            &props,
            "autoRefreshIpFeeds",
            "YS_AUTO_REFRESH_IP_FEEDS",
            "true",
        )
        .eq_ignore_ascii_case("true");
        let refresh_min = prop_or_env(
            &props,
            "ipFeedRefreshMinutes",
            "YS_IP_REFRESH_MINUTES",
            &DEFAULT_IP_REFRESH_MINUTES.to_string(),
        )
        .parse::<i32>()
        .unwrap_or(DEFAULT_IP_REFRESH_MINUTES);
        let cors = prop_or_env(
            &props,
            "corsAllowOrigin",
            "YS_CORS_ALLOW_ORIGIN",
            DEFAULT_CORS_ALLOW_ORIGIN,
        );
        let gh_mirror = prop_or_env(&props, "githubMirrorPrefix", "YS_GITHUB_MIRROR_PREFIX", "");
        let large_asn = prop_or_env(
            &props,
            "enableLargeAsnFeed",
            "YS_ENABLE_LARGE_ASN_FEED",
            "false",
        )
        .eq_ignore_ascii_case("true");
        let quorum = prop_or_env(
            &props,
            "reviewQuorum",
            "YS_REVIEW_QUORUM",
            &DEFAULT_REVIEW_QUORUM.to_string(),
        )
        .parse::<i32>()
        .unwrap_or(DEFAULT_REVIEW_QUORUM);

        Self::new(
            abs_dir,
            host,
            port,
            hub_name,
            public_url,
            db_url,
            db_user,
            db_password,
            key_passphrase,
            auto_refresh,
            refresh_min,
            cors,
            gh_mirror,
            large_asn,
            quorum,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
}

pub fn default_sqlite_url(data_dir: &Path) -> String {
    let path_str = data_dir
        .join("hub.db")
        .to_string_lossy()
        .replace('\\', "/");
    format!("jdbc:sqlite:{path_str}")
}

pub fn set_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn resolve_or_generate_passphrase(data_dir: &Path, explicit: &str) -> io::Result<String> {
    if !explicit.trim().is_empty() {
        return Ok(explicit.trim().to_string());
    }
    let pass_file = data_dir.join(PASSPHRASE_FILENAME);
    if pass_file.is_file() {
        let stored = fs::read_to_string(&pass_file)?;
        if !stored.trim().is_empty() {
            return Ok(stored.trim().to_string());
        }
    }
    let generated = random_nonce_b64url(32);
    fs::write(&pass_file, format!("{generated}\n"))?;
    set_owner_only_permissions(&pass_file);
    Ok(generated)
}

fn prop_or_env(props: &HashMap<String, String>, prop_key: &str, env_key: &str, fallback: &str) -> String {
    if let Some(p) = props.get(prop_key)
        && !p.trim().is_empty()
    {
        return p.trim().to_string();
    }
    if let Ok(e) = std::env::var(env_key)
        && !e.trim().is_empty()
    {
        return e.trim().to_string();
    }
    fallback.to_string()
}

fn normalize_public_url(url: &str, port: u16) -> String {
    let mut base = if url.trim().is_empty() {
        format!("http://localhost:{port}")
    } else {
        url.trim().to_string()
    };
    while base.ends_with('/') && base.len() > 1 {
        base.pop();
    }
    base
}

pub fn extract_url_path_prefix(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let after_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };
    let Some(slash_idx) = after_scheme.find('/') else {
        return String::new();
    };
    let path_part = &after_scheme[slash_idx..];
    let without_query = path_part
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    normalize_base_path(without_query)
}

pub fn normalize_base_path(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    while s.ends_with('/') {
        s.pop();
    }
    if s.is_empty() {
        return String::new();
    }
    if !s.starts_with('/') {
        s.insert(0, '/');
    }
    s
}

fn require_arg_value(args: &[String], index: usize, flag: &str) -> Result<String, String> {
    args.get(index)
        .filter(|v| !v.trim().is_empty())
        .cloned()
        .ok_or_else(|| format!("Missing value for CLI flag {flag}"))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    raw.trim()
        .parse::<u16>()
        .map_err(|_| format!("Invalid port: {raw}"))
}

fn escape_java_prop_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 8);
    for c in val.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ':' => out.push_str("\\:"),
            '=' => out.push_str("\\="),
            _ => out.push(c),
        }
    }
    out
}

/// Parses standard Java `.properties` files (comments `#`/`!`, `=` or `:` delimiters, `\:` `\=` `\\` escapes).
pub fn parse_java_properties(content: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let mut key = String::new();
        let mut chars = line.chars().peekable();
        let mut escaped = false;
        while let Some(c) = chars.next() {
            if escaped {
                key.push(unescape_prop_char(c));
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '=' || c == ':' {
                break;
            } else {
                key.push(c);
            }
        }
        // Skip leading whitespace before value
        while let Some(&c) = chars.peek() {
            if c == ' ' || c == '\t' {
                chars.next();
            } else {
                break;
            }
        }
        let mut val = String::new();
        let mut val_escaped = false;
        for c in chars {
            if val_escaped {
                val.push(unescape_prop_char(c));
                val_escaped = false;
            } else if c == '\\' {
                val_escaped = true;
            } else {
                val.push(c);
            }
        }
        let k = key.trim().to_string();
        if !k.is_empty() {
            out.insert(k, val.trim().to_string());
        }
    }
    out
}

fn unescape_prop_char(c: char) -> char {
    match c {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'f' => '\u{000C}',
        other => other,
    }
}

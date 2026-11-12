use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::ConfigError;

const SOURCE_BYTES: usize = 4 * 1024 * 1024;
const PAYLOAD_LINES: usize = 262_144;
const PAYLOAD_LINE_BYTES: usize = 4096;
const HEADER_PAIRS: usize = 64;
const HEADER_BYTES: usize = 16 * 1024;
const PROVIDERS: usize = 64;
const ALL_HEADER_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderType {
    File,
    Http,
    Inline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderBehavior {
    Domain,
    IpCidr,
    Classical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProviderFormat {
    Yaml,
    Text,
    Mrs,
}

/// Provider metadata only. Runtime preparation owns fetching, fallback and
/// content compilation; a valid model alone does not enable provider support.
#[derive(Clone, PartialEq)]
pub struct RuleProviderConfig {
    pub kind: RuleProviderType,
    pub behavior: RuleProviderBehavior,
    pub format: RuleProviderFormat,
    /// Refresh seconds; zero disables periodic refresh. Inline ignores it.
    pub interval: u64,
    pub path: Option<String>,
    pub url: Option<String>,
    pub proxy: Option<String>,
    pub header: BTreeMap<String, Vec<String>>,
    /// Inline entries, or file/HTTP fallback entries, independently of format.
    pub payload: Vec<String>,
    /// HTTP source cap; zero selects the common 4 MiB limit.
    pub size_limit: u64,
    bundle_requested: bool,
    forbidden_fields: bool,
}

impl fmt::Debug for RuleProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleProviderConfig")
            .field("kind", &self.kind)
            .field("behavior", &self.behavior)
            .field("format", &self.format)
            .field("interval", &self.interval)
            .field("path_configured", &self.path.is_some())
            .field("url_configured", &self.url.is_some())
            .field("proxy_configured", &self.proxy.is_some())
            .field("header_count", &self.header.len())
            .field("payload_count", &self.payload.len())
            .field("size_limit", &self.size_limit)
            .finish_non_exhaustive()
    }
}

impl RuleProviderConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.interval != 0
            && Instant::now()
                .checked_add(Duration::from_secs(self.interval))
                .is_none()
        {
            return Err(invalid(
                "refresh interval exceeds the supported clock range",
            ));
        }
        if self.bundle_requested {
            return Err(ConfigError::Unsupported(
                "rule-provider path-in-bundle is not supported".into(),
            ));
        }
        if self.forbidden_fields
            || (self.kind != RuleProviderType::Http
                && (self.url.is_some() || self.proxy.is_some() || !self.header.is_empty()))
            || (self.kind == RuleProviderType::Inline && self.path.is_some())
        {
            return Err(invalid(
                "external fields are not valid for this provider type",
            ));
        }
        if self.kind != RuleProviderType::Inline
            && self.behavior == RuleProviderBehavior::Classical
            && self.format == RuleProviderFormat::Mrs
        {
            return Err(invalid("classical MRS requires inline payload semantics"));
        }
        if self.kind == RuleProviderType::File && self.path.as_deref().is_none_or(str::is_empty) {
            return Err(invalid("file providers require a nonempty relative path"));
        }
        if let Some(path) = self.path.as_deref() {
            if path.is_empty()
                || path.len() > 1024
                || path.chars().any(char::is_control)
                || Path::new(path).components().any(|component| {
                    matches!(
                        component,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
            {
                return Err(invalid(
                    "path must be a relative path without parent components",
                ));
            }
        }
        if self.kind == RuleProviderType::Http {
            let raw = self
                .url
                .as_deref()
                .ok_or_else(|| invalid("HTTP providers require a URL"))?;
            if raw.len() > 4096 || raw.chars().any(char::is_control) {
                return Err(invalid("invalid HTTP provider URL"));
            }
            let parsed = url::Url::parse(raw).map_err(|_| invalid("invalid HTTP provider URL"))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || parsed.fragment().is_some()
            {
                return Err(invalid("invalid HTTP provider URL"));
            }
        }
        if self
            .proxy
            .as_deref()
            .is_some_and(|proxy| proxy.len() > 256 || proxy.chars().any(char::is_control))
        {
            return Err(invalid("invalid HTTP provider proxy"));
        }
        if self.size_limit > SOURCE_BYTES as u64 {
            return Err(invalid("size-limit exceeds the 4 MiB source limit"));
        }
        if self.kind != RuleProviderType::Http && self.size_limit != 0 {
            return Err(invalid("size-limit is only valid for HTTP providers"));
        }
        validate_headers(&self.header)?;
        validate_payload(&self.payload)?;
        Ok(())
    }
}

fn invalid(reason: &'static str) -> ConfigError {
    ConfigError::validation("rule-providers", reason)
}

fn validate_provider_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(invalid(
            "provider names require 1..256 bytes without controls",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct SharedBudget {
    entries: usize,
    payload_bytes: usize,
    header_bytes: usize,
}

impl SharedBudget {
    fn include(&mut self, provider: &RuleProviderConfig) -> Result<(), ConfigError> {
        let overflow = || invalid("combined providers exceed their capacity limits");
        self.entries = self
            .entries
            .checked_add(provider.payload.len())
            .ok_or_else(overflow)?;
        for entry in &provider.payload {
            self.payload_bytes = self
                .payload_bytes
                .checked_add(entry.len())
                .ok_or_else(overflow)?;
        }
        for (name, values) in &provider.header {
            self.header_bytes = name
                .len()
                .checked_mul(values.len().max(1))
                .and_then(|bytes| self.header_bytes.checked_add(bytes))
                .ok_or_else(overflow)?;
            for value in values {
                self.header_bytes = self
                    .header_bytes
                    .checked_add(value.len())
                    .ok_or_else(overflow)?;
            }
        }
        if self.entries > PAYLOAD_LINES
            || self.payload_bytes > SOURCE_BYTES
            || self.header_bytes > ALL_HEADER_BYTES
        {
            return Err(overflow());
        }
        Ok(())
    }
}

pub(crate) fn validate_rule_providers(
    providers: &BTreeMap<String, RuleProviderConfig>,
) -> Result<(), ConfigError> {
    if providers.len() > PROVIDERS {
        return Err(invalid("at most 64 rule providers are allowed"));
    }
    let mut budget = SharedBudget::default();
    for (name, provider) in providers {
        validate_provider_name(name)?;
        provider.validate()?;
        budget.include(provider)?;
    }
    Ok(())
}

pub(crate) fn deserialize_rule_providers<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, RuleProviderConfig>, D::Error> {
    ProviderMapSeed
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid or oversized rule-provider map"))
}

struct ProviderMapSeed;

impl<'de> DeserializeSeed<'de> for ProviderMapSeed {
    type Value = BTreeMap<String, RuleProviderConfig>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ProviderMapSeed {
    type Value = BTreeMap<String, RuleProviderConfig>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded rule-provider map")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut providers = BTreeMap::new();
        let mut budget = SharedBudget::default();
        while let Some(name) = map.next_key_seed(StringSeed(TextBudget::ProviderName))? {
            if providers.len() >= PROVIDERS || providers.contains_key(&name) {
                return Err(A::Error::custom(
                    "duplicate or excessive rule-provider names",
                ));
            }
            // Each candidate has its own bounded decoder. The combined budget
            // is checked before publishing it into the retained map.
            let provider = map.next_value::<RuleProviderConfig>()?;
            provider
                .validate()
                .map_err(|_| A::Error::custom("invalid rule-provider candidate"))?;
            budget
                .include(&provider)
                .map_err(|_| A::Error::custom("combined rule-provider budget exceeded"))?;
            providers.insert(name, provider);
        }
        Ok(providers)
    }
}

fn validate_payload(payload: &[String]) -> Result<(), ConfigError> {
    if payload.len() > PAYLOAD_LINES {
        return Err(invalid("payload exceeds the entry limit"));
    }
    let mut bytes = 0_usize;
    for entry in payload {
        if entry.len() > PAYLOAD_LINE_BYTES {
            return Err(invalid("payload entry exceeds the 4096 byte limit"));
        }
        bytes = bytes
            .checked_add(entry.len())
            .ok_or_else(|| invalid("payload exceeds the 4 MiB limit"))?;
        if bytes > SOURCE_BYTES {
            return Err(invalid("payload exceeds the 4 MiB limit"));
        }
    }
    Ok(())
}

fn header_name_allowed(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && ![
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "upgrade",
            "proxy-connection",
            "keep-alive",
            "trailer",
            "te",
        ]
        .iter()
        .any(|owned| name.eq_ignore_ascii_case(owned))
}

fn validate_headers(header: &BTreeMap<String, Vec<String>>) -> Result<(), ConfigError> {
    let mut pairs = 0_usize;
    let mut bytes = 0_usize;
    for (name, values) in header {
        if !header_name_allowed(name) {
            return Err(invalid("invalid or framework-owned HTTP header name"));
        }
        let count = values.len().max(1);
        pairs = pairs
            .checked_add(count)
            .ok_or_else(|| invalid("HTTP headers exceed the pair limit"))?;
        bytes = name
            .len()
            .checked_mul(count)
            .and_then(|length| bytes.checked_add(length))
            .ok_or_else(|| invalid("HTTP headers exceed the 16 KiB limit"))?;
        for value in values {
            if value.chars().any(char::is_control) {
                return Err(invalid("HTTP header values cannot contain controls"));
            }
            bytes = bytes
                .checked_add(value.len())
                .ok_or_else(|| invalid("HTTP headers exceed the 16 KiB limit"))?;
        }
        if pairs > HEADER_PAIRS || bytes > HEADER_BYTES {
            return Err(invalid("HTTP headers exceed their capacity limits"));
        }
    }
    Ok(())
}

impl<'de> Deserialize<'de> for RuleProviderConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut failure = None;
        deserializer
            .deserialize_map(ConfigVisitor {
                failure: &mut failure,
            })
            .map_err(|_| {
                D::Error::custom(
                    failure.unwrap_or("invalid or oversized rule-provider configuration"),
                )
            })
    }
}

struct ConfigVisitor<'a> {
    failure: &'a mut Option<&'static str>,
}

impl<'de> Visitor<'de> for ConfigVisitor<'_> {
    type Value = RuleProviderConfig;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded rule-provider mapping")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut kind = None;
        let mut behavior = None;
        let mut format = RuleProviderFormat::Yaml;
        let mut interval = 0;
        let mut path = None;
        let mut url = None;
        let mut proxy = None;
        let mut header = BTreeMap::new();
        let mut payload = Vec::new();
        let mut size_limit = 0;
        let mut bundle_requested = false;
        let mut seen = 0_u16;
        while let Some(field) = map.next_key_seed(FieldSeed)? {
            if field == Field::Unknown {
                *self.failure = Some("unsupported rule-provider option");
                return Err(A::Error::custom("unsupported rule-provider option"));
            }
            let bit = 1_u16 << field as u16;
            if seen & bit != 0 {
                return Err(A::Error::custom("duplicate rule-provider option"));
            }
            seen |= bit;
            match field {
                Field::Type => {
                    let text = map.next_value_seed(StringSeed(TextBudget::Scalar(32)))?;
                    kind = Some(match text.as_str() {
                        "file" => RuleProviderType::File,
                        "http" => RuleProviderType::Http,
                        "inline" => RuleProviderType::Inline,
                        _ => return Err(A::Error::custom("invalid rule-provider type")),
                    });
                }
                Field::Behavior => {
                    let text = map.next_value_seed(StringSeed(TextBudget::Scalar(32)))?;
                    behavior = Some(match text.as_str() {
                        "domain" => RuleProviderBehavior::Domain,
                        "ipcidr" => RuleProviderBehavior::IpCidr,
                        "classical" => RuleProviderBehavior::Classical,
                        _ => return Err(A::Error::custom("invalid rule-provider behavior")),
                    });
                }
                Field::Format => {
                    let text =
                        map.next_value_seed(OptionalSeed(StringSeed(TextBudget::Scalar(32))))?;
                    format = match text.as_deref().unwrap_or("yaml") {
                        "" | "yaml" => RuleProviderFormat::Yaml,
                        "text" => RuleProviderFormat::Text,
                        "mrs" => RuleProviderFormat::Mrs,
                        _ => return Err(A::Error::custom("invalid rule-provider format")),
                    };
                }
                Field::Interval => interval = map.next_value::<Option<u64>>()?.unwrap_or(0),
                Field::SizeLimit => size_limit = map.next_value::<Option<u64>>()?.unwrap_or(0),
                Field::Path => {
                    path =
                        map.next_value_seed(OptionalSeed(StringSeed(TextBudget::Scalar(1024))))?
                }
                Field::Url => {
                    url = map.next_value_seed(OptionalSeed(StringSeed(TextBudget::Scalar(4096))))?
                }
                Field::Proxy => {
                    proxy =
                        map.next_value_seed(OptionalSeed(StringSeed(TextBudget::Scalar(256))))?
                }
                Field::Header => {
                    header = map
                        .next_value_seed(OptionalSeed(HeaderSeed))?
                        .unwrap_or_default()
                }
                Field::Payload => {
                    payload = map
                        .next_value_seed(OptionalSeed(PayloadSeed))?
                        .unwrap_or_default()
                }
                Field::Bundle => {
                    let text =
                        map.next_value_seed(OptionalSeed(StringSeed(TextBudget::Scalar(1024))))?;
                    bundle_requested = text.is_some_and(|text| !text.is_empty());
                }
                Field::Unknown => unreachable!(),
            }
        }
        let kind = kind.ok_or_else(|| A::Error::custom("missing rule-provider type"))?;
        let behavior =
            behavior.ok_or_else(|| A::Error::custom("missing rule-provider behavior"))?;
        let present = |field: Field| seen & (1_u16 << field as u16) != 0;
        let forbidden_fields = (kind == RuleProviderType::Inline && present(Field::Path))
            || (kind != RuleProviderType::Http
                && (present(Field::Url) || present(Field::Proxy) || present(Field::Header)));
        Ok(RuleProviderConfig {
            kind,
            behavior,
            format,
            interval,
            path: path.filter(|path| !path.is_empty()),
            url,
            proxy,
            header,
            payload,
            size_limit,
            bundle_requested,
            forbidden_fields,
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Type,
    Behavior,
    Format,
    Interval,
    Path,
    Url,
    Proxy,
    Header,
    Payload,
    SizeLimit,
    Bundle,
    Unknown,
}

struct FieldSeed;
impl<'de> DeserializeSeed<'de> for FieldSeed {
    type Value = Field;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Field, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl Visitor<'_> for FieldSeed {
    type Value = Field;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a rule-provider option name")
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Field, E> {
        Ok(match value {
            "type" => Field::Type,
            "behavior" => Field::Behavior,
            "format" => Field::Format,
            "interval" => Field::Interval,
            "path" => Field::Path,
            "url" => Field::Url,
            "proxy" => Field::Proxy,
            "header" => Field::Header,
            "payload" => Field::Payload,
            "size-limit" => Field::SizeLimit,
            "path-in-bundle" => Field::Bundle,
            _ => Field::Unknown,
        })
    }
}

struct OptionalSeed<S>(S);
impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for OptionalSeed<S> {
    type Value = Option<S::Value>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}
impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for OptionalSeed<S> {
    type Value = Option<S::Value>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an optional bounded provider value")
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(deserializer).map(Some)
    }
}

#[derive(Default)]
struct PayloadBudget {
    entries: usize,
    bytes: usize,
}
#[derive(Default)]
struct HeaderBudget {
    pairs: usize,
    bytes: usize,
}

enum TextBudget<'a> {
    ProviderName,
    Scalar(usize),
    Payload(&'a mut PayloadBudget),
    HeaderName(&'a mut HeaderBudget),
    HeaderValue {
        budget: &'a mut HeaderBudget,
        name_bytes: usize,
        first: bool,
    },
}

impl TextBudget<'_> {
    fn check(&mut self, value: &str) -> Result<(), &'static str> {
        match self {
            Self::ProviderName => {
                validate_provider_name(value).map_err(|_| "invalid rule-provider name")?;
            }
            Self::Scalar(maximum) => {
                if value.len() > *maximum {
                    return Err("rule-provider scalar exceeds the byte limit");
                }
            }
            Self::Payload(budget) => {
                if value.len() > PAYLOAD_LINE_BYTES
                    || budget.entries >= PAYLOAD_LINES
                    || value.len() > SOURCE_BYTES.saturating_sub(budget.bytes)
                {
                    return Err("rule-provider payload exceeds its capacity limits");
                }
                budget.entries += 1;
                budget.bytes += value.len();
            }
            Self::HeaderName(budget) => {
                if !header_name_allowed(value)
                    || budget.pairs >= HEADER_PAIRS
                    || value.len() > HEADER_BYTES.saturating_sub(budget.bytes)
                {
                    return Err("invalid or oversized rule-provider header name");
                }
                budget.pairs += 1;
                budget.bytes += value.len();
            }
            Self::HeaderValue {
                budget,
                name_bytes,
                first,
            } => {
                let extra_name = if *first { 0 } else { *name_bytes };
                if value.chars().any(char::is_control)
                    || (!*first && budget.pairs >= HEADER_PAIRS)
                    || extra_name > HEADER_BYTES.saturating_sub(budget.bytes)
                    || value.len() > HEADER_BYTES.saturating_sub(budget.bytes + extra_name)
                {
                    return Err("invalid or oversized rule-provider header value");
                }
                if !*first {
                    budget.pairs += 1;
                }
                budget.bytes += extra_name + value.len();
            }
        }
        Ok(())
    }
}

struct StringSeed<'a>(TextBudget<'a>);
impl<'de> DeserializeSeed<'de> for StringSeed<'_> {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl Visitor<'_> for StringSeed<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded provider string")
    }
    fn visit_str<E: serde::de::Error>(mut self, value: &str) -> Result<String, E> {
        self.0.check(value).map_err(E::custom)?;
        Ok(value.to_owned())
    }
    fn visit_string<E: serde::de::Error>(mut self, value: String) -> Result<String, E> {
        self.0.check(&value).map_err(E::custom)?;
        Ok(value)
    }
}

struct PayloadSeed;
impl<'de> DeserializeSeed<'de> for PayloadSeed {
    type Value = Vec<String>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}
impl<'de> Visitor<'de> for PayloadSeed {
    type Value = Vec<String>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded provider payload list")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut budget = PayloadBudget::default();
        let mut payload = Vec::new();
        while let Some(value) =
            sequence.next_element_seed(StringSeed(TextBudget::Payload(&mut budget)))?
        {
            payload.push(value);
        }
        Ok(payload)
    }
}

struct HeaderSeed;
impl<'de> DeserializeSeed<'de> for HeaderSeed {
    type Value = BTreeMap<String, Vec<String>>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for HeaderSeed {
    type Value = BTreeMap<String, Vec<String>>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded provider header mapping")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut budget = HeaderBudget::default();
        let mut header = BTreeMap::new();
        while let Some(name) = map.next_key_seed(StringSeed(TextBudget::HeaderName(&mut budget)))? {
            if header.contains_key(&name) {
                return Err(A::Error::custom("duplicate rule-provider header"));
            }
            let values = map.next_value_seed(HeaderValuesSeed {
                budget: &mut budget,
                name_bytes: name.len(),
            })?;
            header.insert(name, values);
        }
        Ok(header)
    }
}

struct HeaderValuesSeed<'a> {
    budget: &'a mut HeaderBudget,
    name_bytes: usize,
}
impl<'de> DeserializeSeed<'de> for HeaderValuesSeed<'_> {
    type Value = Vec<String>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}
impl<'de> Visitor<'de> for HeaderValuesSeed<'_> {
    type Value = Vec<String>;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded provider header value list")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StringSeed(TextBudget::HeaderValue {
            budget: &mut *self.budget,
            name_bytes: self.name_bytes,
            first: values.is_empty(),
        }))? {
            values.push(value);
        }
        Ok(values)
    }
}

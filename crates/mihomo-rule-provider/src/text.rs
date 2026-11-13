use std::fmt;
use std::mem::size_of;

use mihomo_rules::{parse_rule, Rule, RuleError};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};

use crate::{Error, Format, Limits, Result, MAX_ENTRY_BYTES};

const CLASSICAL_TARGET: &str = "RULE-PROVIDER";

struct Budget<'a> {
    limits: &'a Limits,
    rules: usize,
    decoded: usize,
    storage: usize,
    failure: Option<Error>,
}

impl Budget<'_> {
    fn check(&mut self, value: &str, capacity: usize) -> Result<()> {
        if value.len() > MAX_ENTRY_BYTES {
            return Err(Error::Limit("provider entry exceeds the byte limit"));
        }
        self.rules = self
            .rules
            .checked_add(1)
            .ok_or(Error::Limit("too many provider entries"))?;
        self.decoded = self
            .decoded
            .checked_add(value.len())
            .ok_or(Error::Limit("provider payload is too large"))?;
        // Four String slots per entry also covers Vec's first allocation and
        // geometric growth without trusting a YAML sequence's size_hint.
        self.storage = self
            .storage
            .checked_add(size_of::<String>() * 4)
            .and_then(|size| size.checked_add(capacity))
            .ok_or(Error::Limit("provider payload storage is too large"))?;
        if self.rules > self.limits.rules
            || self.decoded > self.limits.decoded_bytes
            || self.storage > self.limits.compiled_bytes
        {
            return Err(Error::Limit("provider payload budget exceeded"));
        }
        Ok(())
    }

    fn reject<E: serde::de::Error>(&mut self, error: Error) -> E {
        self.failure = Some(error);
        E::custom("invalid or oversized provider payload")
    }
}

pub(crate) fn parse_payload(format: Format, input: &[u8], limits: &Limits) -> Result<Vec<String>> {
    if input.len() > limits.source_bytes {
        return Err(Error::Limit("provider source exceeds the byte limit"));
    }
    let mut budget = Budget {
        limits,
        rules: 0,
        decoded: 0,
        storage: 0,
        failure: None,
    };
    match format {
        Format::Text => {
            let text = std::str::from_utf8(input)
                .map_err(|_| Error::Invalid("provider text is not UTF-8"))?;
            let mut payload = Vec::new();
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                    continue;
                }
                budget.check(line, line.len())?;
                payload.push(line.to_string());
            }
            Ok(payload)
        }
        Format::Yaml => {
            let mut documents = serde_yaml::Deserializer::from_slice(input);
            let document = documents
                .next()
                .ok_or(Error::Invalid("missing YAML provider payload"))?;
            let result = DocumentSeed(&mut budget).deserialize(document);
            let payload = match result {
                Ok(payload) => payload,
                Err(_) => {
                    return Err(budget
                        .failure
                        .unwrap_or(Error::Invalid("invalid YAML provider payload")))
                }
            };
            if documents.next().is_some() {
                return Err(Error::Invalid(
                    "multiple YAML provider documents are not supported",
                ));
            }
            Ok(payload)
        }
        Format::Mrs => Err(Error::Invalid("MRS payload requires binary decoding")),
    }
}

struct DocumentSeed<'a, 'b>(&'a mut Budget<'b>);

impl<'de> DeserializeSeed<'de> for DocumentSeed<'_, '_> {
    type Value = Vec<String>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DocumentSeed<'_, '_> {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a provider payload or rules mapping")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut payload = None;
        let mut rules = None;
        while let Some(key) = map.next_key::<String>()? {
            let slot = match key.as_str() {
                "payload" => &mut payload,
                "rules" => &mut rules,
                _ => return Err(A::Error::custom("unknown YAML provider field")),
            };
            if slot.is_some() {
                return Err(A::Error::custom("duplicate YAML provider field"));
            }
            *slot = Some(map.next_value_seed(SequenceSeed(self.0))?);
        }
        match (payload, rules) {
            (Some(payload), _) if !payload.is_empty() => Ok(payload),
            (_, Some(rules)) => Ok(rules),
            (Some(payload), None) => Ok(payload),
            (None, None) => Err(A::Error::custom("missing YAML provider payload")),
        }
    }
}

struct SequenceSeed<'a, 'b>(&'a mut Budget<'b>);

impl<'de> DeserializeSeed<'de> for SequenceSeed<'_, '_> {
    type Value = Vec<String>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SequenceSeed<'_, '_> {
    type Value = Vec<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded sequence of provider strings")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut sequence: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(EntrySeed(self.0))? {
            values.push(value);
        }
        Ok(values)
    }
}

struct EntrySeed<'a, 'b>(&'a mut Budget<'b>);

impl<'de> DeserializeSeed<'de> for EntrySeed<'_, '_> {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl Visitor<'_> for EntrySeed<'_, '_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded provider string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
        if let Err(error) = self.0.check(value, value.len()) {
            return Err(self.0.reject(error));
        }
        Ok(value.to_string())
    }

    fn visit_string<E: serde::de::Error>(
        self,
        value: String,
    ) -> std::result::Result<Self::Value, E> {
        if let Err(error) = self.0.check(&value, value.capacity()) {
            return Err(self.0.reject(error));
        }
        Ok(value)
    }
}

pub(crate) fn compile_classical(payload: &[String], limits: &Limits) -> Result<Vec<Rule>> {
    if payload.len() > limits.rules {
        return Err(Error::Limit("too many classical rules"));
    }
    let mut memory = payload
        .len()
        .checked_mul(size_of::<Rule>())
        .ok_or(Error::Limit("compiled classical rules are too large"))?;
    if memory > limits.compiled_bytes {
        return Err(Error::Limit("compiled classical rules are too large"));
    }
    let mut rules = Vec::new();
    rules
        .try_reserve_exact(payload.len())
        .map_err(|_| Error::Limit("cannot allocate classical rules"))?;
    // reserve_exact may provide more capacity than requested. Charge every
    // retained slot rather than assuming capacity equals the payload length.
    memory = rules
        .capacity()
        .checked_mul(size_of::<Rule>())
        .ok_or(Error::Limit("compiled classical rules are too large"))?;
    if memory > limits.compiled_bytes {
        return Err(Error::Limit("compiled classical rules are too large"));
    }
    let mut decoded = 0usize;
    for raw in payload {
        if raw.len() > MAX_ENTRY_BYTES {
            return Err(Error::Limit("classical rule exceeds the byte limit"));
        }
        decoded = decoded
            .checked_add(raw.len())
            .ok_or(Error::Limit("classical payload is too large"))?;
        if decoded > limits.decoded_bytes {
            return Err(Error::Limit("classical payload budget exceeded"));
        }
        let (kind, remainder) = raw.split_once(',').unwrap_or((raw, ""));
        let kind = kind.trim();
        if kind.eq_ignore_ascii_case("GEOSITE") {
            return Err(Error::Unsupported(
                "classical GeoSite rules require resource-aware updates",
            ));
        }
        if ["MATCH", "RULE-SET", "SUB-RULE"]
            .iter()
            .any(|forbidden| kind.eq_ignore_ascii_case(forbidden))
        {
            return Err(Error::Unsupported(
                "classical rules cannot contain terminal or nested rule sets",
            ));
        }
        let (value, params) = remainder
            .split_once(',')
            .map_or((remainder, None), |(value, params)| (value, Some(params)));
        if value.trim().is_empty() {
            return Err(Error::Invalid("classical rule requires a payload"));
        }
        let mut encoded = format!("{kind},{value},{CLASSICAL_TARGET}");
        if let Some(params) = params {
            encoded.push(',');
            encoded.push_str(params);
        }
        let rule = parse_rule(&encoded).map_err(|error| match error {
            RuleError::Unsupported(_) => {
                Error::Unsupported("classical child rule type is not supported")
            }
            RuleError::Invalid { .. } => Error::Invalid("invalid classical provider rule"),
        })?;
        let dynamic = crate::classical_memory(std::slice::from_ref(&rule))? - size_of::<Rule>();
        memory = memory
            .checked_add(dynamic)
            .ok_or(Error::Limit("compiled classical rules are too large"))?;
        if memory > limits.compiled_bytes {
            return Err(Error::Limit("compiled classical rules are too large"));
        }
        rules.push(rule);
    }
    Ok(rules)
}

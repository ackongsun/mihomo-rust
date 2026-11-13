//! Client connection snapshots and owner-directed cancellation.

use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use mihomo_core::{ConnectionInfo, ConnectionSnapshot};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use time::format_description::well_known::Rfc3339;

use crate::{router, RESPONSE_LIMIT};

pub(crate) async fn snapshot(
    router::RequestState(state): router::RequestState,
    request: Request,
) -> Response {
    if crate::streaming::is_websocket(&request) {
        return crate::streaming::open(state, request, crate::streaming::Kind::Connections);
    }
    match state
        .snapshot
        .connections()
        .snapshot_limited(RESPONSE_LIMIT / 2)
    {
        Ok(snapshot) => router::json_serialized(&Snapshot(&snapshot), RESPONSE_LIMIT),
        Err(_) => router::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller response capacity exceeded",
        ),
    }
}

pub(crate) fn snapshot_bytes(
    registry: &mihomo_core::ConnectionRegistry,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let snapshot = registry.snapshot_limited(RESPONSE_LIMIT / 2)?;
    router::serialized_json(&Snapshot(&snapshot), limit)
}

pub(crate) async fn close_one(
    router::RequestState(state): router::RequestState,
    Path(id): Path<String>,
) -> Response {
    state.snapshot.connections().close(&id);
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn close_all(router::RequestState(state): router::RequestState) -> Response {
    state.snapshot.connections().close_all();
    StatusCode::NO_CONTENT.into_response()
}

struct Snapshot<'a>(&'a ConnectionSnapshot);

impl Serialize for Snapshot<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("downloadTotal", &self.0.download_total)?;
        map.serialize_entry("uploadTotal", &self.0.upload_total)?;
        if self.0.connections.is_empty() {
            map.serialize_entry("connections", &Option::<()>::None)?;
        } else {
            map.serialize_entry("connections", &Connections(&self.0.connections))?;
        }
        map.serialize_entry("memory", &self.0.memory)?;
        map.end()
    }
}

struct Connections<'a>(&'a [ConnectionInfo]);

impl Serialize for Connections<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut list = serializer.serialize_seq(Some(self.0.len()))?;
        for connection in self.0 {
            list.serialize_element(&Connection(connection))?;
        }
        list.end()
    }
}

struct Connection<'a>(&'a ConnectionInfo);

impl Serialize for Connection<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let start = time::OffsetDateTime::from(self.0.start)
            .format(&Rfc3339)
            .map_err(serde::ser::Error::custom)?;
        let mut map = serializer.serialize_map(Some(9))?;
        map.serialize_entry("id", &self.0.id)?;
        map.serialize_entry("metadata", &self.0.metadata)?;
        map.serialize_entry("upload", &self.0.upload)?;
        map.serialize_entry("download", &self.0.download)?;
        map.serialize_entry("start", &start)?;
        map.serialize_entry("chains", &self.0.chains)?;
        map.serialize_entry("providerChains", &self.0.provider_chains)?;
        map.serialize_entry("rule", &self.0.rule)?;
        map.serialize_entry("rulePayload", &self.0.rule_payload)?;
        map.end()
    }
}

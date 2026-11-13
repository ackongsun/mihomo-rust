//! Live log subscriptions. Only the audited tracing bridge can publish events.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use mihomo_log::{LogBus, LogEvent, LogLevel, LogReceiver};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::streaming::{self, StreamPermit};
use crate::{router, ApiState};

pub(crate) const RESERVATION: usize = 64 * 1024;
pub(crate) const FRAME_LIMIT: usize = 8 * 1024;
const HTTP_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) struct Options {
    minimum: LogLevel,
    structured: bool,
}
impl Options {
    pub(crate) fn parse(uri: &Uri) -> Result<Self, ()> {
        let query = uri.query().unwrap_or("");
        let level = form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "level")
            .map(|(_, value)| value.into_owned());
        let minimum = match level.as_deref() {
            None | Some("") => LogLevel::Info,
            Some(level) => LogLevel::parse(level).ok_or(())?,
        };
        let structured = form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "format")
            .is_some_and(|(_, value)| value == "structured");
        Ok(Self {
            minimum,
            structured,
        })
    }

    fn encode(
        self,
        event: &LogEvent,
        clock: Option<&crate::log_clock::LogClock>,
    ) -> io::Result<Vec<u8>> {
        let mut bytes = if self.structured {
            #[derive(serde::Serialize)]
            struct Structured<'a> {
                time: String,
                level: &'static str,
                message: &'a str,
                fields: [(); 0],
            }
            router::serialized_json(
                &Structured {
                    time: clock.expect("structured stream has a clock").now(),
                    level: if event.level() == LogLevel::Warning {
                        "warn"
                    } else {
                        event.level().as_str()
                    },
                    message: event.payload(),
                    fields: [],
                },
                FRAME_LIMIT - 1,
            )?
        } else {
            #[derive(serde::Serialize)]
            struct Plain<'a> {
                #[serde(rename = "type")]
                kind: &'static str,
                payload: &'a str,
            }
            router::serialized_json(
                &Plain {
                    kind: event.level().as_str(),
                    payload: event.payload(),
                },
                FRAME_LIMIT - 1,
            )?
        };
        bytes.push(b'\n');
        Ok(bytes)
    }
}

pub(crate) async fn subscribe(State(state): State<ApiState>, request: Request) -> Response {
    streaming::open(state, request, streaming::Kind::Logs)
}

pub(crate) fn invalid_level() -> Response {
    router::error(StatusCode::BAD_REQUEST, "Body invalid")
}

pub(crate) struct LogStream {
    receiver: LogReceiver,
    options: Options,
    clock: Option<crate::log_clock::LogClock>,
    deadline: Instant,
    pub(crate) permit: StreamPermit,
}
impl LogStream {
    pub(crate) fn new(bus: &LogBus, options: Options, permit: StreamPermit) -> Self {
        // Subscribe before the HTTP response or 101 is visible to clients.
        Self {
            receiver: bus.subscribe(),
            options,
            clock: options.structured.then(crate::log_clock::LogClock::new),
            deadline: Instant::now() + HTTP_IDLE,
            permit,
        }
    }

    pub(crate) async fn next_frame(&mut self, http: bool) -> io::Result<Option<Vec<u8>>> {
        let receive = next_matching(&mut self.receiver, self.options.minimum);
        let event = if http {
            match tokio::time::timeout_at(self.deadline, receive).await {
                Ok(event) => event,
                Err(_) => return Ok(None),
            }
        } else {
            receive.await
        };
        let Some(event) = event else {
            return Ok(None);
        };
        let frame = self.options.encode(&event, self.clock.as_ref())?;
        // Filtered events and lag never keep a quiet HTTP subscription alive.
        self.deadline = Instant::now() + HTTP_IDLE;
        Ok(Some(frame))
    }
}

async fn next_matching(receiver: &mut LogReceiver, minimum: LogLevel) -> Option<Arc<LogEvent>> {
    loop {
        for _ in 0..64 {
            match receiver.recv().await {
                Ok(event) if event.level() >= minimum => return Some(event),
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return None,
            }
        }
        // A filtered flood must not starve the owner's idle/cancellation timer.
        tokio::task::yield_now().await;
    }
}

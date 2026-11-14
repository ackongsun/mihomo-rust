//! Local transport-cost baseline; no product config or external endpoint input.
#[path = "dns_cost_probe/origin.rs"]
mod origin;

use std::{
    collections::BTreeMap,
    future::{poll_fn, Future},
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{rdata::A, Name, RData, RecordType},
};
use mihomo_transport::dns_exchange::{
    DnsBudget, DnsCacheBudget, DnsCacheOptions, DnsClient, DnsClientOptions,
};
use origin::{Origin, Protocol};
use serde_json::{json, Value};
use tokio::{
    task::JoinSet,
    time::{timeout, Instant},
};

const WAIT: Duration = Duration::from_secs(10);
const CAPACITY: usize = 16;
const SCENARIOS: [&str; 7] = [
    "uncached",
    "warm-cache",
    "stale-refresh",
    "same-key-cold",
    "distinct-burst",
    "servfail",
    "capacity-cancel",
];

struct Options {
    samples: usize,
    concurrency: usize,
    protocols: Vec<Protocol>,
    output: Option<PathBuf>,
}
impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> io::Result<Option<Self>> {
        let mut options = Self {
            samples: 32,
            concurrency: 8,
            protocols: protocols(),
            output: None,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--help" {
                return Ok(None);
            }
            let value = args
                .next()
                .ok_or_else(|| invalid("option requires a value"))?;
            match arg.as_str() {
                "--samples" => {
                    options.samples = value.parse().map_err(|_| invalid("invalid sample count"))?
                }
                "--concurrency" => {
                    options.concurrency =
                        value.parse().map_err(|_| invalid("invalid concurrency"))?
                }
                "--protocol" => {
                    options.protocols = if value == "all" {
                        protocols()
                    } else {
                        vec![match value.as_str() {
                            "udp" => Protocol::Udp,
                            "tcp" => Protocol::Tcp,
                            "dot" => Protocol::Dot,
                            "doh1" => Protocol::Doh1,
                            "doh2" => Protocol::Doh2,
                            _ => return Err(invalid("unknown protocol")),
                        }]
                    }
                }
                "--output" => options.output = Some(PathBuf::from(value)),
                _ => return Err(invalid("unknown option")),
            }
        }
        if !(4..=256).contains(&options.samples)
            || !(2..=16).contains(&options.concurrency)
            || options.concurrency > options.samples
        {
            return Err(invalid(
                "samples must be 4..256 and concurrency 2..16, at most samples",
            ));
        }
        Ok(Some(options))
    }
}
fn protocols() -> Vec<Protocol> {
    vec![
        Protocol::Udp,
        Protocol::Tcp,
        Protocol::Dot,
        Protocol::Doh1,
        Protocol::Doh2,
    ]
}
fn label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Dot => "dot",
        Protocol::Doh1 => "doh1",
        Protocol::Doh2 => "doh2",
    }
}
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}
fn require(ok: bool, reason: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, reason))
    }
}
fn ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}
fn quantiles(values: &[u64]) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let percentile = |p: usize| sorted[(sorted.len() * p).div_ceil(100).saturating_sub(1)];
    json!({"samples":sorted.len(),"min_ns":sorted[0],"p50_ns":percentile(50),"p95_ns":percentile(95),"max_ns":sorted[sorted.len()-1]})
}
#[derive(Default)]
struct Timings {
    success: Vec<u64>,
    failure: BTreeMap<String, Vec<u64>>,
}
impl Timings {
    fn record(
        &mut self,
        elapsed: Duration,
        result: io::Result<Message>,
        id: u16,
        marker: u8,
    ) -> io::Result<()> {
        match result {
            Ok(reply) => {
                validate(&reply, id, marker)?;
                self.success.push(ns(elapsed));
            }
            Err(error) => self
                .failure
                .entry(format!("{:?}", error.kind()))
                .or_default()
                .push(ns(elapsed)),
        }
        Ok(())
    }
    fn json(&self) -> Value {
        json!({"successful_latency":quantiles(&self.success),"error_latency_by_kind":self.failure.iter().map(|(key,values)|(key.clone(),quantiles(values))).collect::<BTreeMap<_,_>>()})
    }
}
fn request(name: &str, id: u16) -> Message {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("{name}.synthetic.test.")).unwrap(),
        RecordType::A,
    ));
    message
}
fn validate(reply: &Message, id: u16, marker: u8) -> io::Result<()> {
    require(
        reply.id == id
            && reply.response_code == hickory_resolver::proto::op::ResponseCode::NoError
            && reply.answers.len() == 1,
        "reply identity or answer count changed",
    )?;
    require(
        matches!(reply.answers[0].data,RData::A(A(address)) if address.octets()==[192,0,2,marker]),
        "reply generation changed",
    )
}
fn client(origin: &Origin, budget: Arc<DnsBudget>, cached: bool) -> io::Result<Arc<DnsClient>> {
    Ok(Arc::new(DnsClient::with_options(
        vec![origin.endpoint()],
        None,
        budget,
        None,
        DnsClientOptions {
            tls: origin.tls(),
            cache: cached.then(|| DnsCacheOptions {
                capacity: 256,
                budget: Arc::new(DnsCacheBudget::new()),
            }),
            ..Default::default()
        },
    )?))
}
async fn observed(mut predicate: impl FnMut() -> bool) -> io::Result<()> {
    timeout(WAIT, async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fixture observation deadline"))
}
async fn measured(client: &DnsClient, name: &str, id: u16) -> (Duration, io::Result<Message>) {
    let query = request(name, id);
    let start = Instant::now();
    let result = client.exchange(query).await;
    (start.elapsed(), result)
}

async fn sequential(
    origin: &Origin,
    client: &DnsClient,
    scenario: &str,
    samples: usize,
) -> io::Result<Value> {
    let mut times = Timings::default();
    let mut cold = None;
    if scenario == "warm-cache" {
        let (elapsed, result) = measured(client, "cached", 0).await;
        validate(&result?, 0, 1)?;
        cold = Some(ns(elapsed));
    }
    origin.fail(scenario == "servfail");
    for index in 0..samples {
        let id = index as u16 + 1;
        let (elapsed, result) = measured(
            client,
            if scenario == "warm-cache" {
                "cached"
            } else {
                "repeat"
            },
            id,
        )
        .await;
        times.record(elapsed, result, id, 1)?;
    }
    if scenario == "servfail" {
        require(
            times.success.is_empty()
                && times.failure.len() == 1
                && times
                    .failure
                    .get("Other")
                    .is_some_and(|values| values.len() == samples),
            "SERVFAIL was not propagated",
        )?;
    } else {
        require(
            times.success.len() == samples,
            "unexpected sequential failure",
        )?;
    }
    require(
        origin.counts().queries == if scenario == "warm-cache" { 1 } else { samples },
        "sequential/cache request ledger changed",
    )?;
    Ok(json!({"timings":times.json(),"cold_query_ns":cold,"latency_includes_fixture_hold":false}))
}
async fn burst(
    origin: &Origin,
    client: &Arc<DnsClient>,
    samples: usize,
    concurrency: usize,
    same_key: bool,
) -> io::Result<Value> {
    let mut jobs = JoinSet::new();
    let mut times = Timings::default();
    let entered = Arc::new(AtomicUsize::new(0));
    let count = if same_key { concurrency } else { samples };
    origin.hold(same_key);
    let outcome: io::Result<Value> = async {
        for offset in (0..count).step_by(concurrency) {
            for index in offset..(offset + concurrency).min(count) {
                let client = client.clone();
                let entered = entered.clone();
                jobs.spawn(async move {
                    let name = if same_key { "shared".into() } else { format!("distinct-{index}") };
                    let id = index as u16 + 1;
                    let request = request(&name, id);
                    let start = Instant::now();
                    let exchange = client.exchange(request);
                    tokio::pin!(exchange);
                    let mut first_poll = true;
                    let result = poll_fn(|context| {
                        let result = exchange.as_mut().poll(context);
                        if first_poll {
                            first_poll = false;
                            entered.fetch_add(1, Ordering::SeqCst);
                        }
                        result
                    }).await;
                    (start.elapsed(), result, id)
                });
            }
            if same_key {
                // Every caller has polled exchange while the first answer is
                // still held, so none can be an accidental warm-cache hit.
                observed(|| entered.load(Ordering::SeqCst) == count && origin.counts().queries == 1).await?;
                origin.hold(false);
            }
            while let Some(done) = jobs.join_next().await {
                let (elapsed, result, id) = done.map_err(|_| io::Error::other("query task failed"))?;
                times.record(elapsed, result, id, 1)?;
            }
        }
        require(times.success.len() == count, "unexpected burst rejection")?;
        require(origin.counts().queries == if same_key { 1 } else { count }, "burst/coalescing request ledger changed")?;
        Ok(json!({
            "timings": times.json(), "submitted_queries": count,
            "batch_concurrency": concurrency,
            "cold_calls_polled_before_release": if same_key { Some(entered.load(Ordering::SeqCst)) } else { None },
            "latency_includes_fixture_hold": same_key
        }))
    }.await;
    jobs.shutdown().await;
    outcome
}
async fn stale(
    origin: &Origin,
    client: &DnsClient,
    budget: &DnsBudget,
    samples: usize,
) -> io::Result<Value> {
    origin.ttl(1);
    validate(&client.exchange(request("stale", 0)).await?, 0, 1)?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    origin.hold(true);
    origin.marker(2);
    origin.ttl(60);
    let mut times = Timings::default();
    for index in 0..samples {
        let id = index as u16 + 1;
        let (elapsed, result) = measured(client, "stale", id).await;
        let reply = result?;
        require(
            reply.answers.first().is_some_and(|answer| answer.ttl == 1),
            "stale TTL changed",
        )?;
        times.record(elapsed, Ok(reply), id, 1)?;
    }
    observed(|| origin.counts().queries == 2).await?;
    require(
        budget.available_work() == CAPACITY - 1,
        "stale refresh ownership changed",
    )?;
    let start = Instant::now();
    origin.hold(false);
    let mut observations = 0usize;
    timeout(WAIT, async {
        loop {
            let reply = client.exchange(request("stale", 900)).await?;
            observations += 1;
            if validate(&reply, 900, 2).is_ok() {
                return Ok::<_, io::Error>(());
            }
            validate(&reply, 900, 1)?;
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "refresh completion deadline"))??;
    require(origin.counts().queries == 2, "stale refresh was duplicated")?;
    Ok(
        json!({"timings":times.json(),"real_expiry_wait_ms":1100,"refresh_complete_observed_ns":ns(start.elapsed()),"fresh_observation_queries":observations,"observation_queries_in_latency_distribution":false,"latency_includes_fixture_hold":false}),
    )
}
async fn capacity(
    origin: &Origin,
    client: &Arc<DnsClient>,
    budget: &Arc<DnsBudget>,
) -> io::Result<Value> {
    let observer = crate::client(origin, budget.clone(), false)?;
    let mut jobs = JoinSet::new();
    origin.hold(true);
    let mut first = None;
    for index in 0..CAPACITY {
        let client = client.clone();
        let abort = jobs.spawn(async move {
            client
                .exchange(request(&format!("held-{index}"), index as u16))
                .await
        });
        if first.is_none() {
            first = Some(abort);
        }
    }
    let outcome: io::Result<Value> = async {
        observed(||origin.counts().queries==CAPACITY && budget.available_work()==0).await?;
        let (elapsed,result)=measured(&observer,"saturated-other-role",100).await;
        require(result.err().is_some_and(|error|error.kind()==io::ErrorKind::WouldBlock),"shared saturation did not reject")?;
        first.take().unwrap().abort();
        let cancelled=jobs.join_next().await.unwrap(); require(cancelled.is_err_and(|error|error.is_cancelled()),"caller cancellation was not observed")?;
        require(budget.available_work()==0,"cancelling a caller released owned network work")?;
        Ok(json!({"rejection_latency_ns":ns(elapsed),"rejection_kind":"WouldBlock","held_attempts":CAPACITY,"cancelled_callers":1,"network_slots_after_caller_cancel":budget.available_work(),"rejection_in_success_percentiles":false}))
    }.await;
    client.shutdown().await;
    observer.shutdown().await;
    let cleanup = async {
        while let Some(done) = jobs.join_next().await {
            require(
                done.map_err(|_| io::Error::other("query task failed"))?
                    .is_err(),
                "shutdown allowed a held query to succeed",
            )?;
        }
        require(
            budget.available_work() == CAPACITY,
            "shutdown leaked network permits",
        )?;
        require(
            client
                .exchange(request("closed", 101))
                .await
                .err()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotConnected),
            "shutdown did not close client",
        )?;
        require(
            origin.counts().queries == CAPACITY,
            "saturation or shutdown sent unexpected work",
        )
    }
    .await;
    jobs.shutdown().await;
    let report = outcome?;
    cleanup?;
    Ok(report)
}
async fn run_case(protocol: Protocol, scenario: &str, options: &Options) -> io::Result<Value> {
    let start = Instant::now();
    let origin = Origin::bind(protocol).await?;
    let budget = Arc::new(DnsBudget::new());
    let client = match client(
        &origin,
        budget.clone(),
        matches!(scenario, "warm-cache" | "stale-refresh" | "same-key-cold"),
    ) {
        Ok(client) => client,
        Err(error) => {
            let _ = origin.shutdown().await;
            return Err(error);
        }
    };
    let construction_ns = ns(start.elapsed());
    let measurement = timeout(Duration::from_secs(30), async {
        match scenario {
            "uncached" | "warm-cache" | "servfail" => {
                sequential(&origin, &client, scenario, options.samples).await
            }
            "same-key-cold" => {
                burst(&origin, &client, options.samples, options.concurrency, true).await
            }
            "distinct-burst" => {
                burst(
                    &origin,
                    &client,
                    options.samples,
                    options.concurrency,
                    false,
                )
                .await
            }
            "stale-refresh" => stale(&origin, &client, &budget, options.samples).await,
            "capacity-cancel" => capacity(&origin, &client, &budget).await,
            _ => unreachable!(),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "scenario deadline"))
    .and_then(|result| result);
    client.shutdown().await;
    let closed = origin.shutdown().await;
    let mut report = measurement?;
    let counts = closed?;
    require(
        counts.active == 0 && counts.open_connections == 0,
        "origin retained work after shutdown",
    )?;
    require(
        budget.available_work() == CAPACITY,
        "scenario leaked network permits",
    )?;
    report["protocol"] = label(protocol).into();
    report["scenario"] = scenario.into();
    report["construction_ns"] = construction_ns.into();
    report["origin"] = json!({"accepted_tcp":counts.accepted_tcp,"successful_tls":counts.successful_tls,"queries":counts.queries,"active_after_shutdown":counts.active,"peak_active":counts.peak_active,"open_connections_after_shutdown":counts.open_connections,"peak_connections":counts.peak_connections});
    report["network_slots_after_shutdown"] = budget.available_work().into();
    Ok(report)
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let Some(options) = Options::parse(std::env::args().skip(1))? else {
        println!("dns_cost_probe [--samples 4..256] [--concurrency 2..16] [--protocol all|udp|tcp|dot|doh1|doh2] [--output new-file.json]");
        return Ok(());
    };
    let mut reports = Vec::new();
    for &protocol in &options.protocols {
        for scenario in SCENARIOS {
            reports.push(
                run_case(protocol, scenario, &options)
                    .await
                    .map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("{}/{scenario}: {error}", label(protocol)),
                        )
                    })?,
            );
        }
    }
    let report = json!({"schema_version":1,"scope":"owned loopback transport baseline; no router or production claim","profile":if cfg!(debug_assertions) {"debug"} else {"release"},"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"runtime_threads":1,"samples":options.samples,"concurrency":options.concurrency,"network_capacity":CAPACITY,"latency_unit":"nanoseconds","allocations_measured":false,"tls_resumption":false,"functional_request_retries":0,"reports":reports});
    let bytes = serde_json::to_vec_pretty(&report).map_err(io::Error::other)?;
    if let Some(path) = options.output {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
    } else {
        println!("{}", String::from_utf8(bytes).map_err(io::Error::other)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn percentile_rank_is_explicit_and_empty_success_has_no_latency() {
        assert!(quantiles(&[]).is_null());
        let values: Vec<_> = (1..=20).rev().collect();
        let result = quantiles(&values);
        assert_eq!(result["p50_ns"], 10);
        assert_eq!(result["p95_ns"], 19);
        assert_eq!(result["max_ns"], 20);
    }
    #[test]
    fn rejected_queries_never_enter_success_percentiles() {
        let mut times = Timings::default();
        times
            .record(
                Duration::from_nanos(1),
                Err(io::Error::from(io::ErrorKind::WouldBlock)),
                1,
                1,
            )
            .unwrap();
        assert!(times.json()["successful_latency"].is_null());
        assert_eq!(
            times.json()["error_latency_by_kind"]["WouldBlock"]["samples"],
            1
        );
    }
    #[test]
    fn probe_controls_are_bounded_and_do_not_accept_external_endpoints() {
        for args in [
            vec!["--samples", "257"],
            vec!["--concurrency", "17"],
            vec!["--protocol", "https://outside.test"],
            vec!["--samples"],
            vec!["--output"],
        ] {
            assert!(Options::parse(args.into_iter().map(str::to_owned)).is_err());
        }
        let options = Options::parse(
            ["--samples", "4", "--concurrency", "2", "--protocol", "dot"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap()
        .unwrap();
        assert_eq!(options.protocols.len(), 1);
    }
}

use super::*;
use hickory_resolver::proto::op::{Edns, MessageType, Query};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};

fn query(name: &str) -> Message {
    let mut message = Message::query();
    message.metadata.id = 7;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message
}
fn answer(request: &Message, ttl: u32) -> Message {
    let mut message = request.clone();
    message.metadata.message_type = MessageType::Response;
    message.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        ttl,
        RData::A(A(std::net::Ipv4Addr::LOCALHOST)),
    ));
    message
}
fn key(request: &Message, generation: u64) -> CacheKey {
    CacheKey::new(request, generation).unwrap().unwrap()
}
fn cache(capacity: usize, budget: &Arc<DnsCacheBudget>) -> Arc<DnsCache> {
    DnsCache::new(capacity, budget.clone()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn fresh_identity_section_ttl_and_stale_refresh_are_owned() {
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(4, &budget);
    let mut request = query("cached.test.");
    let key = key(&request, 1);
    let mut response = answer(&request, 10);
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        20,
        RData::A(A(std::net::Ipv4Addr::new(127, 0, 0, 2))),
    ));
    response.authorities.push(Record::from_rdata(
        request.queries[0].name().clone(),
        30,
        RData::A(A(std::net::Ipv4Addr::new(127, 0, 0, 3))),
    ));
    response.edns = Some(Edns::new());
    cache.insert(key.clone(), &response);
    tokio::time::advance(Duration::from_secs(3)).await;
    request.metadata.id = 44;
    let hit = cache.lookup(&key, &request).unwrap();
    assert_eq!(hit.message.id, 44);
    assert!(hit.message.edns.is_none());
    assert_eq!(
        hit.message
            .answers
            .iter()
            .map(|r| r.ttl)
            .collect::<Vec<_>>(),
        vec![7, 17]
    );
    assert_eq!(hit.message.authorities[0].ttl, 7);
    assert!(hit.refresh.is_none());
    tokio::time::advance(Duration::from_secs(7)).await;
    let stale = cache.lookup(&key, &request).unwrap();
    assert!(stale
        .message
        .answers
        .iter()
        .chain(&stale.message.authorities)
        .all(|r| r.ttl == 1));
    assert!(stale.refresh.is_some());
    assert!(cache.lookup(&key, &request).unwrap().refresh.is_none());
    drop(stale);
    assert!(cache.lookup(&key, &request).unwrap().refresh.is_some());
    cache.clear();
    assert!(cache.lookup(&key, &request).is_none());
    drop(cache);
    assert_eq!(budget.available(), MAX_CACHE_BYTES);
}

#[test]
fn request_key_isolates_generation_flags_options_case_and_type_but_not_id() {
    let first = query("Case.test.");
    let original = key(&first, 1);
    let mut changed = first.clone();
    changed.metadata.id = 50;
    assert_eq!(original, key(&changed, 1));
    assert_ne!(original, key(&first, 2));
    changed.metadata.checking_disabled = true;
    assert_ne!(original, key(&changed, 1));
    assert_ne!(original, key(&query("case.test."), 1));
    changed = first.clone();
    changed.queries[0].set_query_type(RecordType::AAAA);
    assert_ne!(original, key(&changed, 1));
    changed = first.clone();
    changed.edns = Some(Edns::new());
    assert_ne!(original, key(&changed, 1));
    let edns_key = key(&changed, 1);
    changed.edns.as_mut().unwrap().set_dnssec_ok(true);
    assert_ne!(edns_key, key(&changed, 1));
    changed = first.clone();
    changed.metadata.recursion_desired = false;
    assert_ne!(original, key(&changed, 1));
    changed = first.clone();
    changed.queries[0].set_query_class(hickory_resolver::proto::rr::DNSClass::CH);
    assert_ne!(original, key(&changed, 1));
    changed = first;
    changed.edns = Some(Edns::new());
    changed
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(hickory_resolver::proto::rr::rdata::opt::EdnsOption::Unknown(65001, vec![1]));
    let option_key = key(&changed, 1);
    changed
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(hickory_resolver::proto::rr::rdata::opt::EdnsOption::Unknown(65001, vec![2]));
    assert_ne!(option_key, key(&changed, 1));
}

#[test]
fn empty_zero_ttl_and_errors_never_fill_cache_and_acme_txt_bypasses_it() {
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(2, &budget);
    let request = query("uncached.test.");
    let key = key(&request, 0);
    cache.insert(key.clone(), &answer(&request, 0));
    assert!(cache.lookup(&key, &request).is_none());
    let mut empty = request.clone();
    empty.metadata.message_type = MessageType::Response;
    cache.insert(key.clone(), &empty);
    assert!(cache.lookup(&key, &request).is_none());
    let mut failed = answer(&request, 60);
    failed.metadata.response_code = ResponseCode::ServFail;
    cache.insert(key.clone(), &failed);
    assert!(cache.lookup(&key, &request).is_none());
    let mut acme = query("_acme-challenge.synthetic.test.");
    acme.queries[0].set_query_type(RecordType::TXT);
    assert!(CacheKey::new(&acme, 0).unwrap().is_none());
}

#[test]
fn lru_promotes_hits_and_shared_budget_accounts_storage_until_last_owner_drops() {
    let budget = Arc::new(DnsCacheBudget::new());
    let initial = budget.available();
    let cache = cache(2, &budget);
    let requests = [
        query("first.test."),
        query("second.test."),
        query("third.test."),
    ];
    for request in &requests[..2] {
        cache.insert(key(request, 0), &answer(request, 60));
    }
    assert!(cache.lookup(&key(&requests[0], 0), &requests[0]).is_some());
    cache.insert(key(&requests[2], 0), &answer(&requests[2], 60));
    assert!(cache.lookup(&key(&requests[1], 0), &requests[1]).is_none());
    assert!(cache.lookup(&key(&requests[0], 0), &requests[0]).is_some());
    assert!(budget.available() < initial);
    let retained = cache
        .inner
        .lock()
        .unwrap()
        .entries
        .peek(&key(&requests[0], 0))
        .unwrap()
        .value
        .clone();
    cache.clear();
    drop(cache);
    assert!(budget.available() < initial);
    drop(retained);
    assert_eq!(budget.available(), initial);
}

#[tokio::test(start_paused = true)]
async fn old_refresh_guard_cannot_clear_a_replacement_and_failed_refresh_retains_stale() {
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(1, &budget);
    let request = query("replace.test.");
    let key = key(&request, 0);
    cache.insert(key.clone(), &answer(&request, 1));
    tokio::time::advance(Duration::from_secs(2)).await;
    let old = cache.lookup(&key, &request).unwrap().refresh.unwrap();
    cache.insert(key.clone(), &answer(&request, 1));
    tokio::time::advance(Duration::from_secs(2)).await;
    let current = cache.lookup(&key, &request).unwrap().refresh.unwrap();
    drop(old);
    assert!(cache.lookup(&key, &request).unwrap().refresh.is_none());
    drop(current);
    assert!(cache.lookup(&key, &request).unwrap().refresh.is_some());
}

#[tokio::test(start_paused = true)]
async fn refresh_guard_keeps_evicted_storage_charged_until_it_finishes() {
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(1, &budget);
    let request = query("retained.cache.test.");
    let key = key(&request, 0);
    cache.insert(key.clone(), &answer(&request, 1));
    tokio::time::advance(Duration::from_secs(2)).await;
    let guard = cache.lookup(&key, &request).unwrap().refresh.unwrap();
    cache.clear();
    drop((key, cache));
    assert!(
        budget.available() < MAX_CACHE_BYTES - BASE_BYTES,
        "a live refresh must keep its retained entry/key charged after eviction"
    );
    drop(guard);
    assert_eq!(budget.available(), MAX_CACHE_BYTES);
}

#[tokio::test(start_paused = true)]
async fn negative_soa_header_ttl_is_cached_independently_of_soa_minimum() {
    use hickory_resolver::proto::rr::rdata::SOA;
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(1, &budget);
    let request = query("negative.cache.test.");
    let key = key(&request, 0);
    let mut response = request.clone();
    response.metadata.message_type = MessageType::Response;
    response.metadata.response_code = ResponseCode::NXDomain;
    response.authorities.push(Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.cache.test.").unwrap(),
            Name::from_ascii("host.cache.test.").unwrap(),
            1,
            10,
            10,
            60,
            1,
        )),
    ));
    cache.insert(key.clone(), &response);
    tokio::time::advance(Duration::from_secs(3)).await;
    let hit = cache.lookup(&key, &request).unwrap();
    assert_eq!(hit.message.response_code, ResponseCode::NXDomain);
    assert_eq!(hit.message.authorities[0].ttl, 57);
    assert!(hit.refresh.is_none());
}

#[test]
fn shared_byte_pressure_is_bounded_and_cache_failure_never_changes_the_answer() {
    let budget = Arc::new(DnsCacheBudget::new());
    let first = cache(65536, &budget);
    let second = cache(65536, &budget);
    // Configured counts do not preallocate full maps.
    assert_eq!(budget.available(), MAX_CACHE_BYTES - 2 * BASE_BYTES);
    let request = query("budget.cache.test.");
    let response = answer(&request, 60);
    let remaining = budget.available();
    let held = budget.reserve(remaining).unwrap();
    first.insert(key(&request, 0), &response);
    assert!(first.lookup(&key(&request, 0), &request).is_none());
    assert_eq!(response.answers[0].ttl, 60);
    assert_eq!(budget.available(), 0);
    drop(held);
    first.insert(key(&request, 0), &response);
    second.insert(key(&request, 0), &response);
    assert!(first.lookup(&key(&request, 0), &request).is_some());
    assert!(second.lookup(&key(&request, 0), &request).is_some());
    first.clear();
    second.clear();
    drop((first, second));
    assert_eq!(budget.available(), MAX_CACHE_BYTES);
}

#[test]
fn eviction_keeps_map_high_water_charged_until_the_map_is_actually_released() {
    use hickory_resolver::proto::rr::rdata::TXT;
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(2, &budget);
    let a = query("a.index.test.");
    let b = query("b.index.test.");
    cache.insert(key(&a, 0), &answer(&a, 60));
    cache.insert(key(&b, 0), &answer(&b, 60));
    let index = cache.inner.lock().unwrap().index_bytes;
    let held = budget.reserve(budget.available()).unwrap();
    let mut large = answer(&a, 60);
    large.add_answer(Record::from_rdata(
        a.queries[0].name().clone(),
        60,
        RData::TXT(TXT::new(vec!["x".repeat(200); 20])),
    ));
    cache.insert(key(&query("large.index.test."), 0), &large);
    assert!(cache.inner.lock().unwrap().entries.is_empty());
    drop(held);
    assert_eq!(budget.available(), MAX_CACHE_BYTES - BASE_BYTES - index);
    cache.clear();
    assert_eq!(budget.available(), MAX_CACHE_BYTES - BASE_BYTES);
    drop(cache);
    assert_eq!(budget.available(), MAX_CACHE_BYTES);
}

#[test]
fn index_pressure_evicts_an_old_entry_instead_of_freezing_new_keys_out() {
    let budget = Arc::new(DnsCacheBudget::new());
    let cache = cache(4, &budget);
    let requests = [
        query("a.pressure.test."),
        query("b.pressure.test."),
        query("c.pressure.test."),
    ];
    for request in &requests[..2] {
        cache.insert(key(request, 0), &answer(request, 60));
    }
    let held = budget.reserve(budget.available()).unwrap();
    cache.insert(key(&requests[2], 0), &answer(&requests[2], 60));
    assert!(
        cache.lookup(&key(&requests[2], 0), &requests[2]).is_some(),
        "byte pressure must still admit a new key by LRU eviction"
    );
    assert!(cache.lookup(&key(&requests[0], 0), &requests[0]).is_none());
    assert!(cache.lookup(&key(&requests[1], 0), &requests[1]).is_some());
    drop(held);
    cache.clear();
    drop(cache);
    assert_eq!(budget.available(), MAX_CACHE_BYTES);
}

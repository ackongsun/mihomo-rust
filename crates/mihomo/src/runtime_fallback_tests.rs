use super::*;

const META: &[u8] = include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb");

fn fallback_config() -> mihomo_config::Config {
    parse_config_str("dns: {enable: true, nameserver: ['127.0.0.1:9'], fallback: ['127.0.0.1:10'], use-hosts: false, use-system-hosts: false}\nprofile: {store-selected: false}\nrules: ['MATCH,DIRECT']")
        .expect("implemented fallback configuration must pass pure compilation")
}

#[tokio::test]
async fn fallback_runtime_validation_does_not_read_required_geoip_or_bind_an_occupied_port() {
    let directory = DnsDirectory::new();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = fallback_config();
    config.general.mixed_port = Some(occupied.local_addr().unwrap().port());
    ProxyServer::validate(&config).unwrap();
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn fallback_runtime_required_geoip_errors_precede_listener_binding_and_stay_redacted() {
    for corrupt in [false, true] {
        let directory = DnsDirectory::new();
        if corrupt {
            std::fs::write(
                directory.0.join("geoip.metadb"),
                b"synthetic invalid database",
            )
            .unwrap();
        }
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = fallback_config();
        config.general.mixed_port = Some(occupied.local_addr().unwrap().port());
        let error = ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .err()
            .expect("required fallback GeoIP must fail before trying the occupied listener");
        assert!(error.to_string().contains("initializing GEOIP resources"));
        let expected = if corrupt {
            io::ErrorKind::InvalidData
        } else {
            io::ErrorKind::NotFound
        };
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == expected)
        }));
        assert!(!format!("{error:#}").contains(&directory.0.to_string_lossy().to_string()));
        assert!(!directory.0.join("selected-cache").exists());
        assert!(!directory.0.join("fake-ip-cache").exists());
    }
}

#[tokio::test]
async fn fallback_runtime_prepares_one_shared_geoip_before_start_and_releases_listeners() {
    let directory = DnsDirectory::new();
    let database = directory.0.join("Country.mmdb");
    std::fs::write(&database, META).unwrap();
    let [mixed, dns] = ui_runtime_ports().await;
    let mut config = fallback_config();
    config.general.mixed_port = Some(mixed.port());
    config.dns.listen = dns.to_string();
    config.rules = vec!["GEOIP,zz,REJECT".into(), "MATCH,DIRECT".into()];
    let server = ProxyServer::bind_in_dir(&config, &directory.0)
        .await
        .unwrap();
    let snapshot = server.snapshot.clone();
    assert!(snapshot.dns_runtime().unwrap().is_some());
    std::fs::remove_file(database).unwrap();
    snapshot.initialize_geoip(&directory.0).unwrap();
    snapshot.initialize_dns(&directory.0).unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.serve(async move {
        let _ = stopped.await;
    }));
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    ui_assert_port_released(mixed).await;
    ui_assert_port_released(dns).await;
}

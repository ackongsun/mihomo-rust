//! Client transport errors while a real outbound HTTP CONNECT is still pending.
use super::*;
use std::sync::Weak;
use tokio::net::TcpSocket;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Socks4,
    Socks5,
}

const PROTOCOLS: [Protocol; 2] = [Protocol::Socks4, Protocol::Socks5];

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("owned TCP setup fixture deadline")
}

struct SetupRuntime {
    address: SocketAddr,
    proxy: TcpListener,
    target: TcpSocket,
    config: Config,
    generations: RuntimeGenerations,
    reload: crate::ReloadHandle,
    budget: Arc<Budget>,
    stop: Option<oneshot::Sender<()>>,
    owner: Option<tokio::task::JoinHandle<io::Result<()>>>,
    _directory: DnsDirectory,
}

impl SetupRuntime {
    async fn start() -> Self {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = parse_config_str(&format!(
            "profile: {{store-selected: false, store-fake-ip: false}}\nruntime: {{tcp-max-connections: 1}}\nproxies: [{{name: upstream, type: http, server: '127.0.0.1', port: {}}}]\nproxy-groups: [{{name: setup-epoch-0, type: select, proxies: [upstream]}}]\nrules: ['MATCH,upstream']\n",
            proxy.local_addr().unwrap().port(),
        )).unwrap();
        let directory = DnsDirectory::new();
        let mut server = ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        server.listeners.push((listener, ListenerKind::Mixed));
        let generations = server.generations.clone();
        let reload = server.reload_handle();
        let budget = server.tcp_budget.clone();
        let target = TcpSocket::new_v4().unwrap();
        target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let owner = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            address,
            proxy,
            target,
            config,
            generations,
            reload,
            budget,
            stop: Some(stop),
            owner: Some(owner),
            _directory: directory,
        }
    }

    async fn pending(&self, protocol: Protocol) -> (TcpStream, TcpStream) {
        let mut client = bounded(TcpStream::connect(self.address)).await.unwrap();
        let target = self.target.local_addr().unwrap();
        match protocol {
            Protocol::Socks4 => {
                let mut request = vec![4, 1];
                request.extend_from_slice(&target.port().to_be_bytes());
                request.extend_from_slice(&[127, 0, 0, 1, 0]);
                bounded(client.write_all(&request)).await.unwrap();
                let mut reply = [0; 8];
                bounded(client.read_exact(&mut reply)).await.unwrap();
                assert_eq!(&reply[..2], &[0, 90]);
            }
            Protocol::Socks5 => {
                bounded(client.write_all(&[5, 1, 0])).await.unwrap();
                let mut method = [0; 2];
                bounded(client.read_exact(&mut method)).await.unwrap();
                assert_eq!(method, [5, 0]);
                bounded(client.write_all(&socks_request(target)))
                    .await
                    .unwrap();
                let mut reply = [0; 10];
                bounded(client.read_exact(&mut reply)).await.unwrap();
                assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            }
        }
        let (mut backend, peer) = bounded(self.proxy.accept()).await.unwrap();
        assert!(peer.ip().is_loopback());
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            head.push(bounded(backend.read_u8()).await.unwrap());
        }
        assert_eq!(
            head.split(|byte| *byte == b'\n').next().unwrap(),
            format!("CONNECT {target} HTTP/1.1\r").as_bytes(),
        );
        self.assert_pending();
        (client, backend)
    }

    fn assert_pending(&self) {
        assert_eq!(self.budget.available_permits(), 0);
        let current = self.generations.pin().unwrap();
        let view = current.snapshot().connections().snapshot();
        assert!(
            view.connections.is_empty(),
            "an incomplete outbound is not an established tracker"
        );
        assert_eq!((view.upload_total, view.download_total), (0, 0));
    }

    async fn released(&self) {
        bounded(async {
            loop {
                let current = self.generations.pin().unwrap();
                if self.budget.available_permits() == 1
                    && current
                        .snapshot()
                        .connections()
                        .snapshot()
                        .connections
                        .is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    async fn finish(mut self) {
        finish(self.stop.take().unwrap(), self.owner.take().unwrap()).await;
        self.released().await;
    }
}

impl Drop for SetupRuntime {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(owner) = self.owner.take() {
            owner.abort();
        }
    }
}

async fn backend_eof(backend: &mut TcpStream) {
    assert_eq!(bounded(backend.read(&mut [0; 1])).await.unwrap(), 0);
}

async fn setup_rst_releases_and_readmits(protocol: Protocol) {
    let runtime = SetupRuntime::start().await;
    let (client, mut backend) = runtime.pending(protocol).await;
    let (old_snapshot, old_auth) = {
        let current = runtime.generations.pin().unwrap();
        (
            Arc::downgrade(current.snapshot()),
            Arc::downgrade(current.authenticator()),
        )
    };
    let mut next = runtime.config.clone();
    next.proxy_groups[0].name = "setup-epoch-1".into();
    bounded(runtime.reload.reload(next).unwrap()).await.unwrap();
    assert!(
        old_snapshot.upgrade().is_some(),
        "pending setup must retain its selected old snapshot"
    );
    runtime.assert_pending();
    client.set_zero_linger().unwrap();
    assert_eq!(client.linger().unwrap(), Some(Duration::ZERO));
    // Keep the clock real: the observation timeout must not auto-advance the
    // original ten-second setup deadline and hide a missing cancellation.
    drop(client);
    bounded(async {
        backend_eof(&mut backend).await;
        runtime.released().await;
        while Weak::strong_count(&old_snapshot) != 0 || Weak::strong_count(&old_auth) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // A second real protocol handshake and backend CONNECT prove admission
    // recovered, rather than merely hiding the old connection from a view.
    let (mut replacement, mut second_backend) = runtime.pending(protocol).await;
    runtime.finish().await;
    backend_eof(&mut second_backend).await;
    assert_eq!(bounded(replacement.read(&mut [0; 1])).await.unwrap(), 0);
}

#[tokio::test]
async fn tcp_setup_socks4_rst_during_http_proxy_handshake_releases_slot_and_generation() {
    setup_rst_releases_and_readmits(Protocol::Socks4).await;
}

#[tokio::test]
async fn tcp_setup_socks5_rst_during_http_proxy_handshake_releases_slot_and_generation() {
    setup_rst_releases_and_readmits(Protocol::Socks5).await;
}

#[tokio::test]
async fn tcp_setup_queued_payload_and_fin_survive_a_later_proxy_reply_and_tail() {
    for protocol in PROTOCOLS {
        let runtime = SetupRuntime::start().await;
        let (mut client, mut backend) = runtime.pending(protocol).await;
        let payload = b"queued-before-proxy-response\0\xff";
        let tail = b"proxy-tail-after-client-fin\0\xff";
        bounded(client.write_all(payload)).await.unwrap();
        bounded(client.shutdown()).await.unwrap();
        tokio::task::yield_now().await;
        runtime.assert_pending();
        assert!(
            matches!(backend.try_read(&mut [0; 1]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        bounded(backend.write_all(b"HTTP/1.1 200 Tunnel\r\n\r\n"))
            .await
            .unwrap();
        let mut actual = vec![0; payload.len()];
        bounded(backend.read_exact(&mut actual)).await.unwrap();
        assert_eq!(actual, payload);
        backend_eof(&mut backend).await;
        bounded(backend.write_all(tail)).await.unwrap();
        bounded(backend.shutdown()).await.unwrap();
        let mut received = Vec::new();
        bounded(client.read_to_end(&mut received)).await.unwrap();
        assert_eq!(received, tail);
        runtime.released().await;
        let current = runtime.generations.pin().unwrap();
        let view = current.snapshot().connections().snapshot();
        assert_eq!(
            (view.upload_total, view.download_total),
            (payload.len() as u64, tail.len() as u64)
        );
        drop(current);
        runtime.finish().await;
    }
}

#[tokio::test]
async fn tcp_setup_shutdown_cancels_pending_proxy_handshake_and_releases_budget() {
    for protocol in PROTOCOLS {
        let runtime = SetupRuntime::start().await;
        let (mut client, mut backend) = runtime.pending(protocol).await;
        let budget = runtime.budget.clone();
        runtime.finish().await;
        assert_eq!(budget.available_permits(), 1);
        backend_eof(&mut backend).await;
        assert_eq!(bounded(client.read(&mut [0; 1])).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn tcp_setup_partial_proxy_response_does_not_extend_original_ten_second_deadline() {
    for protocol in PROTOCOLS {
        let runtime = SetupRuntime::start().await;
        let (mut client, mut backend) = runtime.pending(protocol).await;
        bounded(backend.writable()).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(9)).await;
        runtime.assert_pending();
        assert_eq!(
            backend.try_write(b"HTTP/1.1 200").unwrap(),
            b"HTTP/1.1 200".len()
        );
        tokio::task::yield_now().await;
        runtime.assert_pending();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        // The deadline may drop the socket before the queued partial head is
        // consumed. Closing a TCP socket with unread data can send RST.
        match bounded(backend.read(&mut [0; 1])).await {
            Ok(count) => assert_eq!(count, 0),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
        }
        runtime.released().await;
        assert_eq!(bounded(client.read(&mut [0; 1])).await.unwrap(), 0);
        runtime.finish().await;
    }
}

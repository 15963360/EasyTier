use std::{
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    str::FromStr,
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::Context;
use async_trait::async_trait;
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};

use crate::{
    common::{
        error::Error,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
        netns::NetNS,
        tcp_stun_keepalive::{
            clamp_keepalive_interval, default_tcp_stun_servers, run_tcp_stun_keepalive,
        },
        upnp::{self, PortMappingLease},
    },
    peers::peer_manager::PeerManager,
    tunnel::{
        self, IpScheme, Tunnel, TunnelListener, TunnelScheme, ring::RingTunnelListener,
        tcp::TcpTunnelListener, udp::UdpTunnelListener,
    },
    utils::BoxExt,
};

pub fn create_listener_by_url(
    l: &url::Url,
    global_ctx: ArcGlobalCtx,
) -> Result<Box<dyn TunnelListener>, Error> {
    Ok(match l.try_into()? {
        TunnelScheme::Ip(scheme) => match scheme {
            IpScheme::Tcp => {
                let enable_reuse_addr = global_ctx.get_flags().enable_tcp_stun_keepalive
                    && upnp::should_map_tcp_listener(l);
                TcpTunnelListener::new_with_reuse_addr(
                    l.clone(),
                    enable_reuse_addr.then_some(true),
                )
                .boxed()
            }
            IpScheme::Udp => UdpTunnelListener::new(l.clone()).boxed(),
            #[cfg(feature = "wireguard")]
            IpScheme::Wg => {
                use crate::tunnel::wireguard::{WgConfig, WgTunnelListener};
                let nid = global_ctx.get_network_identity();
                let wg_config = WgConfig::new_from_network_identity(
                    &nid.network_name,
                    &nid.network_secret.unwrap_or_default(),
                );
                WgTunnelListener::new(l.clone(), wg_config).boxed()
            }
            #[cfg(feature = "quic")]
            IpScheme::Quic => {
                tunnel::quic::QuicTunnelListener::new(l.clone(), global_ctx.clone()).boxed()
            }
            #[cfg(feature = "websocket")]
            IpScheme::Ws | IpScheme::Wss => {
                tunnel::websocket::WsTunnelListener::new(l.clone()).boxed()
            }
            #[cfg(feature = "faketcp")]
            IpScheme::FakeTcp => tunnel::fake_tcp::FakeTcpTunnelListener::new(l.clone()).boxed(),
        },
        #[cfg(unix)]
        TunnelScheme::Unix => tunnel::unix::UnixSocketTunnelListener::new(l.clone()).boxed(),
        _ => return Err(Error::InvalidUrl(l.to_string())),
    })
}

pub fn is_url_host_ipv6(l: &url::Url) -> bool {
    l.host_str().is_some_and(|h| h.contains(':'))
}

pub fn is_url_host_unspecified(l: &url::Url) -> bool {
    if let Ok(ip) = IpAddr::from_str(l.host_str().unwrap_or_default()) {
        ip.is_unspecified()
    } else {
        false
    }
}

#[async_trait]
pub trait TunnelHandlerForListener {
    async fn handle_tunnel(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error>;
}

#[async_trait]
impl TunnelHandlerForListener for PeerManager {
    #[tracing::instrument]
    async fn handle_tunnel(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        self.add_tunnel_as_server(tunnel, true).await
    }
}

pub trait ListenerCreatorTrait: Fn() -> Box<dyn TunnelListener> + Send + Sync {}
impl<T: Send + Sync> ListenerCreatorTrait for T where T: Fn() -> Box<dyn TunnelListener> + Send {}
pub type ListenerCreator = Box<dyn ListenerCreatorTrait>;

#[derive(Clone)]
struct ListenerFactory {
    creator_fn: Arc<ListenerCreator>,
    must_succ: bool,
    is_fixed_ipv4_tcp: bool,
}

pub struct ListenerManager<H> {
    global_ctx: ArcGlobalCtx,
    net_ns: NetNS,
    listeners: Vec<ListenerFactory>,
    peer_manager: Weak<H>,

    shutdown_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl<H: TunnelHandlerForListener + Send + Sync + 'static + Debug> ListenerManager<H> {
    pub fn new(global_ctx: ArcGlobalCtx, peer_manager: Arc<H>) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            global_ctx: global_ctx.clone(),
            net_ns: global_ctx.net_ns.clone(),
            listeners: Vec::new(),
            peer_manager: Arc::downgrade(&peer_manager),
            shutdown_tx,
            tasks: JoinSet::new(),
        }
    }

    pub async fn prepare_listeners(&mut self) -> Result<(), Error> {
        let self_id = self.global_ctx.get_id();
        self.add_listener(
            move || {
                Box::new(RingTunnelListener::new(
                    format!("ring://{}", self_id).parse().unwrap(),
                ))
            },
            true,
        )
        .await?;

        for l in self.global_ctx.config.get_listener_uris().iter() {
            let l = l.clone();
            let Ok(_) = create_listener_by_url(&l, self.global_ctx.clone()) else {
                let msg = format!("failed to get listener by url: {}, maybe not supported", l);
                self.global_ctx
                    .issue_event(GlobalCtxEvent::ListenerAddFailed(l.clone(), msg));
                continue;
            };
            let ctx = self.global_ctx.clone();

            let is_fixed_ipv4_tcp = upnp::should_map_tcp_listener(&l);
            let listener = l.clone();
            self.add_listener_internal(
                move || create_listener_by_url(&listener, ctx.clone()).unwrap(),
                true,
                is_fixed_ipv4_tcp,
            );

            if self.global_ctx.config.get_flags().enable_ipv6
                && !is_url_host_ipv6(&l)
                && is_url_host_unspecified(&l)
                // quic enables dual-stack by default, may conflict with v4 listener
                && l.scheme() != "quic" && l.scheme() != "faketcp"
            {
                let mut ipv6_listener = l.clone();
                ipv6_listener
                    .set_host(Some("[::]".to_string().as_str()))
                    .with_context(|| format!("failed to set ipv6 host for listener: {}", l))?;
                let ctx = self.global_ctx.clone();
                self.add_listener(
                    move || create_listener_by_url(&ipv6_listener, ctx.clone()).unwrap(),
                    false,
                )
                .await?;
            }
        }

        Ok(())
    }

    pub async fn add_listener<C: ListenerCreatorTrait + 'static>(
        &mut self,
        creator: C,
        must_succ: bool,
    ) -> Result<(), Error> {
        self.add_listener_internal(creator, must_succ, false);
        Ok(())
    }

    fn add_listener_internal<C: ListenerCreatorTrait + 'static>(
        &mut self,
        creator: C,
        must_succ: bool,
        is_fixed_ipv4_tcp: bool,
    ) {
        self.listeners.push(ListenerFactory {
            creator_fn: Arc::new(Box::new(creator)),
            must_succ,
            is_fixed_ipv4_tcp,
        });
    }

    fn parse_fixed_ipv4_bind_addr(local_url: &url::Url) -> Option<SocketAddrV4> {
        let port = local_url.port().filter(|p| *p > 0)?;
        let ip: Ipv4Addr = local_url.host_str()?.parse().ok()?;
        Some(SocketAddrV4::new(ip, port))
    }

    fn spawn_fixed_tcp_nat_helper(
        global_ctx: ArcGlobalCtx,
        local_url: url::Url,
        mut round_cancel_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut lease: Option<PortMappingLease> = None;

            if !global_ctx.get_flags().disable_upnp {
                let mapping_res = tokio::select! {
                    res = upnp::try_start_tcp_port_mapping(&global_ctx, &local_url) => Some(res),
                    res = round_cancel_rx.changed() => {
                        if res.is_err() || *round_cancel_rx.borrow() {
                            None
                        } else {
                            Some(upnp::try_start_tcp_port_mapping(&global_ctx, &local_url).await)
                        }
                    }
                };
                match mapping_res {
                    Some(Ok(m)) => lease = m,
                    Some(Err(err)) => {
                        tracing::warn!(
                            ?err,
                            %local_url,
                            "failed to establish tcp upnp/nat-pmp port mapping, continue without upnp"
                        );
                    }
                    None => {
                        return;
                    }
                }
            }

            if !*round_cancel_rx.borrow() {
                let flags = global_ctx.get_flags();
                if flags.enable_tcp_stun_keepalive {
                    if let Some(bind_addr) = Self::parse_fixed_ipv4_bind_addr(&local_url) {
                        let servers = global_ctx
                            .config
                            .get_tcp_stun_servers()
                            .unwrap_or_else(default_tcp_stun_servers);
                        let interval =
                            clamp_keepalive_interval(flags.tcp_stun_keepalive_interval_secs);
                        run_tcp_stun_keepalive(
                            global_ctx.clone(),
                            local_url.clone(),
                            bind_addr,
                            servers,
                            interval,
                            round_cancel_rx.clone(),
                        )
                        .await;
                    } else {
                        tracing::warn!(
                            %local_url,
                            "skip tcp stun keepalive: listener does not have a valid fixed ipv4 socket address"
                        );
                    }
                } else if lease.is_some() {
                    while !*round_cancel_rx.borrow() {
                        if round_cancel_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            }

            global_ctx.remove_dynamic_mapped_listener(&local_url);
            if let Some(lease) = lease {
                lease.close().await;
            }
        })
    }

    #[tracing::instrument(skip(creator, shutdown_rx))]
    async fn run_listener(
        creator: Arc<ListenerCreator>,
        peer_manager: Weak<H>,
        global_ctx: ArcGlobalCtx,
        is_fixed_ipv4_tcp: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut err_count = 0;
        loop {
            if *shutdown_rx.borrow() {
                return;
            }

            let mut l = (creator)();
            let listen_res = {
                let _g = global_ctx.net_ns.guard();
                l.listen().await
            };
            match listen_res {
                Ok(_) => {
                    err_count = 0;
                    global_ctx.add_running_listener(l.local_url());
                    global_ctx.issue_event(GlobalCtxEvent::ListenerAdded(l.local_url()));
                }
                Err(e) => {
                    tracing::error!(?e, ?l, "listener listen error");
                    global_ctx.issue_event(GlobalCtxEvent::ListenerAddFailed(
                        l.local_url(),
                        format!("error: {:?}, retry listen later...", e),
                    ));
                    err_count += 1;
                    if err_count > 5 {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                    }
                    continue;
                }
            }

            let helper = if is_fixed_ipv4_tcp {
                let (round_cancel_tx, round_cancel_rx) = watch::channel(false);
                let handle = Self::spawn_fixed_tcp_nat_helper(
                    global_ctx.clone(),
                    l.local_url(),
                    round_cancel_rx,
                );
                Some((round_cancel_tx, handle))
            } else {
                None
            };

            let mut should_exit = false;
            loop {
                let accept_res = tokio::select! {
                    ret = l.accept() => Some(ret),
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            should_exit = true;
                            None
                        } else {
                            continue;
                        }
                    }
                };

                let Some(accept_res) = accept_res else {
                    break;
                };

                let ret = match accept_res {
                    Ok(ret) => ret,
                    Err(e) => {
                        global_ctx.issue_event(GlobalCtxEvent::ListenerAcceptFailed(
                            l.local_url(),
                            format!("error: {:?}, retry listen later...", e),
                        ));
                        tracing::error!(?e, ?l, "listener accept error");
                        break;
                    }
                };

                let tunnel_info = ret.info().unwrap();
                global_ctx.issue_event(GlobalCtxEvent::ConnectionAccepted(
                    tunnel_info
                        .local_addr
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                    tunnel_info
                        .remote_addr
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                ));
                tracing::info!(ret = ?ret, "conn accepted");
                let peer_manager = peer_manager.clone();
                let global_ctx = global_ctx.clone();
                tokio::spawn(async move {
                    let Some(peer_manager) = peer_manager.upgrade() else {
                        tracing::error!("peer manager is gone, cannot handle tunnel");
                        return;
                    };
                    let server_ret = peer_manager.handle_tunnel(ret).await;
                    if let Err(e) = &server_ret {
                        global_ctx.issue_event(GlobalCtxEvent::ConnectionError(
                            tunnel_info.local_addr.unwrap_or_default().to_string(),
                            tunnel_info.remote_addr.unwrap_or_default().to_string(),
                            e.to_string(),
                        ));
                        tracing::error!(error = ?e, "handle conn error");
                    }
                });
            }

            drop(l);
            if let Some((round_cancel_tx, handle)) = helper {
                let _ = round_cancel_tx.send(true);
                let _ = handle.await;
            }

            if should_exit {
                return;
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
        }
    }

    pub async fn run(&mut self) -> Result<(), Error> {
        for listener in &self.listeners {
            if listener.must_succ {
                // try listen once
                let mut l = (listener.creator_fn)();
                let _g = self.net_ns.guard();
                l.listen()
                    .await
                    .with_context(|| format!("failed to listen on {}", l.local_url()))?;
            }

            self.tasks.spawn(Self::run_listener(
                listener.creator_fn.clone(),
                self.peer_manager.clone(),
                self.global_ctx.clone(),
                listener.is_fixed_ipv4_tcp,
                self.shutdown_tx.subscribe(),
            ));
        }

        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
        self.tasks.abort_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI32, Ordering};

    use futures::{SinkExt, StreamExt};
    use tokio::time::timeout;

    use crate::{
        common::global_ctx::tests::get_mock_global_ctx,
        tunnel::{TunnelConnector, TunnelError, packet_def::ZCPacket, ring::RingTunnelConnector},
    };

    use super::*;

    #[derive(Debug)]
    struct MockListenerHandler {}

    #[async_trait]
    impl TunnelHandlerForListener for MockListenerHandler {
        async fn handle_tunnel(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
            let data = "abc";
            let (_recv, mut send) = tunnel.split();

            let zc_packet = ZCPacket::new_with_payload(data.as_bytes());
            send.send(zc_packet).await.unwrap();
            Err(Error::Unknown)
        }
    }

    #[tokio::test]
    async fn handle_error_in_accept() {
        let handler = Arc::new(MockListenerHandler {});
        let mut listener_mgr = ListenerManager::new(get_mock_global_ctx(), handler.clone());

        let ring_id = format!("ring://{}", uuid::Uuid::new_v4());

        let ring_id_clone = ring_id.clone();
        listener_mgr
            .add_listener(
                move || Box::new(RingTunnelListener::new(ring_id_clone.parse().unwrap())),
                true,
            )
            .await
            .unwrap();
        listener_mgr.run().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        let connect_once = |ring_id| async move {
            let tunnel = RingTunnelConnector::new(ring_id).connect().await.unwrap();
            let (mut recv, _send) = tunnel.split();
            assert_eq!(
                recv.next().await.unwrap().unwrap().payload(),
                "abc".as_bytes()
            );
            tunnel
        };

        timeout(std::time::Duration::from_secs(1), async move {
            connect_once(ring_id.parse().unwrap()).await;
            // handle tunnel fail should not impact the second connect
            connect_once(ring_id.parse().unwrap()).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retry_listen() {
        let counter = Arc::new(AtomicI32::new(0));
        let drop_counter = Arc::new(AtomicI32::new(0));
        struct MockListener {
            counter: Arc<AtomicI32>,
            drop_counter: Arc<AtomicI32>,
        }

        #[async_trait::async_trait]
        impl TunnelListener for MockListener {
            async fn listen(&mut self) -> Result<(), TunnelError> {
                self.counter.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                Err(TunnelError::BufferFull)
            }

            fn local_url(&self) -> url::Url {
                "mock://".parse().unwrap()
            }
        }

        impl Drop for MockListener {
            fn drop(&mut self) {
                self.drop_counter.fetch_add(1, Ordering::Relaxed);
            }
        }

        let handler = Arc::new(MockListenerHandler {});
        let mut listener_mgr = ListenerManager::new(get_mock_global_ctx(), handler.clone());
        let counter_clone = counter.clone();
        let drop_counter_clone = drop_counter.clone();
        listener_mgr
            .add_listener(
                move || {
                    Box::new(MockListener {
                        counter: counter_clone.clone(),
                        drop_counter: drop_counter_clone.clone(),
                    })
                },
                true,
            )
            .await
            .unwrap();
        listener_mgr.run().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_secs(3)).await;

        assert!(counter.load(Ordering::Relaxed) >= 2);
        assert!(drop_counter.load(Ordering::Relaxed) >= 1);
    }
}

//! Manual TLS accept loop: we need the client's peer certificates at
//! handshake time, injected into each request's extensions. axum-server can
//! do this via a custom Acceptor, but the explicit loop is shorter than the
//! plumbing and carries no extra dependency surface.

use crate::auth::{PeerAddr, PeerCerts};
use crate::state::AppState;
use anyhow::{Context, Result};
use hyper::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{debug, info, warn};

pub async fn run(state: AppState) -> Result<()> {
    let agent_cfg = crate::tls::agent_server_config(&state.config.ca_dir)?;
    let enroll_cfg = crate::tls::enroll_server_config(&state.config.ca_dir)?;

    let agent_listener = TcpListener::bind(state.config.listen_agent)
        .await
        .with_context(|| format!("binding {}", state.config.listen_agent))?;
    let enroll_listener = TcpListener::bind(state.config.listen_enroll)
        .await
        .with_context(|| format!("binding {}", state.config.listen_enroll))?;

    info!(addr = %state.config.listen_agent, "agent API (mTLS) listening");
    info!(addr = %state.config.listen_enroll, "enrollment API (server-TLS) listening — firewall this port outside provisioning windows");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let agent_fut = serve_listener(
        agent_listener,
        TlsAcceptor::from(agent_cfg),
        crate::api::agent_router(state.clone()),
        "agent",
        shutdown_rx.clone(),
    );
    let enroll_fut = serve_listener(
        enroll_listener,
        TlsAcceptor::from(enroll_cfg),
        crate::api::enroll_router(state.clone()),
        "enroll",
        shutdown_rx.clone(),
    );

    // Operator console: plain HTTP, loopback only, no TLS. It is the operator
    // surface — deliberately not behind mTLS; the loopback binding (plus the
    // mandatory API bearer token) is the boundary.
    let web_fut = serve_web(state.clone(), shutdown_rx);

    tokio::select! {
        r = agent_fut => r?,
        r = enroll_fut => r?,
        r = web_fut => r?,
        _ = crate::traffic::sample() => unreachable!(),
        _ = crate::monitoring::persist(&state.pool) => unreachable!(),
        _ = crate::resources::sample() => unreachable!(),
        _ = tokio::signal::ctrl_c() => {
            info!("shutdown requested");
            let _ = shutdown_tx.send(true);
        }
    }
    Ok(())
}

/// Bind and serve the operator console listener, if configured.
async fn serve_web(
    state: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let Some(addr) = state.config.listen_web else {
        // Not configured: wait on shutdown so the select! never fires early.
        let _ = shutdown.changed().await;
        return Ok(());
    };
    if !addr.ip().is_loopback() {
        return Err(anyhow::anyhow!(
            "listen_web must bind a loopback address (got {addr}); refusing to expose the operator console on the network"
        ));
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding operator console {addr}"))?;
    info!(addr = %addr, "operator console listening — loopback only");

    // /healthz and /metrics ride the same loopback listener but sit outside
    // `web_router`'s bearer check: a scraper should not need the operator
    // token, and the loopback binding is the boundary that protects them.
    let app = crate::api::web_router(state.clone()).merge(crate::health::router(state));

    axum::serve(crate::traffic::Console(listener), app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await
        .map_err(|e| anyhow::anyhow!("operator console: {e}"))?;
    Ok(())
}

async fn serve_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: axum::Router,
    name: &'static str,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    warn!(listener = name, error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = shutdown.changed() => return Ok(()),
        };

        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer, acceptor, router).await {
                debug!(listener = name, %peer, error = %e, "connection ended");
            }
        });
    }
}

async fn handle_conn(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    router: axum::Router,
) -> Result<()> {
    let attribution = crate::traffic::Attribution::default();
    let stream = crate::traffic::Metered(stream, &crate::traffic::FLEET, Some(attribution.clone()));
    let tls = acceptor.accept(stream).await.context("tls handshake")?;
    let peer_certs: Option<Vec<rustls::pki_types::CertificateDer<'static>>> =
        tls.get_ref().1.peer_certificates().map(|c| c.to_vec());

    let svc = tower::service_fn(move |mut req: Request<Incoming>| {
        if let Some(certs) = &peer_certs {
            req.extensions_mut().insert(PeerCerts(certs.clone()));
            req.extensions_mut().insert(attribution.clone());
        }
        req.extensions_mut().insert(PeerAddr(peer));
        let (parts, body) = req.into_parts();
        let req = Request::from_parts(parts, axum::body::Body::new(body));
        let mut router = router.clone();
        async move { router.call(req).await }
    });

    ConnBuilder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(svc))
        .await
        .map_err(|e| anyhow::anyhow!("serving connection: {e}"))?;
    Ok(())
}

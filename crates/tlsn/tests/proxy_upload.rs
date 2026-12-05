//! What a Proxy session's prover uploads to the verifier. Its fixed part is
//! Ferret's bootstrap, which SoftSpoken extends at 128/k bits per COT (KOS:
//! 128): 1.32 MB with KOS, 0.28 MB here.
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};
use tls_server_fixture::SERVER_DOMAIN;
use tlsn::{
    Session,
    config::{prover::ProverConfig, tls_commit::proxy::ProxyTlsConfig, verifier::VerifierConfig},
    connection::DnsName,
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::bind;
use tlsn_server_fixture_certs::CA_CERT_DER;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::compat::TokioAsyncReadCompatExt;

#[allow(dead_code)] // shared with test.rs; this file uses only the Proxy helpers
mod utils;
use utils::{finish_prover, run_prover_proxy, run_verifier};

struct Counted(DuplexStream, Arc<AtomicUsize>, Arc<AtomicUsize>);

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.0).poll_read(cx, buf);
        self.2
            .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        r
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.0).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.1.fetch_add(n, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_session_upload_stays_small() {
    let config = ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
        .build()
        .unwrap();
    let (up, down) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (prover_socket, verifier_socket) = tokio::io::duplex(2 << 23);
    let prover_socket = Counted(prover_socket, up.clone(), down.clone());
    let mut session_p = Session::new(prover_socket.compat());
    let mut session_v = Session::new(verifier_socket.compat());
    let prover = session_p
        .new_prover(ProverConfig::builder().build().unwrap())
        .unwrap();
    let verifier = session_v
        .new_verifier(
            VerifierConfig::builder()
                .root_store(RootCertStore {
                    roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
                })
                .build()
                .unwrap(),
        )
        .unwrap();
    let (p_driver, p_handle) = session_p.split();
    let (v_driver, v_handle) = session_v.split();
    tokio::spawn(p_driver);
    tokio::spawn(v_driver);
    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = tokio::spawn(bind(server_socket.compat()));
    let t = Instant::now();
    let prover_fut = async { finish_prover(run_prover_proxy(config, prover).await).await };
    let ((_t, _o), v_out) = tokio::join!(prover_fut, run_verifier(verifier, Some(client_socket)));
    p_handle.close();
    v_handle.close();
    let _ = server_task.await.unwrap();
    assert!(v_out.transcript.is_some());
    let (up, down) = (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed));
    println!(
        "Proxy prover upload {up} B, download {down} B, {:?}",
        t.elapsed()
    );
    assert!(up < 400_000, "prover uploaded {up} B");
}

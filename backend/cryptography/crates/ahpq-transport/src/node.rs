//! Driverul async al unui nod: leaga `Session` (sans-IO) de fluxul mTLS.
//!
//! Un singur task detine sesiunea; reader-ul si writer-ul au cate un
//! proprietar unic. Pregatirea INIT (KeyGen LWE) ruleaza intr-un worker care
//! nu detine stare de trafic si intoarce numai rezultatul pentru
//! `transaction_id`-ul sau; dupa `Closed`, rezultatul intarziat este ignorat.
//! Cererile aplicatiei stau intr-o coada bounded si nu primesc secvente
//! inainte de serializare.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ahpq::Role;
use ahpq::frame::Frame;
use ahpq::params::{FRAME_PREFIX_LEN, GCM_TAG_LEN, MAX_APP_PAYLOAD, MAX_PLAINTEXT, RECORD_HEADER_LEN};
use ahpq::protocol::{CloseReason, PreparedInit, Session, SessionConfig, SessionEvent};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::error::{Result, TransportError};
use crate::framing::{WriteQueue, read_frame};
use crate::limits::AcceptLimiter;
use crate::tls::{self, AuthorizedPeer, TlsInfo, TlsSettings};

/// Capacitatea cozii de cereri a aplicatiei (mesaje).
pub const APP_QUEUE: usize = 64;
/// Capacitatea cozii de evenimente catre aplicatie.
pub const EVENT_QUEUE: usize = 256;
/// Cel mai mare frame de record posibil.
const MAX_RECORD_FRAME: usize = FRAME_PREFIX_LEN + 1 + RECORD_HEADER_LEN + MAX_PLAINTEXT + GCM_TAG_LEN;
/// Loc pastrat in coada de scriere pentru controale si KEY_UPDATE.
const CONTROL_HEADROOM: usize = 128 * 1024;

enum Command {
    Close,
    Rekey,
}

enum Event {
    Frame(Option<Result<Option<Frame>>>),
    App(Option<Vec<u8>>),
    Cmd(Option<Command>),
    Job(Box<std::result::Result<ahpq::Result<PreparedInit>, tokio::task::JoinError>>),
    Timer,
}

/// Manerul aplicatiei catre un nod care ruleaza.
pub struct NodeHandle {
    app_tx: mpsc::Sender<Vec<u8>>,
    cmd_tx: mpsc::Sender<Command>,
    events: mpsc::Receiver<SessionEvent>,
    task: JoinHandle<CloseReason>,
    tls: TlsInfo,
}

impl NodeHandle {
    /// Informatii publice despre TLS si identitati.
    #[must_use]
    pub fn tls_info(&self) -> &TlsInfo {
        &self.tls
    }

    /// Trimite un mesaj (backpressure prin coada bounded).
    pub async fn send(&self, data: Vec<u8>) -> Result<()> {
        if data.len() > MAX_APP_PAYLOAD {
            return Err(TransportError::Protocol(ahpq::Error::PayloadTooLarge));
        }
        self.app_tx.send(data).await.map_err(|_| TransportError::Closed)
    }

    /// Urmatorul eveniment al sesiunii; `None` dupa oprirea nodului.
    pub async fn next_event(&mut self) -> Option<SessionEvent> {
        self.events.recv().await
    }

    /// Alice: cere un Full Hybrid Rekey.
    pub async fn request_rekey(&self) -> Result<()> {
        self.cmd_tx
            .send(Command::Rekey)
            .await
            .map_err(|_| TransportError::Closed)
    }

    /// Inchidere locala (CLOSE daca bariera permite) si asteptarea opririi.
    pub async fn close(mut self) -> CloseReason {
        let _ = self.cmd_tx.send(Command::Close).await;
        self.drain_until_stopped().await
    }

    /// Asteapta oprirea nodului, consumand evenimentele ramase.
    pub async fn wait(mut self) -> CloseReason {
        self.drain_until_stopped().await
    }

    async fn drain_until_stopped(&mut self) -> CloseReason {
        while self.events.recv().await.is_some() {}
        (&mut self.task)
            .await
            .unwrap_or(CloseReason::Error(ahpq::Error::Transport("node task panicked".into())))
    }
}

/// Porneste driverul peste un flux deja autentificat.
pub fn spawn<S>(stream: S, session: Session, tls: TlsInfo) -> NodeHandle
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app_tx, app_rx) = mpsc::channel(APP_QUEUE);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (ev_tx, events) = mpsc::channel(EVENT_QUEUE);
    let task = tokio::spawn(drive(stream, session, app_rx, cmd_rx, ev_tx));
    NodeHandle {
        app_tx,
        cmd_tx,
        events,
        task,
        tls,
    }
}

/// Alice: conectare mTLS, autorizarea lui Bob, contextul AHPQ si pornirea nodului.
pub async fn connect_alice(addr: SocketAddr, settings: &TlsSettings, config: SessionConfig) -> Result<NodeHandle> {
    connect_alice_from(addr, None, settings, config).await
}

/// Ca [`connect_alice`], cu adresa sursa locala aleasa explicit.
pub async fn connect_alice_from(
    addr: SocketAddr,
    source: Option<IpAddr>,
    settings: &TlsSettings,
    config: SessionConfig,
) -> Result<NodeHandle> {
    let stream = tls::connect_from(addr, source, settings).await?;
    let (ctx, mut info) = {
        let (_, conn) = stream.get_ref();
        tls::session_context(
            &**conn,
            Role::Alice,
            settings.credentials.leaf()?,
            &settings.authorized_peer,
        )?
    };
    info.peer_addr = Some(addr);
    let session = Session::with_os_rng(Role::Alice, ctx, config)?;
    Ok(spawn(stream, session, info))
}

/// Bob: accepta o conexiune, handshake mTLS, autorizarea lui Alice si pornirea nodului.
pub async fn accept_bob(listener: &TcpListener, settings: &TlsSettings, config: SessionConfig) -> Result<NodeHandle> {
    let (tcp, _) = listener.accept().await?;
    accept_bob_stream(tcp, settings, config).await
}

/// Bob: handshake mTLS pe o conexiune TCP deja acceptata, autorizarea lui
/// Alice prin pin si pornirea nodului.
pub async fn accept_bob_stream(tcp: TcpStream, settings: &TlsSettings, config: SessionConfig) -> Result<NodeHandle> {
    if !matches!(settings.authorized_peer, AuthorizedPeer::Pinned(_)) {
        return Err(TransportError::Config(
            "allowlist authorization requires accept_bob_authorized".into(),
        ));
    }
    accept_bob_authorized(tcp, settings, config, |_| std::future::ready(Ok(())))
        .await
        .map(|(node, ())| node)
}

/// Bob: handshake mTLS, apoi `authorize` asupra certificatului leaf al peer-ului
/// (de exemplu allowlist-ul din baza de date), si abia dupa acceptare
/// sesiunea AHPQ. Un refuz inchide conexiunea fara a porni AHPQ. Pentru
/// `AuthorizedPeer::Pinned`, pin-ul se verifica in plus.
pub async fn accept_bob_authorized<A, Fut, T>(
    tcp: TcpStream,
    settings: &TlsSettings,
    config: SessionConfig,
    authorize: A,
) -> Result<(NodeHandle, T)>
where
    A: FnOnce(CertificateDer<'static>) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let peer_addr = tcp.peer_addr().ok();
    let stream = tls::accept(tcp, settings).await?;
    let peer = tls::peer_leaf(&**stream.get_ref().1)?;
    let authorized = authorize(peer).await?;
    let (ctx, mut info) = {
        let (_, conn) = stream.get_ref();
        tls::session_context(
            &**conn,
            Role::Bob,
            settings.credentials.leaf()?,
            &settings.authorized_peer,
        )?
    };
    info.peer_addr = peer_addr;
    let session = Session::with_os_rng(Role::Bob, ctx, config)?;
    Ok((spawn(stream, session, info), authorized))
}

/// Bob: bucla de acceptare cu limitarea ratei conexiunilor si a
/// handshake-urilor concurente. `handler` primeste fiecare nod autentificat;
/// slotul se elibereaza cand handler-ul se termina. Conexiunile care esueaza
/// la mTLS sau la autorizare sunt inchise fara a porni AHPQ.
pub async fn serve_bob<F, Fut>(
    listener: TcpListener,
    settings: Arc<TlsSettings>,
    config: SessionConfig,
    limiter: Arc<AcceptLimiter>,
    handler: F,
) -> Result<()>
where
    F: Fn(NodeHandle) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if !matches!(settings.authorized_peer, AuthorizedPeer::Pinned(_)) {
        return Err(TransportError::Config(
            "allowlist authorization requires serve_bob_authorized".into(),
        ));
    }
    serve_bob_authorized(
        listener,
        settings,
        config,
        limiter,
        |_| std::future::ready(Ok(())),
        move |node, ()| handler(node),
    )
    .await
}

/// Ca [`serve_bob`], dar fiecare peer trece prin `authorize` inainte de AHPQ;
/// `handler` primeste nodul si rezultatul autorizarii.
pub async fn serve_bob_authorized<A, AFut, T, F, Fut>(
    listener: TcpListener,
    settings: Arc<TlsSettings>,
    config: SessionConfig,
    limiter: Arc<AcceptLimiter>,
    authorize: A,
    handler: F,
) -> Result<()>
where
    A: Fn(CertificateDer<'static>) -> AFut + Send + Sync + 'static,
    AFut: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
    F: Fn(NodeHandle, T) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let authorize = Arc::new(authorize);
    let handler = Arc::new(handler);
    loop {
        let permit = limiter.admit().await;
        let (tcp, _) = listener.accept().await?;
        let settings = Arc::clone(&settings);
        let authorize = Arc::clone(&authorize);
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let _slot = permit;
            if let Ok((node, auth)) = accept_bob_authorized(tcp, &settings, config, |c| authorize(c)).await {
                handler(node, auth).await;
            }
        });
    }
}

async fn drive<S>(
    stream: S,
    mut session: Session,
    mut app_rx: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<Command>,
    ev_tx: mpsc::Sender<SessionEvent>,
) -> CloseReason
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Result<Option<Frame>>>(4);
    let reader_tx = frame_tx.clone();
    let reader = tokio::spawn(async move {
        loop {
            let r = read_frame(&mut rd).await;
            let stop = !matches!(r, Ok(Some(_)));
            if reader_tx.send(r).await.is_err() || stop {
                break;
            }
        }
    });
    let (writer, writer_task) = WriteQueue::spawn(wr, frame_tx);
    let mut job: Option<JoinHandle<ahpq::Result<PreparedInit>>> = None;
    let mut held: Option<Vec<u8>> = None;
    let mut app_open = true;

    loop {
        while let Some(bytes) = session.poll_transmit() {
            if let Err(e) = writer.try_push(bytes) {
                session.abort(e.into());
                break;
            }
        }
        while let Some(ev) = session.poll_event() {
            let _ = ev_tx.send(ev).await;
        }
        if session.is_closed() {
            break;
        }
        if job.is_none() && session.wants_init() {
            match session.begin_init() {
                Ok(j) => job = Some(tokio::task::spawn_blocking(move || j.compute())),
                // O eroare fatala a inchis deja sesiunea; una nefatala aici este neasteptata.
                Err(e) if !e.is_fatal() => session.abort(e),
                Err(_) => {}
            }
            continue;
        }
        let can_send = session.can_send_application() && writer.available() >= MAX_RECORD_FRAME + CONTROL_HEADROOM;
        if can_send && let Some(data) = held.take() {
            match session.send_application(&data) {
                Err(ahpq::Error::NotReady) => held = Some(data),
                _ => continue,
            }
        }
        let deadline = session.next_deadline().map(tokio::time::Instant::from_std);
        let far = tokio::time::Instant::now() + Duration::from_secs(3600);
        let event = tokio::select! {
            f = frame_rx.recv() => Event::Frame(f),
            req = app_rx.recv(), if app_open && can_send && held.is_none() => Event::App(req),
            cmd = cmd_rx.recv() => Event::Cmd(cmd),
            r = async { job.as_mut().expect("guarded by precondition").await }, if job.is_some() => Event::Job(Box::new(r)),
            () = tokio::time::sleep_until(deadline.unwrap_or(far)), if deadline.is_some() => Event::Timer,
        };
        match event {
            Event::Frame(Some(Ok(Some(frame)))) => {
                let _ = session.handle_frame(&frame);
            }
            Event::Frame(Some(Ok(None))) => session.abort(ahpq::Error::Transport("peer closed the transport".into())),
            Event::Frame(Some(Err(e))) => session.abort(e.into()),
            Event::Frame(None) => session.abort(ahpq::Error::Transport("transport tasks stopped".into())),
            Event::App(Some(data)) => {
                if let Err(ahpq::Error::NotReady) = session.send_application(&data) {
                    held = Some(data);
                }
            }
            Event::App(None) => {
                app_open = false;
                let _ = session.close();
            }
            Event::Cmd(Some(Command::Close) | None) => {
                let _ = session.close();
            }
            Event::Cmd(Some(Command::Rekey)) => {
                let _ = session.request_rekey();
            }
            Event::Job(result) => {
                job = None;
                match *result {
                    Ok(Ok(prepared)) => {
                        let _ = session.finish_init(prepared);
                    }
                    Ok(Err(e)) => session.abort(e),
                    Err(_) => session.abort(ahpq::Error::Transport("INIT worker failed".into())),
                }
            }
            Event::Timer => {
                let _ = session.on_timer();
            }
        }
    }

    // Frame-urile deja serializate (de exemplu CLOSE) pleaca inaintea close_notify.
    while let Some(bytes) = session.poll_transmit() {
        let _ = writer.try_push(bytes);
    }
    while let Some(ev) = session.poll_event() {
        let _ = ev_tx.send(ev).await;
    }
    let reason = session.close_reason().cloned().unwrap_or(CloseReason::Local);
    drop(session);
    drop(writer);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    reader.abort();
    reason
}

use std::{
    collections::VecDeque,
    io,
    net::{SocketAddr, TcpListener, ToSocketAddrs},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};

const MAX_PACKET: usize = 1024 * 1024;
const MAX_QUEUED: usize = 256;

enum Outgoing {
    Packet(Value),
    HeapSnapshot(Arc<[u8]>),
}

pub(super) struct Peer {
    pub id: u64,
    outgoing: mpsc::Sender<Outgoing>,
    bulk_pending: AtomicBool,
    pub closed: AtomicBool,
    stop: Notify,
}

impl Peer {
    pub fn send(&self, packet: Value) {
        if self.outgoing.try_send(Outgoing::Packet(packet)).is_err() {
            self.close();
        }
    }

    pub fn send_heap_snapshot(&self, bytes: Arc<[u8]>) -> Result<(), &'static str> {
        if self.bulk_pending.swap(true, Ordering::AcqRel) {
            return Err("A heap snapshot transfer is already pending");
        }
        if self
            .outgoing
            .try_send(Outgoing::HeapSnapshot(bytes))
            .is_err()
        {
            self.bulk_pending.store(false, Ordering::Release);
            self.close();
            return Err("Inspector output queue is full");
        }
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.stop.notify_one();
    }
}

pub(super) enum Event {
    Packet(Arc<Peer>, Value),
    Closed(u64),
}

#[derive(Default)]
pub(super) struct Inbox {
    events: Mutex<VecDeque<Event>>,
    ready: Condvar,
    pub pending: AtomicBool,
    pub notify: Notify,
}

impl Inbox {
    fn push(&self, event: Event) -> bool {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if events.len() >= MAX_QUEUED {
            return false;
        }
        events.push_back(event);
        self.pending.store(true, Ordering::Release);
        self.ready.notify_one();
        self.notify.notify_one();
        true
    }

    pub fn pop(&self, wait: bool) -> Option<Event> {
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if wait && events.is_empty() {
            // Also observe host interruption while paused, without running Tokio or JS jobs.
            events = self
                .ready
                .wait_timeout(events, Duration::from_millis(100))
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
        let result = events.pop_front();
        self.pending.store(!events.is_empty(), Ordering::Release);
        result
    }
}

pub(super) struct Transport {
    pub address: SocketAddr,
    pub inbox: Arc<Inbox>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Transport {
    pub fn bind(host: &str, port: u16) -> io::Result<Self> {
        let addresses: Vec<_> = (host, port).to_socket_addrs()?.collect();
        let listener = TcpListener::bind(addresses.as_slice())?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let inbox = Arc::new(Inbox::default());
        let incoming = inbox.clone();
        let (shutdown, stop) = oneshot::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = thread::Builder::new().name("tuki-inspector".into()).spawn(move || {
            runtime.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    return;
                };
                tokio::pin!(stop);
                let mut next_id = 1;
                let slots = Arc::new(Semaphore::new(8));
                let mut connections = tokio::task::JoinSet::new();
                let mut peers = Vec::<std::sync::Weak<Peer>>::new();
                loop {
                    tokio::select! {
                        _ = &mut stop => {
                            for peer in peers.iter().filter_map(std::sync::Weak::upgrade) { peer.close(); }
                            let _ = tokio::time::timeout(Duration::from_millis(500),async {
                                while connections.join_next().await.is_some() {}
                            }).await;
                            break;
                        }
                        _ = connections.join_next(), if !connections.is_empty() => {},
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                            let (outgoing, receiver) = mpsc::channel(MAX_QUEUED);
                            let peer = Arc::new(Peer {
                                id: next_id,
                                outgoing,
                                bulk_pending: AtomicBool::new(false),
                                closed: AtomicBool::new(false),
                                stop: Notify::new(),
                            });
                            next_id += 1;
                            peers.retain(|peer|peer.strong_count() > 0);
                            peers.push(Arc::downgrade(&peer));
                            connections.spawn(connection(stream, peer, receiver, incoming.clone(), permit));
                        }
                    }
                }
            });
            // Dropping this private I/O runtime cancels every connection task.
        })?;
        Ok(Self {
            address,
            inbox,
            shutdown: Some(shutdown),
            thread: Some(thread),
        })
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn read_packet(reader: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<Value> {
    let mut length: usize = 0;
    let mut digits = 0;
    loop {
        let byte = reader.read_u8().await?;
        if byte == b':' && digits > 0 {
            break;
        }
        if !byte.is_ascii_digit() || digits >= 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid RDP packet length",
            ));
        }
        length = length * 10 + usize::from(byte - b'0');
        digits += 1;
        if length > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RDP packet exceeds 1 MiB",
            ));
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

async fn write_packet(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    packet: &Value,
) -> io::Result<()> {
    let body = serde_json::to_vec(packet)?;
    writer
        .write_all(format!("{}:", body.len()).as_bytes())
        .await?;
    writer.write_all(&body).await
}

async fn write_outgoing(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    packet: &Outgoing,
    peer: &Peer,
) -> io::Result<()> {
    match packet {
        Outgoing::Packet(packet) => write_packet(writer, packet).await,
        Outgoing::HeapSnapshot(bytes) => {
            let header = format!("bulk heapSnapshotFile heap-snapshot {}:", bytes.len());
            writer.write_all(header.as_bytes()).await?;
            let result = writer.write_all(bytes).await;
            peer.bulk_pending.store(false, Ordering::Release);
            result
        }
    }
}

async fn connection(
    stream: TcpStream,
    peer: Arc<Peer>,
    mut outgoing: mpsc::Receiver<Outgoing>,
    inbox: Arc<Inbox>,
    _permit: OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let hello =
        json!({"from":"root", "applicationType":"browser", "traits":{"sources":true,"bulk":true}});
    if write_packet(&mut writer, &hello).await.is_ok() {
        let read = async {
            while let Ok(packet) = read_packet(&mut reader).await {
                if !inbox.push(Event::Packet(peer.clone(), packet)) {
                    break;
                }
            }
        };
        let writing = AtomicBool::new(false);
        let write = async {
            while let Some(packet) = outgoing.recv().await {
                writing.store(true, Ordering::Relaxed);
                let result = write_outgoing(&mut writer, &packet, &peer).await;
                writing.store(false, Ordering::Relaxed);
                if result.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = peer.stop.notified() => {},
            _ = read => {},
            _ = write => {},
        }
        // Preserve queued replies on shutdown, unless cancellation interrupted a frame.
        // Appending another frame after a partial bulk write would corrupt the stream.
        while !writing.load(Ordering::Relaxed)
            && let Ok(packet) = outgoing.try_recv()
        {
            if write_outgoing(&mut writer, &packet, &peer).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    }
    peer.close();
    inbox.push(Event::Closed(peer.id));
}

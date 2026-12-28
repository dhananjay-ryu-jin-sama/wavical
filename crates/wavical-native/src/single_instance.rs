//! Single-instance application lock and command-line argument handoff.
//!
//! Uses cross-platform local IPC (`interprocess`) backed by Windows Named Pipes
//! or Unix domain sockets, with strict deadlines and nonblocking stream I/O so neither
//! primary nor secondary launches can ever hang indefinitely.
//!
//! Rules:
//! - Primary instance binds the socket/pipe with blocking `accept()` and nonblocking accepted
//!   streams (`ListenerNonblockingMode::Stream`), using zero CPU while idle.
//! - Secondary instance connects, writes its JSON-encoded arguments (capped at 1 MiB), and
//!   waits for a 1-byte listener ACK within a 3-second total deadline:
//!   - ACK received -> `SingleInstance::Secondary`
//!   - Pipe closed by primary without an ACK (older Wavical version) -> `SingleInstance::Secondary`
//!     with an informational log line
//!   - Deadline expired with no ACK -> `SingleInstance::Unresponsive`
//! - Listener reads each client with a 2-second total deadline while polling the stop flag,
//!   dropping stalled or malformed clients and continuing to accept subsequent launches.
//! - `stop()` only wakes a listener thread that is actually running (bounded to 500 ms);
//!   if no listener thread is running, it simply drops the listener without connecting.
//! - `stop_and_release()` shuts down and joins the listener thread within 3 seconds,
//!   releasing the pipe name immediately without leaving detached threads holding pipe handles.

use interprocess::ConnectWaitMode;
use interprocess::local_socket::traits::Listener as ListenerTrait;
use interprocess::local_socket::{
    GenericNamespaced, ListenerNonblockingMode, ListenerOptions, ToNsName,
};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum serialized byte size of forwarded CLI arguments (1 MiB).
pub const MAX_SINGLE_INSTANCE_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum connect/wake time when waking an active listener thread during `stop()`.
pub const STOP_WAKE_TIMEOUT: Duration = Duration::from_millis(500);
/// Total deadline for a secondary launch to connect, write its payload, and receive handoff ACK.
pub const SECONDARY_HANDOFF_TIMEOUT: Duration = Duration::from_secs(3);
/// Total deadline for the primary listener to read a single client's framed payload.
pub const LISTENER_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
/// Target upper bound for `stop_and_release()` to exit and release the pipe name.
pub const STOP_AND_RELEASE_TIMEOUT: Duration = Duration::from_secs(3);
/// Poll interval used for nonblocking stream read/write loops.
const NONBLOCKING_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Short sleep interval used while waiting for the listener thread to consume a stop wake stream.
const WAKE_CONSUME_POLL_INTERVAL: Duration = Duration::from_millis(2);
/// Single-byte acknowledgement sent by the listener after accepting and parsing a handoff frame.
/// Keeps the client handle open until the server has accepted and read the payload so Windows
/// `ConnectNamedPipe` never discards unread data with `ERROR_NO_DATA`.
const HANDOFF_ACK_BYTE: u8 = b'K';

/// Role determined for the current process upon single-instance evaluation.
pub enum SingleInstance {
    /// This process is the primary instance and owns the listening socket/pipe.
    Primary(SingleInstanceServer),
    /// Another instance is already running; command-line arguments have been forwarded.
    Secondary,
    /// Another instance owns the lock but did not respond before the handoff deadline expired.
    /// Callers must NOT start a second copy in this state.
    Unresponsive,
    /// Single-instance check failed with a non-timeout error or was disabled; proceed normally.
    Disabled,
}

/// Result of waiting for the primary listener's handoff acknowledgement after writing arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandoffAckOutcome {
    /// Primary accepted the payload and replied with `HANDOFF_ACK_BYTE`.
    Acked,
    /// Primary closed its pipe/socket end without sending an ACK (older Wavical version).
    ClosedWithoutAck,
    /// Total deadline expired while the primary never acknowledged or closed the connection.
    TimedOut,
}

/// RAII guard that clears `listener_running` when the listener thread exits.
struct RunningGuard(Arc<AtomicBool>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Listening server for the primary instance.
pub struct SingleInstanceServer {
    app_id: String,
    listener: Mutex<Option<interprocess::local_socket::Listener>>,
    listener_thread: Option<std::thread::JoinHandle<()>>,
    stopped: Arc<AtomicBool>,
    listener_running: Arc<AtomicBool>,
}

impl SingleInstanceServer {
    /// Spawn a background thread to receive arguments forwarded from second launches.
    pub fn spawn_listener<F>(&mut self, on_new_instance: F)
    where
        F: Fn(Vec<String>) + Send + 'static,
    {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let listener = {
            let Ok(mut guard) = self.listener.lock() else {
                return;
            };
            match guard.take() {
                Some(listener) => listener,
                None => return,
            }
        };

        let stopped = Arc::clone(&self.stopped);
        let listener_running = Arc::clone(&self.listener_running);
        listener_running.store(true, Ordering::SeqCst);

        let spawn_result = std::thread::Builder::new()
            .name("wavical-single-instance".to_string())
            .spawn(move || {
                let _running_guard = RunningGuard(listener_running);
                run_listener_loop(listener, &stopped, &on_new_instance);
            });

        match spawn_result {
            Ok(handle) => {
                self.listener_thread = Some(handle);
            }
            Err(err) => {
                self.listener_running.store(false, Ordering::SeqCst);
                tracing::error!("Failed to spawn single-instance listener thread: {err}");
            }
        }
    }

    /// Signal the listener to stop.
    ///
    /// - If no listener thread is running, drops the listener immediately without connecting.
    /// - If a listener thread is running, wakes its blocking `accept()` using a bounded
    ///   500 ms connect attempt, holding the wake stream open until the listener consumes it
    ///   or exits so Windows `ConnectNamedPipe` never discards it with `ERROR_NO_DATA`.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);

        // If `spawn_listener` was never called, drop the listener directly and never connect.
        if let Ok(mut guard) = self.listener.lock() {
            let _ = guard.take();
        }

        self.wake_running_listener_until(Instant::now() + STOP_WAKE_TIMEOUT);
    }

    /// Wake a running listener thread using bounded connect attempts until `deadline` or
    /// until `listener_running` becomes `false`.
    fn wake_running_listener_until(&self, deadline: Instant) {
        while self.listener_running.load(Ordering::SeqCst) && Instant::now() < deadline {
            match connect_with_deadline(&self.app_id, deadline) {
                Ok(mut stream) => {
                    wait_for_wake_consumed(&mut stream, &self.listener_running, deadline);
                    close_client_stream(stream);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Listener already dropped the pipe/socket name.
                    break;
                }
                Err(_) => {
                    sleep_until_poll_or_deadline(deadline);
                }
            }
        }
    }

    /// Stop the listener and wait for the listener thread to exit so the single-instance
    /// lock and underlying pipe/socket name are guaranteed released before spawning a restart.
    pub fn stop_and_release(&mut self) {
        let start = Instant::now();
        let release_deadline = start + STOP_AND_RELEASE_TIMEOUT;
        self.stop();
        // If heavy scheduling delayed the listener thread past the initial 500 ms wake window
        // before entering `accept()`, continue nudging it until it exits or the 3 s budget ends.
        if self.listener_running.load(Ordering::SeqCst) {
            self.wake_running_listener_until(release_deadline);
        }
        if let Some(handle) = self.listener_thread.take() {
            let _ = handle.join();
        }
        let elapsed = start.elapsed();
        if elapsed > STOP_AND_RELEASE_TIMEOUT {
            tracing::warn!(
                app_id = %self.app_id,
                elapsed_ms = elapsed.as_millis(),
                "Single-instance stop_and_release exceeded 3s target"
            );
        }
    }
}

impl Drop for SingleInstanceServer {
    fn drop(&mut self) {
        self.stop_and_release();
    }
}

/// Main accept/read loop executed on the single-instance listener thread.
///
/// `listener.accept()` is blocking (`ListenerNonblockingMode::Stream`), so the thread uses
/// zero CPU while idle and wakes immediately when a client connects or `stop()` sends a
/// bounded wake connection. Accepted client streams are nonblocking and bounded by a 2-second
/// per-client read deadline that polls `stopped`.
fn run_listener_loop<F>(
    listener: interprocess::local_socket::Listener,
    stopped: &AtomicBool,
    on_new_instance: &F,
) where
    F: Fn(Vec<String>),
{
    use interprocess::local_socket::traits::Stream as LocalStreamTrait;

    loop {
        if stopped.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok(mut stream) => {
                if stopped.load(Ordering::SeqCst) {
                    close_server_stream(stream);
                    break;
                }
                if let Err(err) = stream.set_nonblocking(true) {
                    tracing::warn!(
                        "Failed to set accepted single-instance stream nonblocking: {err}"
                    );
                    close_server_stream(stream);
                    continue;
                }
                let client_deadline = Instant::now() + LISTENER_CLIENT_TIMEOUT;
                if let Some(args) =
                    read_client_args_with_deadline(&mut stream, client_deadline, stopped)
                {
                    on_new_instance(args);
                    let _ = stream.write(&[HANDOFF_ACK_BYTE]);
                }
                close_server_stream(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(NONBLOCKING_POLL_INTERVAL);
            }
            Err(err) => {
                if !stopped.load(Ordering::SeqCst) {
                    tracing::warn!("Single-instance connection error: {err}");
                }
                break;
            }
        }
    }
    drop(listener);
}

/// Read a single length-prefixed JSON `Vec<String>` payload from an accepted nonblocking client
/// within `deadline`, aborting promptly if `stopped` becomes true.
fn read_client_args_with_deadline<R: Read>(
    stream: &mut R,
    deadline: Instant,
    stopped: &AtomicBool,
) -> Option<Vec<String>> {
    let mut len_buf = [0u8; 4];
    if let Err(err) = read_exact_with_deadline(stream, &mut len_buf, deadline, stopped) {
        if !stopped.load(Ordering::SeqCst) {
            tracing::warn!("Single-instance client header read failed: {err}");
        }
        return None;
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_SINGLE_INSTANCE_PAYLOAD_BYTES {
        tracing::warn!(
            payload_bytes = len,
            max_bytes = MAX_SINGLE_INSTANCE_PAYLOAD_BYTES,
            "Rejected oversized single-instance payload"
        );
        return None;
    }

    let mut buf = vec![0u8; len];
    if let Err(err) = read_exact_with_deadline(stream, &mut buf, deadline, stopped) {
        if !stopped.load(Ordering::SeqCst) {
            tracing::warn!("Single-instance client payload read failed: {err}");
        }
        return None;
    }

    match serde_json::from_slice::<Vec<String>>(&buf) {
        Ok(args) => Some(args),
        Err(err) => {
            tracing::warn!("Rejected invalid JSON in single-instance payload: {err}");
            None
        }
    }
}

/// Nonblocking exact read bounded by `deadline` and interruptible via `stopped`.
///
/// Handles partial reads, `WouldBlock`, `Interrupted`, and zero-byte (`Ok(0)`) reads
/// returned by Windows `PIPE_NOWAIT` (where `interprocess::downgrade_eof` maps `ERROR_NO_DATA`
/// to `Ok(0)`).
fn read_exact_with_deadline<R: Read>(
    reader: &mut R,
    mut buf: &mut [u8],
    deadline: Instant,
    stopped: &AtomicBool,
) -> io::Result<()> {
    while !buf.is_empty() {
        if stopped.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "single-instance listener stopped",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "single-instance client read deadline expired",
            ));
        }
        match reader.read(buf) {
            Ok(0) => {
                sleep_until_poll_or_deadline(deadline);
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                sleep_until_poll_or_deadline(deadline);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Nonblocking full write bounded by `deadline`.
///
/// Handles partial writes, `WouldBlock`, `Interrupted`, and zero-byte (`Ok(0)`) writes
/// returned when a Windows `PIPE_NOWAIT` pipe buffer is full.
fn write_all_with_deadline<W: Write>(
    writer: &mut W,
    mut buf: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "single-instance write deadline expired",
            ));
        }
        match writer.write(buf) {
            Ok(0) => {
                sleep_until_poll_or_deadline(deadline);
            }
            Ok(n) => {
                buf = &buf[n..];
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                sleep_until_poll_or_deadline(deadline);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn sleep_until_poll_or_deadline(deadline: Instant) {
    if let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        std::thread::sleep(remaining.min(NONBLOCKING_POLL_INTERVAL));
    }
}

/// Returns `true` if `err` indicates the remote end of the named pipe / socket has closed.
fn is_pipe_closed_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_BROKEN_PIPE (109), ERROR_NO_DATA (232, "The pipe is being closed"),
        // ERROR_PIPE_NOT_CONNECTED (233).
        matches!(err.raw_os_error(), Some(109 | 232 | 233))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Hold a `stop()` wake connection open until the listener accepts and drops it, exits,
/// or `deadline` expires.
///
/// Closing the wake connection before `ConnectNamedPipe` runs would cause Windows to return
/// `ERROR_NO_DATA`, which `interprocess::PipeListener::accept()` clears with `DisconnectNamedPipe`
/// and then re-blocks on. Holding the wake handle open until consumed eliminates that race.
fn wait_for_wake_consumed(
    stream: &mut ClientStream,
    listener_running: &AtomicBool,
    deadline: Instant,
) {
    while listener_running.load(Ordering::SeqCst) && Instant::now() < deadline {
        #[cfg(windows)]
        {
            if let Err(err) = stream.write(&[])
                && is_pipe_closed_error(&err)
            {
                break;
            }
        }
        if let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            std::thread::sleep(remaining.min(WAKE_CONSUME_POLL_INTERVAL));
        }
    }
}

/// Serialize forwarded arguments, capping the serialized JSON payload at 1 MiB
/// (`MAX_SINGLE_INSTANCE_PAYLOAD_BYTES`) so a secondary never exceeds the listener's limit.
pub fn serialize_capped_args(args: &[String]) -> Result<Vec<u8>, String> {
    let encoded = serde_json::to_vec(args)
        .map_err(|e| format!("Failed to serialize single-instance args: {e}"))?;
    if encoded.len() <= MAX_SINGLE_INSTANCE_PAYLOAD_BYTES {
        return Ok(encoded);
    }

    tracing::warn!(
        payload_bytes = encoded.len(),
        max_bytes = MAX_SINGLE_INSTANCE_PAYLOAD_BYTES,
        "Single-instance arguments payload exceeds 1 MiB limit; truncating forwarded arguments"
    );

    let mut capped: Vec<String> = Vec::new();
    for arg in args {
        capped.push(arg.clone());
        let candidate = serde_json::to_vec(&capped)
            .map_err(|e| format!("Failed to serialize truncated single-instance args: {e}"))?;
        if candidate.len() > MAX_SINGLE_INSTANCE_PAYLOAD_BYTES {
            capped.pop();
            break;
        }
    }

    serde_json::to_vec(&capped)
        .map_err(|e| format!("Failed to serialize capped single-instance args: {e}"))
}

/// Compute a secure socket name for the application ID.
pub fn get_socket_name(app_id: &str) -> Result<interprocess::local_socket::Name<'_>, String> {
    let name_str = format!("wavical-{}.sock", app_id);
    name_str
        .to_ns_name::<GenericNamespaced>()
        .map_err(|e| format!("Invalid socket name for appId '{app_id}': {e}"))
}

#[cfg(windows)]
fn windows_pipe_path(app_id: &str) -> Result<String, String> {
    if app_id.contains('\0') {
        return Err(format!(
            "Invalid socket name for appId '{app_id}': contains NUL byte"
        ));
    }
    Ok(format!(r"\\.\pipe\wavical-{app_id}.sock"))
}

#[cfg(windows)]
type ClientStream = interprocess::os::windows::named_pipe::DuplexPipeStream<
    interprocess::os::windows::named_pipe::pipe_mode::Bytes,
>;

#[cfg(not(windows))]
type ClientStream = interprocess::local_socket::Stream;

/// Connect to the single-instance pipe/socket without exceeding `deadline`, returning
/// a stream configured for nonblocking I/O.
///
/// On Windows, `local_socket::ConnectOptions::wait_mode(Timeout)` is ignored by `interprocess 2.4.6`
/// (it always calls `WaitNamedPipeW` with `FOREVER`), so we connect directly via
/// `DuplexPipeStream::connect_by_path_with_wait_mode(..., ConnectWaitMode::Timeout(remaining))`.
#[cfg(windows)]
fn connect_with_deadline(app_id: &str, deadline: Instant) -> io::Result<ClientStream> {
    use interprocess::os::windows::named_pipe::{DuplexPipeStream, pipe_mode};

    let pipe_path = windows_pipe_path(app_id)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "single-instance named pipe connect deadline expired",
            ));
        };

        match DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path_with_wait_mode(
            pipe_path.as_str(),
            ConnectWaitMode::Timeout(remaining),
        ) {
            Ok(stream) => {
                if let Err(err) = stream.set_nonblocking(true) {
                    stream.evade_limbo();
                    return Err(err);
                }
                return Ok(stream);
            }
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut || err.raw_os_error() == Some(121) =>
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, err));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Inside restricted Windows AppContainer sandboxes, `WaitNamedPipeW` can return
                // ERROR_FILE_NOT_FOUND even while `CreateFileW` reports ERROR_PIPE_BUSY. Probe
                // once with zero wait: if busy (`TimedOut`), retry until `deadline`; if truly
                // absent (`NotFound`), propagate immediately.
                match DuplexPipeStream::<pipe_mode::Bytes>::connect_by_path_with_wait_mode(
                    pipe_path.as_str(),
                    ConnectWaitMode::Timeout(Duration::ZERO),
                ) {
                    Ok(stream) => {
                        if let Err(nb_err) = stream.set_nonblocking(true) {
                            stream.evade_limbo();
                            return Err(nb_err);
                        }
                        return Ok(stream);
                    }
                    Err(probe_err) if probe_err.kind() == io::ErrorKind::TimedOut => {
                        sleep_until_poll_or_deadline(deadline);
                    }
                    Err(_) => return Err(err),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(windows))]
fn connect_with_deadline(app_id: &str, deadline: Instant) -> io::Result<ClientStream> {
    use interprocess::local_socket::ConnectOptions;

    let name =
        get_socket_name(app_id).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "single-instance socket connect deadline expired",
        ));
    };

    ConnectOptions::new()
        .name(name)
        .wait_mode(ConnectWaitMode::Timeout(remaining))
        .nonblocking_stream(true)
        .connect_sync()
}

/// Close a client stream without handing it to `interprocess`'s background `linger_pool`,
/// where blocking `FlushFileBuffers` can pin a handle open against a stalled server.
#[cfg(windows)]
fn close_client_stream(stream: ClientStream) {
    stream.evade_limbo();
}

#[cfg(not(windows))]
fn close_client_stream(stream: ClientStream) {
    drop(stream);
}

/// Close an accepted server stream without sending it to `interprocess`'s background `linger_pool`
/// (which could otherwise pin the server pipe handle open in `FlushFileBuffers` if a misbehaving
/// client never reads the ACK byte).
#[cfg(windows)]
fn close_server_stream(stream: interprocess::local_socket::Stream) {
    let interprocess::local_socket::Stream::NamedPipe(np) = stream;
    np.inner().assume_flushed();
}

#[cfg(not(windows))]
fn close_server_stream(stream: interprocess::local_socket::Stream) {
    drop(stream);
}

/// Wait up to `deadline` for the primary listener's 1-byte ACK, reliably distinguishing:
/// - `Acked`: primary received the payload and sent `HANDOFF_ACK_BYTE`.
/// - `ClosedWithoutAck`: primary closed the pipe without sending an ACK (older Wavical version).
/// - `TimedOut`: deadline expired while the pipe stayed open with no ACK (frozen primary).
///
/// On Windows, `interprocess::os::windows::downgrade_eof` converts both `ERROR_NO_DATA` (no data
/// yet on a `PIPE_NOWAIT` pipe) and `ERROR_BROKEN_PIPE` (peer closed) to `Ok(0)` on `read()`.
/// Calling `stream.write(&[])` invokes `WriteFileEx(..., 0)` without `downgrade_eof`: it returns
/// `Ok(0)` while the server handle is still open and `Err(BrokenPipe / ERROR_NO_DATA 232)` once
/// the server closes the pipe, cleanly separating the two states without any `unsafe` code.
#[cfg(windows)]
fn wait_for_handoff_ack(stream: &mut ClientStream, deadline: Instant) -> HandoffAckOutcome {
    let mut ack = [0u8; 1];
    while Instant::now() < deadline {
        match stream.read(&mut ack) {
            Ok(1..) => {
                if ack[0] == HANDOFF_ACK_BYTE {
                    return HandoffAckOutcome::Acked;
                }
                return HandoffAckOutcome::TimedOut;
            }
            Ok(0) => match stream.write(&[]) {
                Ok(_) => {
                    sleep_until_poll_or_deadline(deadline);
                }
                Err(err) if is_pipe_closed_error(&err) => {
                    // Guard against the server writing ACK and closing between our `read()`
                    // and `write(&[])` calls.
                    if matches!(stream.read(&mut ack), Ok(1..) if ack[0] == HANDOFF_ACK_BYTE) {
                        return HandoffAckOutcome::Acked;
                    }
                    return HandoffAckOutcome::ClosedWithoutAck;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted =>
                {
                    sleep_until_poll_or_deadline(deadline);
                }
                Err(_) => return HandoffAckOutcome::TimedOut,
            },
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                sleep_until_poll_or_deadline(deadline);
            }
            Err(err) if is_pipe_closed_error(&err) => {
                return HandoffAckOutcome::ClosedWithoutAck;
            }
            Err(_) => return HandoffAckOutcome::TimedOut,
        }
    }
    HandoffAckOutcome::TimedOut
}

#[cfg(not(windows))]
fn wait_for_handoff_ack(stream: &mut ClientStream, deadline: Instant) -> HandoffAckOutcome {
    let mut ack = [0u8; 1];
    while Instant::now() < deadline {
        match stream.read(&mut ack) {
            Ok(1..) => {
                if ack[0] == HANDOFF_ACK_BYTE {
                    return HandoffAckOutcome::Acked;
                }
                return HandoffAckOutcome::TimedOut;
            }
            Ok(0) => return HandoffAckOutcome::ClosedWithoutAck,
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted =>
            {
                sleep_until_poll_or_deadline(deadline);
            }
            Err(err) if is_pipe_closed_error(&err) => {
                return HandoffAckOutcome::ClosedWithoutAck;
            }
            Err(_) => return HandoffAckOutcome::TimedOut,
        }
    }
    HandoffAckOutcome::TimedOut
}

/// Check single-instance lock for the given `app_id` and forwarded CLI `args`.
///
/// - If binding the local socket/pipe succeeds: returns `SingleInstance::Primary`.
/// - If another instance owns the lock: connects, sends `args` (capped at 1 MiB), and waits
///   for an ACK within a 3-second total deadline:
///   - ACK received -> `SingleInstance::Secondary`
///   - Primary closed the pipe without an ACK -> logs and returns `SingleInstance::Secondary`
///   - Deadline expired with no ACK -> `SingleInstance::Unresponsive`
/// - If the check encounters an unexpected non-timeout OS error: logs a warning and returns
///   `SingleInstance::Disabled`.
pub fn check_single_instance(app_id: &str, args: &[String]) -> Result<SingleInstance, String> {
    let name = match get_socket_name(app_id) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("Failed to generate socket name: {e}; starting normally");
            return Ok(SingleInstance::Disabled);
        }
    };

    let opts = ListenerOptions::new()
        .name(name)
        .nonblocking(ListenerNonblockingMode::Stream);
    match opts.create_sync() {
        Ok(listener) => Ok(SingleInstance::Primary(SingleInstanceServer {
            app_id: app_id.to_string(),
            listener: Mutex::new(Some(listener)),
            listener_thread: None,
            stopped: Arc::new(AtomicBool::new(false)),
            listener_running: Arc::new(AtomicBool::new(false)),
        })),
        Err(err) => {
            if err.kind() == io::ErrorKind::AddrInUse
                || err.kind() == io::ErrorKind::AlreadyExists
                || err.kind() == io::ErrorKind::PermissionDenied
            {
                let deadline = Instant::now() + SECONDARY_HANDOFF_TIMEOUT;
                let payload = match serialize_capped_args(args) {
                    Ok(bytes) => bytes,
                    Err(ser_err) => {
                        tracing::warn!("{ser_err}; starting normally");
                        return Ok(SingleInstance::Disabled);
                    }
                };
                let Ok(len_u32) = u32::try_from(payload.len()) else {
                    tracing::warn!("Single-instance payload length overflow; starting normally");
                    return Ok(SingleInstance::Disabled);
                };
                let mut frame = Vec::with_capacity(4 + payload.len());
                frame.extend_from_slice(&len_u32.to_le_bytes());
                frame.extend_from_slice(&payload);

                match connect_with_deadline(app_id, deadline) {
                    Ok(mut stream) => {
                        let write_res = write_all_with_deadline(&mut stream, &frame, deadline);
                        let ack_outcome = match &write_res {
                            Ok(()) => Some(wait_for_handoff_ack(&mut stream, deadline)),
                            Err(_) => None,
                        };
                        close_client_stream(stream);
                        match (write_res, ack_outcome) {
                            (Ok(()), Some(HandoffAckOutcome::Acked)) => {
                                Ok(SingleInstance::Secondary)
                            }
                            (Ok(()), Some(HandoffAckOutcome::ClosedWithoutAck)) => {
                                tracing::info!(
                                    app_id = %app_id,
                                    "Primary instance closed single-instance pipe without ACK (older Wavical version); treating handoff as Secondary"
                                );
                                Ok(SingleInstance::Secondary)
                            }
                            (Ok(()), Some(HandoffAckOutcome::TimedOut) | None) => {
                                tracing::warn!(
                                    app_id = %app_id,
                                    "Timed out waiting for handoff ACK from primary instance"
                                );
                                Ok(SingleInstance::Unresponsive)
                            }
                            (Err(write_err), _) if write_err.kind() == io::ErrorKind::TimedOut => {
                                tracing::warn!(
                                    app_id = %app_id,
                                    "Timed out writing args to existing instance ({write_err})"
                                );
                                Ok(SingleInstance::Unresponsive)
                            }
                            (Err(write_err), _) => {
                                tracing::warn!(
                                    app_id = %app_id,
                                    "Failed to write args to existing instance ({write_err}); starting normally"
                                );
                                Ok(SingleInstance::Disabled)
                            }
                        }
                    }
                    Err(connect_err) if connect_err.kind() == io::ErrorKind::TimedOut => {
                        tracing::warn!(
                            app_id = %app_id,
                            "Timed out connecting to existing instance ({connect_err})"
                        );
                        Ok(SingleInstance::Unresponsive)
                    }
                    Err(connect_err) => {
                        tracing::warn!(
                            app_id = %app_id,
                            "Existing socket found but failed to connect ({connect_err}); starting normally"
                        );
                        Ok(SingleInstance::Disabled)
                    }
                }
            } else {
                tracing::warn!("Single-instance lock check failed ({err}); starting normally");
                Ok(SingleInstance::Disabled)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn unique_test_id(label: &str) -> String {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        format!("test-si-{label}-{}-{n}", std::process::id())
    }

    /// Run a test closure with an independent watchdog thread so any deadlock fails fast
    /// instead of hanging the test runner indefinitely.
    fn run_with_watchdog<F>(name: &str, limit: Duration, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let (done_tx, done_rx) = mpsc::channel::<std::thread::Result<()>>();
        let handle = std::thread::Builder::new()
            .name(format!("watchdog-worker-{name}"))
            .spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
                let _ = done_tx.send(res);
            })
            .expect("spawn watchdog worker thread");

        match done_rx.recv_timeout(limit) {
            Ok(Ok(())) => {
                let _ = handle.join();
            }
            Ok(Err(payload)) => {
                let _ = handle.join();
                std::panic::resume_unwind(payload);
            }
            Err(_) => {
                panic!("WATCHDOG TIMEOUT: '{name}' exceeded {:?}", limit);
            }
        }
    }

    #[test]
    fn test_single_instance_handoff() {
        run_with_watchdog("normal_handoff", Duration::from_secs(8), || {
            let unique_app_id = unique_test_id("handoff");
            let initial_args = vec!["--first".to_string()];

            let primary = check_single_instance(&unique_app_id, &initial_args)
                .expect("first instance check should succeed");

            let SingleInstance::Primary(mut server) = primary else {
                panic!("First instance must be Primary");
            };

            let (tx, rx) = mpsc::channel();
            server.spawn_listener(move |args| {
                let _ = tx.send(args);
            });

            let secondary_args = vec!["--open".to_string(), "file.txt".to_string()];
            let start = Instant::now();
            let secondary = check_single_instance(&unique_app_id, &secondary_args)
                .expect("second instance check should succeed");

            assert!(
                matches!(secondary, SingleInstance::Secondary),
                "Second instance must be Secondary"
            );
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "Normal handoff with ACK should complete promptly (took {:?})",
                start.elapsed()
            );

            let received = rx
                .recv_timeout(Duration::from_secs(3))
                .expect("primary should receive arguments within timeout");
            assert_eq!(received, secondary_args);

            server.stop_and_release();
        });
    }

    #[test]
    fn test_primary_without_listener_first_secondary_returns_unresponsive_and_stop_returns() {
        run_with_watchdog("primary_no_listener", Duration::from_secs(10), || {
            let unique_app_id = unique_test_id("no-listener");

            let primary = check_single_instance(&unique_app_id, &["--primary".to_string()])
                .expect("primary check should succeed");
            let SingleInstance::Primary(server) = primary else {
                panic!("First instance must be Primary");
            };

            // Primary never calls spawn_listener(); the FIRST secondary must report Unresponsive
            // within the 3-second deadline rather than falsely succeeding as Secondary.
            let sec_start = Instant::now();
            let secondary = check_single_instance(&unique_app_id, &["--second".to_string()])
                .expect("secondary check should succeed");
            let sec_elapsed = sec_start.elapsed();
            assert!(
                matches!(secondary, SingleInstance::Unresponsive),
                "first secondary against primary with no listener must return Unresponsive"
            );
            assert!(
                sec_elapsed >= Duration::from_millis(2500)
                    && sec_elapsed <= SECONDARY_HANDOFF_TIMEOUT + Duration::from_secs(2),
                "secondary must wait up to the ~3s deadline (took {:?})",
                sec_elapsed
            );

            let stop_start = Instant::now();
            server.stop();
            assert!(
                stop_start.elapsed() < Duration::from_millis(500),
                "stop() without a listener thread must return immediately (took {:?})",
                stop_start.elapsed()
            );

            let drop_start = Instant::now();
            drop(server);
            assert!(
                drop_start.elapsed() < Duration::from_millis(500),
                "drop() without a listener thread must return immediately (took {:?})",
                drop_start.elapsed()
            );
        });
    }

    #[test]
    fn test_multiple_secondaries_against_non_accepting_primary_return_within_deadline() {
        run_with_watchdog("multi_secondary_busy", Duration::from_secs(15), || {
            let unique_app_id = unique_test_id("multi-busy");

            let primary = check_single_instance(&unique_app_id, &["--primary".to_string()])
                .expect("primary check should succeed");
            let SingleInstance::Primary(server) = primary else {
                panic!("First instance must be Primary");
            };

            // Spawn four concurrent secondaries against a primary that never accepts.
            // Every single one (including the first) must report Unresponsive within the deadline.
            let mut handles = Vec::new();
            for i in 0..4 {
                let app_id = unique_app_id.clone();
                handles.push(std::thread::spawn(move || {
                    let t0 = Instant::now();
                    let res = check_single_instance(&app_id, &[format!("--sec-{i}")])
                        .expect("secondary check should return Ok");
                    (res, t0.elapsed())
                }));
            }

            for handle in handles {
                let (res, elapsed) = handle.join().expect("secondary thread panicked");
                assert!(
                    matches!(res, SingleInstance::Unresponsive),
                    "every secondary against non-accepting primary must report Unresponsive"
                );
                assert!(
                    elapsed >= Duration::from_millis(2500)
                        && elapsed <= SECONDARY_HANDOFF_TIMEOUT + Duration::from_secs(2),
                    "secondary must respect ~3s deadline (took {:?})",
                    elapsed
                );
            }

            let stop_start = Instant::now();
            server.stop();
            drop(server);
            assert!(
                stop_start.elapsed() < Duration::from_secs(1),
                "stopping non-accepting primary must not block (took {:?})",
                stop_start.elapsed()
            );
        });
    }

    #[test]
    fn test_older_primary_closing_without_ack_returns_secondary() {
        run_with_watchdog("older_primary_no_ack", Duration::from_secs(8), || {
            let unique_app_id = unique_test_id("older-no-ack");
            let name = get_socket_name(&unique_app_id).expect("socket name");
            let listener = ListenerOptions::new()
                .name(name)
                .nonblocking(ListenerNonblockingMode::Stream)
                .create_sync()
                .expect("bind legacy primary");

            let (args_tx, args_rx) = mpsc::channel();
            let srv_handle = std::thread::spawn(move || {
                let mut stream = listener.accept().expect("accept client");
                let stopped = AtomicBool::new(false);
                let args = read_client_args_with_deadline(
                    &mut stream,
                    Instant::now() + Duration::from_secs(2),
                    &stopped,
                )
                .expect("legacy primary should read args");
                let _ = args_tx.send(args);
                // Older Wavical version closes the pipe immediately without sending an ACK byte.
                close_server_stream(stream);
                drop(listener);
            });

            let expected_args = vec!["--legacy".to_string(), "doc.md".to_string()];
            let start = Instant::now();
            let res = check_single_instance(&unique_app_id, &expected_args)
                .expect("secondary check against legacy primary");
            let elapsed = start.elapsed();

            assert!(
                matches!(res, SingleInstance::Secondary),
                "secondary must treat pipe closed without ACK as Secondary for backward compatibility"
            );
            assert!(
                elapsed < Duration::from_secs(1),
                "closed-without-ACK detection must return promptly without waiting for 3s deadline (took {:?})",
                elapsed
            );
            assert_eq!(
                args_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("args received"),
                expected_args
            );
            let _ = srv_handle.join();
        });
    }

    #[test]
    fn test_frozen_primary_holding_pipe_open_without_ack_returns_unresponsive() {
        run_with_watchdog("frozen_primary_open_pipe", Duration::from_secs(10), || {
            let unique_app_id = unique_test_id("frozen-open");
            let name = get_socket_name(&unique_app_id).expect("socket name");
            let listener = ListenerOptions::new()
                .name(name)
                .nonblocking(ListenerNonblockingMode::Stream)
                .create_sync()
                .expect("bind frozen primary");

            let (release_tx, release_rx) = mpsc::channel::<()>();
            let srv_handle = std::thread::spawn(move || {
                let stream = listener.accept().expect("accept client");
                // Simulate a frozen primary that accepted the pipe but never sends ACK or closes.
                let _ = release_rx.recv_timeout(Duration::from_secs(6));
                close_server_stream(stream);
                drop(listener);
            });

            let start = Instant::now();
            let res = check_single_instance(&unique_app_id, &["--frozen-check".to_string()])
                .expect("secondary check against frozen primary");
            let elapsed = start.elapsed();

            assert!(
                matches!(res, SingleInstance::Unresponsive),
                "secondary against frozen primary holding pipe open must report Unresponsive"
            );
            assert!(
                elapsed >= Duration::from_millis(2500)
                    && elapsed <= SECONDARY_HANDOFF_TIMEOUT + Duration::from_secs(2),
                "frozen primary check must expire at ~3s deadline (took {:?})",
                elapsed
            );

            let _ = release_tx.send(());
            let _ = srv_handle.join();
        });
    }

    #[test]
    fn test_stalled_and_partial_clients_do_not_block_next_client() {
        run_with_watchdog(
            "stalled_and_partial_clients",
            Duration::from_secs(15),
            || {
                let unique_app_id = unique_test_id("stalled-clients");

                let primary = check_single_instance(&unique_app_id, &["--primary".to_string()])
                    .expect("primary check");
                let SingleInstance::Primary(mut server) = primary else {
                    panic!("Expected Primary");
                };

                let (tx, rx) = mpsc::channel();
                server.spawn_listener(move |args| {
                    let _ = tx.send(args);
                });

                // 1. Client connects and sends nothing at all.
                let silent_client =
                    connect_with_deadline(&unique_app_id, Instant::now() + Duration::from_secs(2))
                        .expect("silent client should connect");

                // Give listener time to accept the silent client and enter its 2s read loop.
                std::thread::sleep(Duration::from_millis(100));

                // Next normal client must still be served after the 2s client deadline expires.
                let after_silent_args = vec!["--after-silent".to_string(), "ok".to_string()];
                let sec1 = check_single_instance(&unique_app_id, &after_silent_args)
                    .expect("secondary after silent client");
                assert!(
                    matches!(sec1, SingleInstance::Secondary),
                    "secondary after silent client must succeed"
                );
                let received1 = rx
                    .recv_timeout(Duration::from_secs(4))
                    .expect("listener must drop silent client and serve next client");
                assert_eq!(received1, after_silent_args);
                close_client_stream(silent_client);

                // 2. Client connects and sends only half a message (length=64, body=6 bytes).
                let mut partial_client =
                    connect_with_deadline(&unique_app_id, Instant::now() + Duration::from_secs(2))
                        .expect("partial client should connect");
                let mut partial_bytes = Vec::new();
                partial_bytes.extend_from_slice(&64u32.to_le_bytes());
                partial_bytes.extend_from_slice(b"[\"half");
                write_all_with_deadline(
                    &mut partial_client,
                    &partial_bytes,
                    Instant::now() + Duration::from_secs(1),
                )
                .expect("partial write should succeed");

                std::thread::sleep(Duration::from_millis(100));

                let after_partial_args = vec!["--after-partial".to_string(), "ok".to_string()];
                let sec2 = check_single_instance(&unique_app_id, &after_partial_args)
                    .expect("secondary after partial client");
                assert!(
                    matches!(sec2, SingleInstance::Secondary),
                    "secondary after partial client must succeed"
                );
                let received2 = rx
                    .recv_timeout(Duration::from_secs(4))
                    .expect("listener must drop partial client and serve next client");
                assert_eq!(received2, after_partial_args);
                close_client_stream(partial_client);

                server.stop_and_release();
            },
        );
    }

    #[test]
    fn test_stop_and_release_with_stalled_client_releases_pipe_immediately() {
        run_with_watchdog("stop_and_release_stalled", Duration::from_secs(10), || {
            let unique_app_id = unique_test_id("stop-stalled");

            let primary = check_single_instance(&unique_app_id, &["--primary".to_string()])
                .expect("primary check");
            let SingleInstance::Primary(mut server) = primary else {
                panic!("Expected Primary");
            };

            server.spawn_listener(|_args| {});

            // Connect a stalled client (accepted by listener) AND a queued client sitting on
            // the next waiting pipe instance.
            let stalled_client =
                connect_with_deadline(&unique_app_id, Instant::now() + Duration::from_secs(2))
                    .expect("stalled client should connect");

            // Give listener time to accept the stalled client and create the next waiting instance.
            std::thread::sleep(Duration::from_millis(100));

            let queued_client =
                connect_with_deadline(&unique_app_id, Instant::now() + Duration::from_secs(2))
                    .expect("queued client should connect");

            let release_start = Instant::now();
            server.stop_and_release();
            let release_elapsed = release_start.elapsed();
            assert!(
                release_elapsed < STOP_AND_RELEASE_TIMEOUT,
                "stop_and_release() with stalled + queued clients must return within 3s (took {:?})",
                release_elapsed
            );

            // The same app_id must immediately be able to become Primary again, even before
            // the stalled and queued clients close their handles.
            let restarted = check_single_instance(&unique_app_id, &["--restarted".to_string()])
                .expect("restarted primary check");
            let SingleInstance::Primary(mut restarted_server) = restarted else {
                close_client_stream(stalled_client);
                close_client_stream(queued_client);
                panic!("Same app_id must become Primary immediately after stop_and_release()");
            };
            close_client_stream(stalled_client);
            close_client_stream(queued_client);

            let (tx, rx) = mpsc::channel();
            restarted_server.spawn_listener(move |args| {
                let _ = tx.send(args);
            });
            let handoff_args = vec!["--post-restart".to_string()];
            let sec = check_single_instance(&unique_app_id, &handoff_args)
                .expect("post-restart secondary check");
            assert!(matches!(sec, SingleInstance::Secondary));
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(3))
                    .expect("restarted primary must receive args"),
                handoff_args
            );
            restarted_server.stop_and_release();
        });
    }

    #[test]
    fn test_stop_and_release_idle_listener_50_times() {
        run_with_watchdog("idle_stop_and_release_50x", Duration::from_secs(20), || {
            let unique_app_id = unique_test_id("idle-50x");

            for iter in 0..50 {
                let primary = check_single_instance(&unique_app_id, &["--primary".to_string()])
                    .expect("primary check should succeed on every iteration");
                let SingleInstance::Primary(mut server) = primary else {
                    panic!(
                        "Iteration {iter}: same app_id must become Primary immediately after previous stop_and_release()"
                    );
                };

                server.spawn_listener(|_args| {});

                // Alternate between immediate stop (stresses startup/accept race) and
                // brief idle wait (stresses waking a thread already blocked in ConnectNamedPipe).
                if iter % 2 == 1 {
                    std::thread::sleep(Duration::from_millis(5));
                }

                let t0 = Instant::now();
                server.stop_and_release();
                let elapsed = t0.elapsed();
                assert!(
                    elapsed < STOP_AND_RELEASE_TIMEOUT,
                    "Iteration {iter}: stop_and_release() on idle listener exceeded 3s (took {:?})",
                    elapsed
                );
            }
        });
    }

    #[test]
    fn test_secondary_payload_capped_at_one_mib() {
        run_with_watchdog("payload_cap_1mib", Duration::from_secs(8), || {
            // Single oversized argument > 1 MiB -> truncated to empty JSON array "[]".
            let huge = vec!["x".repeat(MAX_SINGLE_INSTANCE_PAYLOAD_BYTES + 1024)];
            let capped = serialize_capped_args(&huge).expect("cap single huge arg");
            assert!(capped.len() <= MAX_SINGLE_INSTANCE_PAYLOAD_BYTES);
            let parsed: Vec<String> = serde_json::from_slice(&capped).expect("valid JSON");
            assert!(parsed.is_empty());

            // Many 64 KiB args exceeding 1 MiB -> preserves leading args that fit within 1 MiB.
            let many: Vec<String> = (0..24)
                .map(|i| format!("{i:02}-{}", "a".repeat(64 * 1024)))
                .collect();
            let capped_many = serialize_capped_args(&many).expect("cap many args");
            assert!(capped_many.len() <= MAX_SINGLE_INSTANCE_PAYLOAD_BYTES);
            let parsed_many: Vec<String> =
                serde_json::from_slice(&capped_many).expect("valid JSON");
            assert!(!parsed_many.is_empty());
            assert!(parsed_many.len() < many.len());
            assert_eq!(parsed_many[0], many[0]);
        });
    }
}

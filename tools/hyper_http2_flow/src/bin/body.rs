//! Hyper HTTP/2 h2c fixed-body benchmark peer.
//!
//! Mirrors `examples/benchmarks/bench_http2_body.zig`: one persistent
//! connection, a dedicated server thread/runtime, and the same warmup and
//! measured exchange count. Both sides collect the full request body and
//! return a body of the same size.

use std::convert::Infallible;
use std::env;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client_http2;
use hyper::server::conn::http2 as server_http2;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use tokio::net::{TcpListener, TcpStream};

#[path = "../tokiort.rs"]
mod tokiort;
use tokiort::{TokioExecutor, TokioIo};

const DEFAULT_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_WARMUP: usize = 20;
const DEFAULT_ITERATIONS: usize = 100;
const FLOW_WINDOW: u32 = 65_535;

#[derive(Clone, Copy)]
struct Options {
    body_bytes: usize,
    warmup: usize,
    iterations: usize,
}

fn main() {
    let options = parse_options();
    assert!(options.body_bytes > 0);
    assert!(options.iterations > 0);

    let payload = Bytes::from(vec![b'x'; options.body_bytes]);
    let (address_tx, address_rx) = mpsc::channel();
    let server_payload = payload.clone();
    let server = thread::spawn(move || {
        let received = Arc::new(AtomicUsize::new(0));
        let service_received = received.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build server runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            address_tx
                .send(listener.local_addr().unwrap())
                .expect("send address");
            let (stream, _) = listener.accept().await.expect("accept");
            stream.set_nodelay(true).expect("server TCP_NODELAY");
            let mut builder = server_http2::Builder::new(TokioExecutor);
            builder
                .initial_stream_window_size(FLOW_WINDOW)
                .initial_connection_window_size(FLOW_WINDOW);
            let service = service_fn(move |request: Request<Incoming>| {
                let response_payload = server_payload.clone();
                let received = service_received.clone();
                async move {
                    assert_eq!(request.method(), Method::POST);
                    assert_eq!(request.version(), hyper::Version::HTTP_2);
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .expect("request body")
                        .to_bytes();
                    assert_eq!(body.len(), response_payload.len());
                    assert!(body.iter().all(|byte| *byte == b'x'));
                    received.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, Infallible>(Response::new(Full::new(response_payload)))
                }
            });
            let result = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
            if let Err(error) = result {
                if !error.is_incomplete_message() {
                    panic!("serve body benchmark: {error}");
                }
            }
        });
        received.load(Ordering::Relaxed)
    });

    let address = address_rx.recv().expect("server address");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build client runtime");
    let (mut sender, connection) = runtime.block_on(async {
        let stream = TcpStream::connect(address).await.expect("connect");
        stream.set_nodelay(true).expect("client TCP_NODELAY");
        let mut builder = client_http2::Builder::new(TokioExecutor);
        builder
            .initial_stream_window_size(FLOW_WINDOW)
            .initial_connection_window_size(FLOW_WINDOW);
        builder
            .handshake(TokioIo::new(stream))
            .await
            .expect("HTTP/2 handshake")
    });
    runtime.spawn(async move {
        // The peer may observe an incomplete message when the measured loop
        // drops the sender; the request/response counts above are the
        // authoritative completion check.
        let _ = connection.await;
    });

    for _ in 0..options.warmup {
        runtime.block_on(exchange(&mut sender, payload.clone()));
    }
    let started = Instant::now();
    for _ in 0..options.iterations {
        runtime.block_on(exchange(&mut sender, payload.clone()));
    }
    let elapsed = started.elapsed();
    drop(sender);
    runtime.block_on(async { tokio::task::yield_now().await });
    let completed_exchanges = server.join().expect("server thread");
    assert_eq!(completed_exchanges, options.warmup + options.iterations);

    let elapsed_ns = elapsed.as_nanos() as u64;
    let wire_body_bytes =
        (options.body_bytes as u64) * 2 * (options.iterations as u64);
    let mib_per_second = if elapsed_ns == 0 {
        0
    } else {
        wire_body_bytes * 1_000_000_000 / (elapsed_ns * 1024 * 1024)
    };
    println!("Hyper HTTP/2 h2c streaming body benchmark");
    println!("  io backend: hyper-tokio");
    println!("  mode: fixed");
    println!("  body bytes/direction: {}", options.body_bytes);
    println!("  warmup iterations: {}", options.warmup);
    println!("  iterations: {}", options.iterations);
    println!("  ns/round-trip: {}", elapsed_ns / options.iterations as u64);
    println!("  aggregate body MiB/s: {}", mib_per_second);
    println!("  checksum: {}", checksum(&payload));
    println!(
        "record=config implementation=hyper protocol=http2 transport=h2c \
         workload=streaming-body benchmark_scope=same-application-shape \
         client_io=hyper-tokio server_io=hyper-tokio connection_scope=persistent \
         mode=fixed body_bytes={} warmup={} iterations={}",
        options.body_bytes, options.warmup, options.iterations,
    );
    println!(
        "record=result implementation=hyper protocol=http2 transport=h2c \
         workload=streaming-body benchmark_scope=same-application-shape \
         client_io=hyper-tokio server_io=hyper-tokio connection_scope=persistent \
         mode=fixed body_bytes={} warmup={} iterations={} \
         measured_body_bytes={wire_body_bytes} \
         server_received_requests={} \
         elapsed_ns={elapsed_ns} ns_per_roundtrip={} aggregate_MiB_s={mib_per_second} \
         complete=true",
        options.body_bytes,
        options.warmup,
        options.iterations,
        options.warmup + options.iterations,
        elapsed_ns / options.iterations as u64,
    );
}

async fn exchange(
    sender: &mut client_http2::SendRequest<Full<Bytes>>,
    payload: Bytes,
) -> u64 {
    let request = Request::builder()
        .method(Method::POST)
        .uri("http://localhost/body")
        .body(Full::new(payload))
        .expect("request");
    let response = sender.send_request(request).await.expect("response");
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut total = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("response frame");
        if let Ok(data) = frame.into_data() {
            total += data.len();
            assert!(data.iter().all(|byte| *byte == b'x'));
        }
    }
    total as u64
}

fn checksum(payload: &[u8]) -> u64 {
    // The fixture only reports its own payload digest; both implementations
    // verify every received byte, and the driver compares timing rather than
    // cross-implementation checksum values.
    payload.iter().fold(0u64, |acc, byte| {
        acc.wrapping_add(*byte as u64)
    })
}

fn parse_options() -> Options {
    let mut options = Options {
        body_bytes: DEFAULT_BODY_BYTES,
        warmup: DEFAULT_WARMUP,
        iterations: DEFAULT_ITERATIONS,
    };
    for argument in env::args().skip(1) {
        if argument == "--mode=fixed" {
            continue;
        } else if let Some(value) = argument.strip_prefix("--body-bytes=") {
            options.body_bytes = value.parse().expect("body bytes");
        } else if let Some(value) = argument.strip_prefix("--warmup=") {
            options.warmup = value.parse().expect("warmup");
        } else if let Some(value) = argument.strip_prefix("--iterations=") {
            options.iterations = value.parse().expect("iterations");
        } else if argument == "--stats" {
            // Allocation counters live in the HTTP/1 fixture; this peer keeps
            // the timing path minimal.
        } else {
            panic!("unsupported argument: {argument}");
        }
    }
    options
}

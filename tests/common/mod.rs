//! Shared test helpers: the test app, the contract fixture and a local HTTP server.

#![allow(dead_code, clippy::missing_panics_doc)]

use std::fmt::Write as _;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{DestinationPolicy, SafeFetchApi, SafeFetchFake, SafeFetchServiceProvider};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// The test application builder.
pub fn configure() -> laravel::foundation::ApplicationBuilder {
    testing_for_rust_laravel::app::configure(DIR, SafeFetchServiceProvider)
}

/// The test application.
pub fn create() -> Application {
    configure().create()
}

/// The contract fixture.
pub fn contract() -> Value {
    testing_for_rust_laravel::goldens::json(DIR, "contract/blocked-networks.json")
}

/// "The default guard" the contract's URL vectors are written for: http and https, any port, no
/// lists, the app-host block off.
pub fn contract_policy() -> DestinationPolicy {
    DestinationPolicy::new().allow_http().without_app_host_block()
}

/// A fake swapped in, its DNS pinning `local.test` and `other.test` to the loopback address, real
/// requests allowed (to the local server).
pub fn local_fake(app: &Application) -> Arc<SafeFetchFake> {
    let fake = Arc::new(SafeFetchFake::new());
    fake.dns()
        .resolve("local.test", ["127.0.0.1"])
        .resolve("other.test", ["127.0.0.1"]);
    fake.allow_real_requests();
    app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
    fake
}

/// The policy that lets the local server through: http, the loopback address allowed.
pub fn local_policy() -> DestinationPolicy {
    DestinationPolicy::new()
        .allow_http()
        .allow_ranges(["127.0.0.1/32"])
        .unwrap()
}

/// A request the local server got.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// What the local server answers for a path.
#[derive(Debug, Clone)]
pub enum Answer {
    /// A status, headers and a body, the connection closed after it.
    Plain(u16, Vec<(String, String)>, Vec<u8>),
    /// A head, then the body chunks with a pause before each.
    Slow(Vec<(String, String)>, Vec<Vec<u8>>, Duration),
    /// Bytes that are no HTTP answer.
    Garbage,
}

/// A local HTTP/1.1 server answering by path, recording every request.
pub struct Server {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    pub async fn start(routes: Vec<(&str, Answer)>) -> Self {
        let routes: Vec<(String, Answer)> = routes
            .into_iter()
            .map(|(path, answer)| (path.to_owned(), answer))
            .collect();
        Self::start_with(move |_| routes).await
    }

    /// A server whose routes need its port (a redirect to another origin on it).
    pub async fn start_with(routes: impl FnOnce(u16) -> Vec<(String, Answer)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes = routes(port);
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let routes: Arc<HashMap<String, Answer>> = Arc::new(routes.into_iter().collect());
        let recorded = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let routes = routes.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut socket).await else {
                        return;
                    };
                    let answer = routes
                        .get(&request.path)
                        .cloned()
                        .unwrap_or_else(|| Answer::Plain(404, Vec::new(), b"missing".to_vec()));
                    recorded.lock().unwrap().push(request);
                    match answer {
                        Answer::Plain(status, headers, body) => {
                            let mut head = format!("HTTP/1.1 {status} X\r\nconnection: close\r\n");
                            if !headers
                                .iter()
                                .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            {
                                let _ = write!(head, "content-length: {}\r\n", body.len());
                            }
                            for (name, value) in headers {
                                let _ = write!(head, "{name}: {value}\r\n");
                            }
                            head.push_str("\r\n");
                            let _ = socket.write_all(head.as_bytes()).await;
                            let _ = socket.write_all(&body).await;
                        }
                        Answer::Slow(headers, chunks, pause) => {
                            let mut head =
                                "HTTP/1.1 200 OK\r\nconnection: close\r\ntransfer-encoding: chunked\r\n".to_owned();
                            for (name, value) in headers {
                                let _ = write!(head, "{name}: {value}\r\n");
                            }
                            head.push_str("\r\n");
                            let _ = socket.write_all(head.as_bytes()).await;
                            for chunk in chunks {
                                tokio::time::sleep(pause).await;
                                let _ = socket.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await;
                                let _ = socket.write_all(&chunk).await;
                                let _ = socket.write_all(b"\r\n").await;
                                let _ = socket.flush().await;
                            }
                            let _ = socket.write_all(b"0\r\n\r\n").await;
                        }
                        Answer::Garbage => {
                            let _ = socket.write_all(b"NOT HTTP AT ALL\r\n\r\n").await;
                        }
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { port, seen }
    }

    /// `http://local.test:<port><path>`.
    pub fn url(&self, path: &str) -> String {
        format!("http://local.test:{}{path}", self.port)
    }

    /// `http://other.test:<port><path>`, another origin on the same server.
    pub fn other(&self, path: &str) -> String {
        format!("http://other.test:{}{path}", self.port)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<Seen> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        let read = socket.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: HashMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|length| length.parse().ok())
        .unwrap_or(0);
    let mut body = buffer[head_end..].to_vec();
    while body.len() < length {
        let read = socket.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some(Seen {
        method,
        path,
        headers,
        body,
    })
}

/// A redirect answer.
pub fn redirect(status: u16, location: &str) -> Answer {
    Answer::Plain(
        status,
        vec![("location".to_owned(), location.to_owned())],
        b"redirect body".to_vec(),
    )
}

/// A 200 answer with `body`.
pub fn ok(body: &str) -> Answer {
    Answer::Plain(
        200,
        vec![("content-type".to_owned(), "text/plain".to_owned())],
        body.as_bytes().to_vec(),
    )
}

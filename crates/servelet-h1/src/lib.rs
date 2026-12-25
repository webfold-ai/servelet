//! `servelet-h1` — the HTTP/1.1 wire: read requests, write responses, chunked, keep-alive, serve.
//!
//! The router receives decoded requests. `servelet-tls` can supply a decrypted stream.
//!
//! # Repeated request fields
//!
//! HTTP/1 request decoding retains every occurrence of `authorization`, `x-webfold-tenant`,
//! `x-ptyktos-member` and `x-computer-token` (case insensitive). Other names still use
//! the last accepted value. Existing framing checks apply. Commas do not split a field.
//!
//! Previously only the last occurrence survived. For these four names, `HeaderMap::get`
//! now returns the first. `get_all` returns all values in wire order for that name.
//! `iter` yields each value separately without preserving order across names. `len`
//! counts values. `remove` drops all values for the name and returns the first.
//!
//! Before using or forwarding a required identity, require exactly one value via
//! `get_all`, validate its syntax and check its binding to the authenticated caller.
//! Decoding alone does none of these checks. Webfold accepts only `x-webfold-tenant`
//! for tenant identity. Reject the retired field even alongside a valid one.
//!
//! Originally extracted from `biota/http-server`'s `kernel.rs` at rev `4ce2dcd`:
//!   * `read_request_buffered`, `serve`, `serve_connection` — lines 2816-3007
//!   * `connection_close`, `read_request`, `write_response` — lines 3008-3065
//!   * `write_chunk` — lines 3132-3141
//!   * `write_streaming_response` — lines 3143-3197
//!
//! See `docs/SPINE.md` for the SSE and HTTP/2 boundaries. [`with_upgrade`] hands
//! an upgraded connection to a callback (see `docs/EXTENSIONS.md` section 7).

#![forbid(unsafe_code)]

use tokio::net::{TcpListener, TcpSocket, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use servelet_core::{connection_close, header, Error, Extensions, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, Result, StatusCode, Uri, Version, status_reason};
use servelet_router::Router;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::Instrument;

mod limits;
mod streaming;
mod upgrade;
mod wire;

pub use streaming::{streaming, streaming_body, with_formatter, StreamFormatter, StreamingBody, take_receiver};
pub use upgrade::{with_upgrade, Connection, Upgraded, UpgradeFn};
pub use limits::RequestLimits;
pub use wire::{
    read_request, read_request_with_limits, serve, serve_connection, serve_connection_with_limits, write_chunk,
    write_response, write_response_for,
};
pub use graceful::serve_gracefully;

mod graceful;

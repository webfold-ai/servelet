use std::io;
use std::str;

use servelet_core::{connection_close, header, Error, Extensions, HeaderMap, HeaderName, HeaderValue, Method, Response, Result, StatusCode, Uri, Version};

use crate::pool::{identity_for, pool_put};
use crate::stream::{Stream, StreamReader};

/// Use only explicit ports in Host and relative redirect URLs.
pub(crate) fn authority(uri: &Uri) -> String {
    let host = uri.host().unwrap_or_default();
    match uri.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

async fn write_request(
    stream: &mut Stream,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Option<Vec<u8>>,
) -> Result<()> {
    let path = uri.path_and_query();
    stream
        .write_all(format!("{} {} HTTP/1.1\r\n", method, path).as_bytes())
        .await?;
    // Preserve an explicit Host exactly, including the port used by signed requests.
    if !headers.contains_key("host") {
        stream
            .write_all(format!("Host: {}\r\n", authority(uri)).as_bytes())
            .await?;
    }
    stream
        .write_all(concat!("User-Agent: servelet-client/", env!("CARGO_PKG_VERSION"), "\r\n").as_bytes())
        .await?;

    for (name, value) in headers.iter() {
        stream.write_all(name.as_bytes()).await?;
        stream.write_all(b": ").await?;
        stream.write_all(value.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
    }

    if let Some(ref body) = body {
        // If the map already carries a Content-Length (a forwarded request), don't write a
        // second one — duplicate Content-Length is a parse error on some upstreams. A chunked
        // body gets no Content-Length either (the `Transfer-Encoding` header governs framing).
        if !headers.contains_key("content-length")
            && !headers
                .get("transfer-encoding")
                .map(|v| v.to_str().unwrap_or("").to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false)
        {
            stream
                .write_all(format!("Content-Length: {}\r\n", body.len()).as_bytes())
                .await?;
        }
    }
    stream.write_all(b"\r\n").await?;
    if let Some(body) = body {
        stream.write_all(body).await?;
    }
    Ok(())
}

/// The parsed response status line + headers, before the body is touched — shared by both the
/// buffered and streaming read paths.
struct ResponseHead {
    version: Version,
    status: StatusCode,
    headers: HeaderMap,
    content_length: Option<usize>,
    chunked: bool,
}

/// The most one response-head line may cost, and the most lines a head may have: both are
/// checked as bytes arrive, so a peer that never sends a terminator cannot make this allocate
/// without a bound.
const MAX_HEAD_LINE: usize = 64 * 1024;
const MAX_HEAD_LINES: usize = 256;

async fn head_line<'a>(reader: &'a mut StreamReader, count: &mut usize) -> Result<&'a [u8]> {
    *count += 1;
    if *count > MAX_HEAD_LINES {
        return Err(Error::Parse(format!("response head of more than {MAX_HEAD_LINES} lines")));
    }
    Ok(reader.read_line_limited(MAX_HEAD_LINE).await?)
}

fn end_of_headers(line: &[u8]) -> bool {
    matches!(line, b"" | b"\r\n" | b"\n")
}

async fn read_response_head(reader: &mut StreamReader) -> Result<ResponseHead> {
    // Count interim heads and the final response against one shared limit.
    let mut lines = 0;
    let (version, status) = loop {
        let raw = head_line(reader, &mut lines).await?;
        let line = str::from_utf8(raw).map_err(|e| Error::Parse(e.to_string()))?;
        let (version, status) = parse_status_line(line)?;
        if !status.is_informational() {
            break (version, status);
        }
        while !end_of_headers(head_line(reader, &mut lines).await?) {}
    };

    let mut headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let raw = head_line(reader, &mut lines).await?;
        if end_of_headers(raw) {
            break;
        }
        let line = str::from_utf8(raw).map_err(|e| Error::Parse(e.to_string()))?;
        if let Some((n, v)) = line.split_once(':') {
            let name = n.parse::<HeaderName>()?;
            let value = v.trim().parse::<HeaderValue>()?;
            if name.as_str() == header::CONTENT_LENGTH {
                content_length = value.to_str().ok().and_then(|s| s.parse().ok());
            }
            if name.as_str() == header::TRANSFER_ENCODING
                && value.to_str().unwrap_or("").contains("chunked")
            {
                chunked = true;
            }
            headers.insert(name, value);
        }
    }
    Ok(ResponseHead { version, status, headers, content_length, chunked })
}

/// The error every body path answers with once a response is bigger than the caller allows.
fn too_large(max: usize) -> Error {
    Error::Http(format!("response body exceeds the {max} byte limit"))
}

/// Read `out` to EOF, refusing to grow past `max` bytes.
async fn read_to_end_bounded(reader: &mut StreamReader, out: &mut Vec<u8>, max: usize) -> Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read_some(chunk.len(), &mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        if out.len() + n > max {
            return Err(too_large(max));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Consume a chunked body's trailer block (RFC 9112 §7.1.2): header lines up to the blank line.
/// Leaving them in the socket is a keep-alive desync - the next request on the pooled
/// connection reads a trailer as the start of its response.
async fn consume_trailers(reader: &mut StreamReader, max: usize) -> Result<()> {
    let mut total = 0usize;
    loop {
        let line = reader.read_line_limited(MAX_HEAD_LINE).await?;
        if end_of_headers(line) {
            return Ok(());
        }
        total += line.len();
        if total > max {
            return Err(Error::Parse("chunked trailers exceed the response limit".into()));
        }
    }
}

/// One chunk-size line: hex digits, optional `;extension`, CRLF. Bounded, and an
/// unparseable size is an error rather than a silent zero.
fn parse_chunk_size(line: &[u8]) -> Result<usize> {
    let line = str::from_utf8(line).map_err(|e| Error::Parse(e.to_string()))?;
    let size = line
        .trim_end_matches("\r\n")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    usize::from_str_radix(size, 16).map_err(|e| Error::Parse(format!("bad chunk size {size:?}: {e}")))
}

pub(crate) async fn send_request(
    stream: Stream,
    method: Method,
    uri: &Uri,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    max: usize,
) -> Result<Response> {
    let head_only = method == Method::HEAD;
    let mut response = send_request_streaming(stream, method, uri, headers, body, max).await?;
    if head_only {
        // A HEAD response can advertise a length without sending that many bytes.
        response.framing = BodyFraming::None;
    }
    let body = match response.framing {
        BodyFraming::None => Vec::new(),
        BodyFraming::ContentLength(len) if len > max => return Err(too_large(max)),
        BodyFraming::ContentLength(len) => response.reader.read_exact(len).await?,
        BodyFraming::Chunked => response.drain_chunks().await?,
        BodyFraming::UntilEof => {
            // Buffered reads can confirm EOF even at the exact limit.
            let mut buf = Vec::new();
            read_to_end_bounded(&mut response.reader, &mut buf, max).await?;
            buf
        }
    };

    // Reuse requires definite framing, a persistent connection and no surplus bytes.
    if !matches!(response.framing, BodyFraming::UntilEof)
        && response.version != Version::HTTP_10
        && !connection_close(&response.headers)
    {
        let (stream, leftover) = response.reader.into_inner();
        if leftover.is_empty() {
            if let Ok(identity) = identity_for(uri) {
                pool_put(&identity, stream);
            }
        }
    }
    Ok(Response {
        status: response.status,
        version: response.version,
        headers: response.headers,
        body,
        url: response.url,
        extensions: Extensions::new(),
    })
}

/// How the still-open body is framed — decided once from the response head, then consumed
/// incrementally by `StreamingResponse::chunk`.
enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    UntilEof,
}

/// Public streaming reads never return the connection to the pool because callers
/// can drop the response before reaching the end of a body.
pub struct StreamingResponse {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    url: Uri,
    reader: StreamReader,
    framing: BodyFraming,
    /// Bytes handed to the caller so far, and the ceiling (the client's `max_response_bytes`):
    /// streaming bounds the memory of one chunk, not of the whole body, so the total is what
    /// an unbounded peer is held to.
    read: usize,
    max: usize,
}

impl StreamingResponse {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn url(&self) -> &Uri {
        &self.url
    }

    /// Read the next chunk of the body, or `None` once it's exhausted — reqwest's `chunk()`.
    /// A `Content-Length` body is read in ≤64KiB pieces; a chunked body yields exactly one
    /// wire-chunk per call (already a natural unit, no extra buffering needed); a headerless
    /// body reads whatever's available up to 64KiB until EOF.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        const MAX_CHUNK: usize = 64 * 1024;
        // Check the remaining budget before allocation, even for a usize::MAX chunk.
        let room = self.max.saturating_sub(self.read);
        let take = match self.framing {
            BodyFraming::None | BodyFraming::ContentLength(0) => return Ok(None),
            BodyFraming::ContentLength(remaining) => remaining.min(MAX_CHUNK).min(room),
            BodyFraming::UntilEof => MAX_CHUNK.min(room),
            BodyFraming::Chunked => {
                let line = self.reader.read_line_limited(MAX_HEAD_LINE).await?;
                let size = parse_chunk_size(line)?;
                if size == 0 {
                    consume_trailers(&mut self.reader, self.max).await?;
                    self.framing = BodyFraming::None;
                    return Ok(None);
                }
                if size > room {
                    return Err(too_large(self.max));
                }
                let data = self.reader.read_exact(size).await?;
                self.reader.read_line_limited(MAX_HEAD_LINE).await?; // trailing CRLF
                self.read += size;
                return Ok(Some(data));
            }
        };
        if take == 0 {
            return Err(too_large(self.max));
        }
        // Return available bytes immediately instead of waiting to fill the buffer.
        let mut buf = vec![0u8; take];
        let n = self.reader.read_some(take, &mut buf).await?;
        if let BodyFraming::ContentLength(remaining) = &mut self.framing {
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("connection closed with {remaining} content-length bytes still expected"),
                )));
            }
            *remaining -= n;
        } else if n == 0 {
            self.framing = BodyFraming::None;
            return Ok(None);
        }
        buf.truncate(n);
        self.read += n;
        Ok(Some(buf))
    }

    /// Drain every remaining chunk into one buffer.
    pub async fn bytes(mut self) -> Result<Vec<u8>> {
        self.drain_chunks().await
    }

    async fn drain_chunks(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

pub(crate) async fn send_request_streaming(
    mut stream: Stream,
    method: Method,
    uri: &Uri,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    max_response_bytes: usize,
) -> Result<StreamingResponse> {
    write_request(&mut stream, &method, uri, &headers, &body).await?;
    let mut reader = stream.into_reader();
    let head = read_response_head(&mut reader).await?;

    let framing = if head.status == StatusCode::NO_CONTENT
        || head.status == StatusCode::NOT_MODIFIED
        || head.status.is_informational()
    {
        BodyFraming::None
    } else if head.chunked {
        BodyFraming::Chunked
    } else if let Some(len) = head.content_length {
        BodyFraming::ContentLength(len)
    } else {
        BodyFraming::UntilEof
    };

    Ok(StreamingResponse {
        status: head.status,
        version: head.version,
        headers: head.headers,
        url: uri.clone(),
        reader,
        framing,
        read: 0,
        max: max_response_bytes,
    })
}

fn parse_status_line(line: &str) -> Result<(Version, StatusCode)> {
    let line = line.trim();
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(Error::Parse(format!("bad status line: {line}")));
    }
    let version = match parts[0] {
        "HTTP/1.0" => Version::HTTP_10,
        "HTTP/2.0" => Version::HTTP_2,
        "HTTP/3.0" => Version::HTTP_3,
        _ => Version::HTTP_11,
    };
    let code = parts[1]
        .parse::<u16>()
        .map_err(|e| Error::Parse(format!("bad status code: {e}")))?;
    Ok((version, StatusCode::from_u16(code)?))
}

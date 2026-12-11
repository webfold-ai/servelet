## What this fixes

Four findings from the strix gap-closing pass on servelet (Orca item 343),
all on the outbound client (`servelet-client`).

### CWE-770 - unbounded response reads

Nothing capped a response body: a declared Content-Length became
`vec![0u8; len]` before a byte was read, a chunked body grew without bound, a
read-until-EOF body never stopped, the streaming path was unbounded in total,
and a response line could grow until memory ran out.

Now: `ClientBuilder::max_response_bytes` (default 64 MiB) is enforced on
Content-Length (before the allocation), chunked bodies, read-until-EOF and
across streaming chunks; response head lines are capped at 64 KiB and the head
at 256 lines; chunk sizes and trailers are bounded.

### CWE-444 (client side) - a trailer block left in a pooled connection

A chunked body ended at the zero chunk with its trailers still in the socket,
and the connection was pooled - the next request read a trailer as its response
head. Trailers are consumed (bounded) before the body is reported complete, in
both the buffered and streaming readers; chunk extensions are parsed rather
than failing the size parse.

### CWE-201 - credentials carried across a cross-origin redirect

`Authorization`, `Cookie` and `Proxy-Authorization` were re-sent to whatever host
`Location` named. They are dropped when scheme, host or effective port changes;
a same-origin redirect keeps them, and the cookie jar still adds back only what
the new origin may see.

### CWE-93 - multipart header interpolation

`Form::encode` wrote the part name, filename and content type into header lines
verbatim: CR/LF in a name injected another part header. Names and filenames are
quoted as the HTML form-data encoding does (`%22`/`%0D`/`%0A`), and a content
type that is not a legal header value is refused.

## Evidence

- `crates/servelet-client/tests/hardening.rs` (new, 7 tests). On `main` the
  trailer test and the cross-origin test **fail** (the same test code, minus
  the four that need the new builder method); the same-origin control passes
  both. Here 7/7.
- Three unit tests in `reqwest.rs` (multipart quoting, origin comparison,
  header filtering).
- Full workspace suite green on the box.

Operately task `orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR`.

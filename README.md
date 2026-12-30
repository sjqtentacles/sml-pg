# sml-pg

[![CI](https://github.com/sjqtentacles/sml-pg/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-pg/actions/workflows/ci.yml)

A pure, I/O-free codec for the **PostgreSQL frontend/backend wire protocol,
version 3** in Standard ML. It `encode`s and `decode`s protocol *messages* to
and from byte strings; it performs no sockets, FFI, or system calls, so it is
trivially testable and byte-identical under MLton and Poly/ML.

It is the protocol complement to the rest of the connectivity family — the repo
already has `sml-redis` (a pure RESP codec), `sml-sql` (an in-memory engine),
and `sml-sqlite`, but no Postgres. `sml-pg` is the missing wire codec for a real
networked SQL database; pair it with a socket layer (e.g. `sml-serve`) at the
I/O edge.

## Framing

Every message except the untagged startup request is framed as:

```
type-byte (1) | length (Int32, big-endian) | body...
```

where `length` counts itself plus the body but **not** the type byte. The
`StartupMessage` has no type byte: it is just `length | body`, with the body
beginning with the Int32 protocol version (`196608` = 3.0).

Decoding is **streaming-friendly**: `decode` parses one message from the front
of a buffer and reports how many bytes it consumed, returning `NONE` when the
buffer does not yet hold a complete message (truncation). Drop the consumed
prefix and call again to pull successive messages out of one buffer; `decodeAll`
does this for you.

## Usage

```sml
(* Open a session: send a startup packet. *)
val hello = Pg.encode (Pg.startup { user = "alice", database = SOME "shop" })

(* Run a simple query. *)
val q = Pg.encode (Pg.Query "SELECT id, name FROM users")

(* Decode the server's reply stream into a list of messages. *)
val replyBytes = (* ...bytes read from the socket... *)
val (msgs, leftover) = Pg.decodeAll replyBytes
(* msgs might be:
     [ RowDescription [{name="id",...}, {name="name",...}]
     , DataRow [SOME "1", SOME "alice"]
     , DataRow [SOME "2", NONE]            (* NULL name *)
     , CommandComplete "SELECT 2"
     , ReadyForQuery #"I" ]
   leftover = bytes of an incomplete trailing message (0 if none) *)

(* Pull out an error field by its single-byte code. *)
fun describe (Pg.ErrorResponse fs) = Pg.noticeField fs #"M"  (* the message *)
  | describe _ = NONE
```

## Messages

Frontend: `StartupMessage`, `PasswordMessage`, `Query`, `Parse`, `Bind`,
`Describe`, `Execute`, `Sync`, `Flush`, `Terminate`.

Backend: `Authentication` (`AuthOk` / `AuthCleartextPassword` /
`AuthMD5Password salt` / `AuthOther`), `ParameterStatus`, `BackendKeyData`,
`RowDescription`, `DataRow`, `CommandComplete`, `EmptyQueryResponse`,
`ReadyForQuery`, `ParseComplete`, `BindComplete`, `NoData`, `ErrorResponse`,
`NoticeResponse`.

Plus `Unknown of char * string` as an escape hatch for any type byte not
modelled above (carrying the raw body), so unknown frames never crash a decode.

A complete frame whose body does not match its message layout raises
`Malformed`. `encode` raises `Encode` for a value that would corrupt the
message, such as a NUL inside a user name.

## API

```sml
val protocolVersion : int                          (* 196608 *)
val encode    : message -> string
val decode    : string -> (message * int) option   (* msg + bytes consumed; NONE if truncated *)
val decodeAll : string -> message list * int        (* all complete msgs + trailing byte count *)
val decodeFrom    : side -> string -> (message * int) option   (* Frontend / Backend *)
val decodeAllFrom : side -> string -> message list * int
val decodeWith    : { side : side, maxFrame : int } -> string -> (message * int) option
val encodeStartup : startupPacket -> string        (* Startup, SSLRequest, GSSENCRequest, CancelRequest *)
val decodeStartup : string -> (startupPacket * int) option
val bindWithFormats : bindRequest -> message       (* Bind with binary parameters / results *)
val bindFormats     : message -> bindRequest option
val startup   : { user : string, database : string option } -> message
val noticeField : noticeFields -> char -> string option
val md5Password : { user : string, password : string, salt : string } -> string
```

### Type-byte ambiguities

A few type bytes are shared between a frontend and a backend message (`E` =
Execute / ErrorResponse, `D` = Describe / DataRow, `S` = Sync / ParameterStatus,
`H` = Flush / CopyOutResponse, `C` = Close / CommandComplete). A given peer only
ever sends one side's set, so say which with `decodeFrom Frontend` (bytes from a
client) or `decodeFrom Backend` (bytes from a server); nothing is guessed then.

`decode` does not know the sender and goes by body structure: an empty `S` or `H`
is `Sync` or `Flush`, `E` is tried as `ErrorResponse` first and then as `Execute`,
`D` as `Describe` and then as `DataRow`, and `C` is always `CommandComplete`.

### Binary parameters and results

The `Bind` constructor means text format throughout. `bindWithFormats` builds a
Bind with format codes, represented as `Unknown (#"B", body)`; a decoded Bind
that asks for a non-text format has the same representation, and `bindFormats`
reads either one.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
constructs a startup handshake, a simple query, a mocked backend reply stream,
and an error response, entirely in memory (no socket, no real server), and
decodes them back (output is byte-identical under MLton and Poly/ML):

```
-- Frontend: startup handshake --
  encoded StartupMessage: 34 bytes
  decoded 34 bytes, params: user=alice, database=shop

-- Frontend: simple query --
  encoded Query: 32 bytes

-- Backend: mocked reply stream --
  decoded 8 messages, 0 trailing bytes
  Authentication: Ok
  ParameterStatus: server_version=16.0
  BackendKeyData: pid=4242 key=9999
  RowDescription: id, name
  DataRow: 1, alice
  DataRow: 2, NULL
  CommandComplete: SELECT 2
  ReadyForQuery: I

-- Backend: error response --
  ERROR: relation "users" does not exist (42P01)
```

## Scope and limitations

- **No I/O / TLS**: pure codec only (`SSLRequest` is encoded and decoded); bring
  your own socket and TLS.
- **Column values are raw bytes**: `RowDescription` carries type OIDs but
  `DataRow` columns are opaque `string option` (NONE = SQL NULL). Decoding
  Postgres types (int4, text, timestamps, …) into ML values is left to callers.
- **No SASL/SCRAM, COPY, or function-call protocol**.
- **`md5Password` is out of scope** and raises `Fail`: it needs an MD5 hash this
  codec does not bundle. Cleartext and MD5 *auth-request* messages are decoded,
  but computing the MD5 response is the caller's responsibility.
- **Int sizes**: lengths are 32-bit big-endian and interpreted as signed; very
  large messages beyond host `Int` range are not supported.

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-pg
smlpkg sync
```

Reference from your `.mlb`:

```
src/pg.mlb
```

## Building and testing

```sh
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make clean
```

## Project layout

```
sml.pkg
Makefile
src/
  pg.sig     wire-protocol message types + codec signature
  pg.sml     big-endian framing, encode/decode, streaming decodeAll
  pg.mlb
lib/github.com/sjqtentacles/sml-buffer/   (vendored: byte assembly)
test/
  test.sml   round-trips, exact byte layouts, truncation, streaming
```

## License

MIT. See [LICENSE](LICENSE).

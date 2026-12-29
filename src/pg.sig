(* pg.sig

   A pure, I/O-free codec for the PostgreSQL frontend/backend wire protocol,
   version 3 (the protocol used by every modern PostgreSQL server). It encodes
   and decodes protocol *messages* to and from byte strings; it performs no
   sockets, FFI, or system calls, so it is trivially testable and produces
   byte-identical results under MLton and Poly/ML.

   Framing. Every message except the startup/SSL request is framed as

       type-byte (1) | length (Int32, big-endian) | body...

   where `length` counts itself plus the body but NOT the type byte. The
   untagged StartupMessage has no type byte: it is just `length | body`, with
   the body beginning with the Int32 protocol version (here 196608 = 3.0). The
   other untagged packets (SSL, GSS encryption and cancel requests) are
   handled by `encodeStartup` / `decodeStartup`.

   Decoding is streaming-friendly: `decode` parses one message from the front
   of a buffer and reports how many bytes it consumed, returning NONE when the
   buffer does not yet hold a complete message (truncation). Callers drop the
   consumed prefix and call again to pull successive messages from one buffer.

   Scope. This codec covers the common message kinds needed to drive a simple
   simple-query and extended-query session. It does not interpret column data
   types (DataRow columns are raw byte strings, NULL represented as NONE), nor
   does it implement TLS, SASL/SCRAM, or COPY sub-protocols. MD5 password
   hashing (`md5Password`) is documented as out of scope and raises Fail. *)

signature PG =
sig
  (* A single field row description: name plus the integer metadata Postgres
     sends. Callers that do not care may ignore everything but `name`. *)
  type fieldDesc =
    { name        : string
    , tableOid    : int     (* 0 if not a column of a table *)
    , columnAttr  : int     (* attribute number, else 0 *)
    , typeOid     : int
    , typeSize    : int     (* may be negative for variable-width types *)
    , typeMod     : int
    , formatCode  : int }   (* 0 = text, 1 = binary *)

  (* Backend ErrorResponse/NoticeResponse carry a list of (fieldType, value)
     pairs; fieldType is the single-byte field code as a char (e.g. #"S"
     severity, #"M" message, #"C" SQLSTATE code). *)
  type noticeFields = (char * string) list

  datatype authRequest =
      AuthOk
    | AuthCleartextPassword
    | AuthMD5Password of string          (* 4-byte salt *)
    | AuthOther of int * string          (* type code + raw body, future-proof *)

  datatype message =
    (* ---- Frontend ---- *)
      StartupMessage of (string * string) list   (* parameter key/value pairs *)
    | PasswordMessage of string
    | Query of string
    | Parse  of { name : string, query : string, paramTypes : int list }
    | Bind   of { portal : string, statement : string, params : string option list }
    | Describe of { kind : char, name : string }  (* #"S" statement / #"P" portal *)
    | Execute of { portal : string, maxRows : int }
    | Sync
    | Flush
    | Terminate
    (* ---- Backend ---- *)
    | Authentication of authRequest
    | ParameterStatus of string * string          (* name, value *)
    | BackendKeyData of { pid : int, key : int }
    | RowDescription of fieldDesc list
    | DataRow of string option list                (* NONE = SQL NULL *)
    | CommandComplete of string                    (* e.g. "SELECT 3" *)
    | EmptyQueryResponse
    | ReadyForQuery of char                        (* #"I" idle / #"T" / #"E" *)
    | ParseComplete
    | BindComplete
    | NoData
    | ErrorResponse of noticeFields
    | NoticeResponse of noticeFields
    (* ---- Escape hatch for message kinds not modelled above ---- *)
    | Unknown of char * string                     (* type byte, raw body *)

  (* Who sent the bytes: `Frontend` is the client, `Backend` the server. *)
  datatype side = Frontend | Backend

  (* The untagged packets a client may open a connection with. *)
  datatype startupPacket =
      Startup of { major : int, minor : int, params : (string * string) list }
    | SSLRequest
    | GSSENCRequest
    | CancelRequest of { pid : int, key : string }   (* key: raw bytes, 4 or more *)

  (* A Bind with its format codes (0 = text, 1 = binary). `paramFormats` is
     empty (all text), one code for every parameter, or one per parameter;
     `resultFormats` likewise for the result columns. *)
  type bindRequest =
    { portal        : string
    , statement     : string
    , paramFormats  : int list
    , params        : string option list
    , resultFormats : int list }

  (* A complete frame whose body does not have the layout of its message.
     `tag` is the type byte, NONE for an untagged packet. *)
  exception Malformed of { tag : char option, reason : string }

  (* A message that has no faithful encoding; see `encode`. *)
  exception Encode of string

  (* The PostgreSQL v3.0 protocol version number (196608). *)
  val protocolVersion : int

  (* Encode a message to its on-the-wire byte string. Raises Encode for a value
     that would change or corrupt the message: a NUL inside a string, more than
     65535 parameters or columns, a 16-bit field out of range, a Describe kind
     other than #"S" / #"P", an empty startup parameter name, a NUL notice field
     code or type byte, or an MD5 salt that is not 4 bytes. *)
  val encode : message -> string

  (* Parse one message from the front of `s`. Returns the message and the
     number of bytes consumed, or NONE if `s` does not yet contain a complete
     message (truncated). Raises Fail on a tagged frame whose length field is
     smaller than 4, and Malformed on any other invalid frame.

     Some type bytes are used by both sides, and `decode` is not told who sent
     the bytes. It guesses from the shape of the body: `E` is an ErrorResponse if
     it parses as one with letters for field codes, else Execute; `D` is Describe if it parses as one, else
     DataRow; `S` and `H` are Sync and Flush when empty; `C` is always
     CommandComplete, even for a client's Close. Use `decodeFrom` when the
     sender is known.

     Of the untagged packets it accepts only a 3.0 StartupMessage; for the others
     it raises Malformed, and `decodeStartup` must be used. *)
  val decode : string -> (message * int) option

  (* Parse as many complete messages as the buffer contains, returning them in
     order together with the number of trailing bytes left unconsumed. *)
  val decodeAll : string -> message list * int

  (* Like `decode` and `decodeAll` for bytes sent by the given side: the type
     byte alone selects the message, with no guessing. Types that side does not
     send, or that are not modelled (Close, COPY, SASL), come back as Unknown.
     So does a BackendKeyData whose key is longer than 4 bytes (protocol 3.2).
     Never returns StartupMessage. Every invalid frame raises Malformed. *)
  val decodeFrom    : side -> string -> (message * int) option
  val decodeAllFrom : side -> string -> message list * int

  (* `decodeFrom` that raises Malformed as soon as a length field announces a
     frame of more than `maxFrame` bytes (type byte included), so that a peer
     cannot make the caller buffer up to 2 GB. *)
  val decodeWith : { side : side, maxFrame : int } -> string -> (message * int) option

  (* The untagged packets. A server reads these until it gets a Startup, and
     from then on uses `decodeFrom Frontend`. `decodeStartup` returns NONE when
     the packet is not complete yet. *)
  val encodeStartup : startupPacket -> string
  val decodeStartup : string -> (startupPacket * int) option

  (* A Bind message with explicit format codes, to pass to `encode`. The `Bind`
     constructor always means text; a Bind with any other format is represented
     as Unknown (#"B", body), which is also how it is decoded. *)
  val bindWithFormats : bindRequest -> message

  (* The contents of either representation of a Bind; NONE for other messages
     and for an Unknown (#"B", body) whose body is not a Bind. *)
  val bindFormats : message -> bindRequest option

  (* Convenience: build a StartupMessage parameter list with at least `user`
     (and optionally `database`). *)
  val startup : { user : string, database : string option } -> message

  (* Look up a field value in a notice/error field list. *)
  val noticeField : noticeFields -> char -> string option

  (* Out of scope: MD5 password hashing needs a vendored MD5 which this codec
     does not bundle. Documented and raises Fail "md5Password: out of scope". *)
  val md5Password : { user : string, password : string, salt : string } -> string
end

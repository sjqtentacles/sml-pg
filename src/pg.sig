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
   the body beginning with the Int32 protocol version (here 196608 = 3.0).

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

  (* The PostgreSQL v3.0 protocol version number (196608). *)
  val protocolVersion : int

  (* Encode a message to its on-the-wire byte string. *)
  val encode : message -> string

  (* Parse one message from the front of `s`. Returns the message and the
     number of bytes consumed, or NONE if `s` does not yet contain a complete
     message (truncated). Raises Fail only on a structurally impossible frame
     (e.g. a length field smaller than the minimum). *)
  val decode : string -> (message * int) option

  (* Parse as many complete messages as the buffer contains, returning them in
     order together with the number of trailing bytes left unconsumed. *)
  val decodeAll : string -> message list * int

  (* Convenience: build a StartupMessage parameter list with at least `user`
     (and optionally `database`). *)
  val startup : { user : string, database : string option } -> message

  (* Look up a field value in a notice/error field list. *)
  val noticeField : noticeFields -> char -> string option

  (* Out of scope: MD5 password hashing needs a vendored MD5 which this codec
     does not bundle. Documented and raises Fail "md5Password: out of scope". *)
  val md5Password : { user : string, password : string, salt : string } -> string
end

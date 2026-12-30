(* pg.sml

   PostgreSQL wire-protocol v3 codec. See pg.sig for the framing and scope.

   Integer framing is big-endian: Int32 for lengths/oids, Int16 for counts.
   Strings inside bodies are NUL-terminated ("cstrings"); byte-counted column
   values in DataRow are length-prefixed with an Int32 (length -1 = NULL).

   We build bodies with the vendored Buffer (no O(n^2) concatenation) and frame
   them with a 1-byte type code plus an Int32 length that counts itself + body
   (but not the type byte). Decoding mirrors this exactly: it returns NONE on
   truncation, so a caller can stream messages out of a buffer, and raises
   Malformed when a complete frame does not have the layout of its message. *)

structure Pg :> PG =
struct
  type fieldDesc =
    { name        : string
    , tableOid    : int
    , columnAttr  : int
    , typeOid     : int
    , typeSize    : int
    , typeMod     : int
    , formatCode  : int }

  type noticeFields = (char * string) list

  datatype authRequest =
      AuthOk
    | AuthCleartextPassword
    | AuthMD5Password of string
    | AuthOther of int * string

  datatype message =
      StartupMessage of (string * string) list
    | PasswordMessage of string
    | Query of string
    | Parse  of { name : string, query : string, paramTypes : int list }
    | Bind   of { portal : string, statement : string, params : string option list }
    | Describe of { kind : char, name : string }
    | Execute of { portal : string, maxRows : int }
    | Sync
    | Flush
    | Terminate
    | Authentication of authRequest
    | ParameterStatus of string * string
    | BackendKeyData of { pid : int, key : int }
    | RowDescription of fieldDesc list
    | DataRow of string option list
    | CommandComplete of string
    | EmptyQueryResponse
    | ReadyForQuery of char
    | ParseComplete
    | BindComplete
    | NoData
    | ErrorResponse of noticeFields
    | NoticeResponse of noticeFields
    | Unknown of char * string

  datatype side = Frontend | Backend

  datatype startupPacket =
      Startup of { major : int, minor : int, params : (string * string) list }
    | SSLRequest
    | GSSENCRequest
    | CancelRequest of { pid : int, key : string }

  type bindRequest =
    { portal        : string
    , statement     : string
    , paramFormats  : int list
    , params        : string option list
    , resultFormats : int list }

  exception Malformed of { tag : char option, reason : string }
  exception Encode of string

  val protocolVersion = 196608  (* 3 << 16 *)

  (* ------------------------------------------------------------------ *)
  (* Big-endian integer encoders, into a Buffer.                        *)
  (* ------------------------------------------------------------------ *)
  fun put32 buf n =
    let
      val w = Word32.fromInt n
      fun b sh = Char.chr (Word32.toInt (Word32.andb (Word32.>> (w, sh), 0wxFF)))
    in
      Buffer.addChar buf (b 0w24); Buffer.addChar buf (b 0w16);
      Buffer.addChar buf (b 0w8);  Buffer.addChar buf (b 0w0)
    end

  fun put16 buf n =
    let
      val w = Word32.fromInt n
      fun b sh = Char.chr (Word32.toInt (Word32.andb (Word32.>> (w, sh), 0wxFF)))
    in
      Buffer.addChar buf (b 0w8); Buffer.addChar buf (b 0w0)
    end

  (* n outside the signed 16-bit range would be silently wrapped *)
  fun putI16 buf n =
    if n < ~32768 orelse n > 32767 then raise Encode "value does not fit in 16 bits"
    else put16 buf n

  (* element counts are unsigned *)
  fun putCount buf xs =
    let val n = List.length xs in
      if n > 65535 then raise Encode "more than 65535 elements" else put16 buf n
    end

  (* a NUL inside the string would end it early and change the message *)
  fun putCStr buf s =
    if Char.contains s #"\000" then raise Encode "NUL inside a string"
    else (Buffer.addString buf s; Buffer.addChar buf #"\000")

  fun putValue buf NONE = put32 buf ~1
    | putValue buf (SOME v) = (put32 buf (String.size v); Buffer.addString buf v)

  (* ------------------------------------------------------------------ *)
  (* Body builders (the part after type byte + length).                 *)
  (* ------------------------------------------------------------------ *)
  fun authBody ar =
    Buffer.build (fn b =>
      case ar of
          AuthOk                  => put32 b 0
        | AuthCleartextPassword   => put32 b 3
        | AuthMD5Password salt    =>
            if String.size salt <> 4 then raise Encode "MD5 salt is not 4 bytes"
            else (put32 b 5; Buffer.addString b salt)
        | AuthOther (code, raw)   => (put32 b code; Buffer.addString b raw))

  fun noticeBody fields =
    Buffer.build (fn b =>
      (List.app
         (fn (#"\000", _) => raise Encode "NUL notice field code"
           | (c, v) => (Buffer.addChar b c; putCStr b v))
         fields;
       Buffer.addChar b #"\000"))

  fun putParams b params =
    (List.app
       (fn ("", _) => raise Encode "empty startup parameter name"
         | (k, v) => (putCStr b k; putCStr b v))
       params;
     Buffer.addChar b #"\000")

  fun putBind b ({ portal, statement, paramFormats, params, resultFormats } : bindRequest) =
    let
      val nFmt = List.length paramFormats
      val () =
        if nFmt <= 1 orelse nFmt = List.length params then ()
        else raise Encode "Bind: need 0, 1 or one format per parameter"
    in
      putCStr b portal; putCStr b statement;
      putCount b paramFormats; List.app (putI16 b) paramFormats;
      putCount b params; List.app (putValue b) params;
      putCount b resultFormats; List.app (putI16 b) resultFormats
    end

  fun bodyOf msg =
    case msg of
        StartupMessage params =>
          Buffer.build (fn b =>
            (put32 b protocolVersion; putParams b params))
      | PasswordMessage p => Buffer.build (fn b => putCStr b p)
      | Query q           => Buffer.build (fn b => putCStr b q)
      | Parse { name, query, paramTypes } =>
          Buffer.build (fn b =>
            (putCStr b name; putCStr b query;
             putCount b paramTypes;
             List.app (fn t => put32 b t) paramTypes))
      | Bind { portal, statement, params } =>
          Buffer.build (fn b =>
            putBind b { portal = portal, statement = statement, params = params,
                        paramFormats = [], resultFormats = [] })  (* none = all text *)
      | Describe { kind, name } =>
          if kind <> #"S" andalso kind <> #"P"
          then raise Encode "Describe: kind is neither S nor P"
          else Buffer.build (fn b => (Buffer.addChar b kind; putCStr b name))
      | Execute { portal, maxRows } =>
          Buffer.build (fn b => (putCStr b portal; put32 b maxRows))
      | Sync      => ""
      | Flush     => ""
      | Terminate => ""
      | Authentication ar => authBody ar
      | ParameterStatus (k, v) => Buffer.build (fn b => (putCStr b k; putCStr b v))
      | BackendKeyData { pid, key } => Buffer.build (fn b => (put32 b pid; put32 b key))
      | RowDescription fields =>
          Buffer.build (fn b =>
            (putCount b fields;
             List.app (fn (fd : fieldDesc) =>
               (putCStr b (#name fd); put32 b (#tableOid fd);
                putI16 b (#columnAttr fd); put32 b (#typeOid fd);
                putI16 b (#typeSize fd); put32 b (#typeMod fd);
                putI16 b (#formatCode fd))) fields))
      | DataRow cols =>
          Buffer.build (fn b =>
            (putCount b cols; List.app (putValue b) cols))
      | CommandComplete tag => Buffer.build (fn b => putCStr b tag)
      | EmptyQueryResponse  => ""
      | ReadyForQuery st    => String.str st
      | ParseComplete       => ""
      | BindComplete        => ""
      | NoData              => ""
      | ErrorResponse fs    => noticeBody fs
      | NoticeResponse fs   => noticeBody fs
      | Unknown (#"\000", _) => raise Encode "NUL type byte"
      | Unknown (_, raw)    => raw

  (* The leading type byte, or NONE for the untagged StartupMessage. *)
  fun typeByte msg =
    case msg of
        StartupMessage _    => NONE
      | PasswordMessage _   => SOME #"p"
      | Query _             => SOME #"Q"
      | Parse _             => SOME #"P"
      | Bind _              => SOME #"B"
      | Describe _          => SOME #"D"
      | Execute _           => SOME #"E"
      | Sync                => SOME #"S"
      | Flush               => SOME #"H"
      | Terminate           => SOME #"X"
      | Authentication _    => SOME #"R"
      | ParameterStatus _   => SOME #"S"  (* backend; encoded only by servers *)
      | BackendKeyData _    => SOME #"K"
      | RowDescription _    => SOME #"T"
      | DataRow _           => SOME #"D"  (* backend variant *)
      | CommandComplete _   => SOME #"C"
      | EmptyQueryResponse  => SOME #"I"
      | ReadyForQuery _     => SOME #"Z"
      | ParseComplete       => SOME #"1"
      | BindComplete        => SOME #"2"
      | NoData              => SOME #"n"
      | ErrorResponse _     => SOME #"E"  (* backend variant *)
      | NoticeResponse _    => SOME #"N"
      | Unknown (c, _)      => SOME c

  fun encode msg =
    let
      val body = bodyOf msg
      val lenField =
        Buffer.build (fn b => put32 b (4 + String.size body))
    in
      case typeByte msg of
          NONE   => lenField ^ body
        | SOME c => String.str c ^ lenField ^ body
    end

  (* ------------------------------------------------------------------ *)
  (* Decoding: a reader over one frame body.                            *)
  (* ------------------------------------------------------------------ *)
  (* The body of one frame is s[lo..hi).  Every read checks `hi`, so a short
     body can neither run off the buffer nor eat into the next message. *)
  type frame = { tag : char option, s : string, lo : int, hi : int }
  type reader = { tag : char option, s : string, pos : int ref, hi : int }

  fun malformed tag reason = raise Malformed { tag = tag, reason = reason }

  (* Consume n bytes, returning the offset of the first. *)
  fun take ({ tag, pos, hi, ... } : reader) n =
    let val p = !pos in
      if hi - p < n then malformed tag "body too short"
      else (pos := p + n; p)
    end

  fun atEnd ({ pos, hi, ... } : reader) = !pos >= hi
  fun byteAt ({ s, ... } : reader) i = Char.ord (String.sub (s, i))

  fun getChar (r : reader) = String.sub (#s r, take r 1)

  fun getU16 r =
    let val p = take r 2 in byteAt r p * 256 + byteAt r (p + 1) end

  fun getI16 r =
    let val v = getU16 r in if v >= 32768 then v - 65536 else v end

  fun getI32 r =
    let
      val p = take r 4
      fun byte j = Word32.fromInt (byteAt r (p + j))
      val w = Word32.orb (Word32.<< (byte 0, 0w24),
              Word32.orb (Word32.<< (byte 1, 0w16),
              Word32.orb (Word32.<< (byte 2, 0w8), byte 3)))
    in Word32.toIntX w end

  fun getBytes (r : reader) n = String.substring (#s r, take r n, n)
  fun getRest (r : reader) = getBytes r (#hi r - !(#pos r))

  fun getCStr (r as { tag, s, pos, hi } : reader) =
    let
      fun scan i =
        if i >= hi then malformed tag "unterminated string"
        else if String.sub (s, i) = #"\000" then i
        else scan (i + 1)
      val v = getBytes r (scan (!pos) - !pos)
    in ignore (take r 1); v end

  (* n items, left to right *)
  fun getMany r n item =
    let fun go (i, acc) = if i >= n then List.rev acc else go (i + 1, item r :: acc)
    in go (0, []) end

  (* items up to a terminating zero byte *)
  fun getUntilNul (r : reader) item =
    let
      fun go acc =
        if atEnd r then malformed (#tag r) "missing list terminator"
        else if byteAt r (!(#pos r)) = 0 then (ignore (take r 1); List.rev acc)
        else go (item r :: acc)
    in go [] end

  (* Int32 length + bytes; length -1 is NULL *)
  fun getValue (r : reader) =
    let val len = getI32 r in
      if len = ~1 then NONE
      else if len < 0 then malformed (#tag r) "negative value length"
      else SOME (getBytes r len)
    end

  (* Run a body parser over a whole frame; it must consume every byte. *)
  fun parse ({ tag, s, lo, hi } : frame) p =
    let
      val r = { tag = tag, s = s, pos = ref lo, hi = hi }
      val v = p r
    in
      if atEnd r then v else malformed tag "trailing bytes in body"
    end

  (* A frame handed to the caller unparsed. *)
  fun unknown ({ tag, s, lo, hi } : frame) =
    Unknown (Option.getOpt (tag, #"\000"), String.substring (s, lo, hi - lo))

  (* ------------------------------------------------------------------ *)
  (* Body parsers, one per message layout.                              *)
  (* ------------------------------------------------------------------ *)
  fun pParse r =
    let
      val name = getCStr r
      val query = getCStr r
      val n = getU16 r
    in Parse { name = name, query = query, paramTypes = getMany r n getI32 } end

  fun pBind r =
    let
      val portal = getCStr r
      val statement = getCStr r
      val nFmt = getU16 r
      val paramFormats = getMany r nFmt getI16
      val nParams = getU16 r
      val params = getMany r nParams getValue
      val nRes = getU16 r
      val resultFormats = getMany r nRes getI16
    in
      { portal = portal, statement = statement, paramFormats = paramFormats,
        params = params, resultFormats = resultFormats }
    end

  fun pDescribe (r : reader) =
    let
      val kind = getChar r
      val () = if kind = #"S" orelse kind = #"P" then ()
               else malformed (#tag r) "kind is neither S nor P"
    in Describe { kind = kind, name = getCStr r } end

  fun pExecute r =
    let val portal = getCStr r
    in Execute { portal = portal, maxRows = getI32 r } end

  fun pAuth r =
    let val code = getI32 r in
      Authentication
        (case code of
             0 => AuthOk
           | 3 => AuthCleartextPassword
           | 5 => AuthMD5Password (getBytes r 4)
           | _ => AuthOther (code, getRest r))
    end

  fun pParameterStatus r =
    let val k = getCStr r in ParameterStatus (k, getCStr r) end

  fun pKeyData r =
    let val pid = getI32 r in BackendKeyData { pid = pid, key = getI32 r } end

  (* Protocol 3.2 allows keys longer than the 4 bytes `key` can hold; hand such
     a message over whole. *)
  fun keyData (frame as { lo, hi, ... } : frame) =
    if hi - lo > 8 then unknown frame else parse frame pKeyData

  fun pField r : fieldDesc =
    let
      val name = getCStr r
      val tableOid = getI32 r
      val columnAttr = getI16 r
      val typeOid = getI32 r
      val typeSize = getI16 r
      val typeMod = getI32 r
      val formatCode = getI16 r
    in
      { name = name, tableOid = tableOid, columnAttr = columnAttr
      , typeOid = typeOid, typeSize = typeSize, typeMod = typeMod
      , formatCode = formatCode }
    end

  fun pRowDescription r = RowDescription (getMany r (getU16 r) pField)
  fun pDataRow r = DataRow (getMany r (getU16 r) getValue)

  fun pNotice r = getUntilNul r (fn r => let val c = getChar r in (c, getCStr r) end)

  (* A Bind that asks for a non-text format does not fit the `Bind`
     constructor; hand it over whole rather than drop the formats. *)
  fun bindMessage frame =
    let
      val { portal, statement, paramFormats, params, resultFormats } = parse frame pBind
      val allText = List.all (fn f => f = 0)
    in
      if allText paramFormats andalso allText resultFormats
      then Bind { portal = portal, statement = statement, params = params }
      else unknown frame
    end

  (* A `p` body that is one string is a password; anything else is a SASL or
     GSS response, which this codec does not model. *)
  fun passwordMessage frame =
    parse frame (PasswordMessage o getCStr) handle Malformed _ => unknown frame

  fun empty msg frame = parse frame (fn _ => msg)

  fun frontendBody tag frame =
    case tag of
        #"Q" => parse frame (Query o getCStr)
      | #"p" => passwordMessage frame
      | #"P" => parse frame pParse
      | #"B" => bindMessage frame
      | #"D" => parse frame pDescribe
      | #"E" => parse frame pExecute
      | #"S" => empty Sync frame
      | #"H" => empty Flush frame
      | #"X" => empty Terminate frame
      | _    => unknown frame

  fun backendBody tag frame =
    case tag of
        #"R" => parse frame pAuth
      | #"S" => parse frame pParameterStatus
      | #"K" => keyData frame
      | #"T" => parse frame pRowDescription
      | #"D" => parse frame pDataRow
      | #"C" => parse frame (CommandComplete o getCStr)
      | #"I" => empty EmptyQueryResponse frame
      | #"Z" => parse frame (ReadyForQuery o getChar)
      | #"1" => empty ParseComplete frame
      | #"2" => empty BindComplete frame
      | #"n" => empty NoData frame
      | #"E" => parse frame (ErrorResponse o pNotice)
      | #"N" => parse frame (NoticeResponse o pNotice)
      | _    => unknown frame

  (* An Execute with a large row limit can have the shape of an ErrorResponse,
     but not with letters as field codes, which are all that servers send. *)
  fun errorOrExecute frame =
    let
      val fields = parse frame pNotice
    in
      if List.all (fn (c, _) => Char.isAlpha c) fields then ErrorResponse fields
      else parse frame pExecute handle Malformed _ => ErrorResponse fields
    end
    handle Malformed _ => parse frame pExecute

  (* `decode` is not told who sent the bytes, so for a type byte used by both
     sides it goes by the shape of the body. *)
  fun eitherBody tag (frame as { lo, hi, ... } : frame) =
    case tag of
        #"E" => errorOrExecute frame
      | #"D" => (frontendBody tag frame handle Malformed _ => backendBody tag frame)
      | #"S" => if hi = lo then Sync else backendBody tag frame
      | #"H" => if hi = lo then Flush else unknown frame
      | _ =>
          if Char.contains "QpPBX" tag then frontendBody tag frame
          else backendBody tag frame

  (* ------------------------------------------------------------------ *)
  (* Untagged packets that open a connection.                           *)
  (* ------------------------------------------------------------------ *)
  (* These three codes sit where the protocol version would be. *)
  val requestMajor = 1234
  val cancelMinor = 5678
  val sslMinor = 5679
  val gssMinor = 5680

  fun pStartup r =
    let
      val major = getU16 r
      val minor = getU16 r
    in
      if major <> requestMajor then
        Startup { major = major, minor = minor,
                  params = getUntilNul r (fn r => let val k = getCStr r in (k, getCStr r) end) }
      else if minor = sslMinor then SSLRequest
      else if minor = gssMinor then GSSENCRequest
      else if minor = cancelMinor then
        let
          val pid = getI32 r
          val key = getRest r
        in
          if String.size key < 4 then malformed NONE "cancel key too short"
          else CancelRequest { pid = pid, key = key }
        end
      else malformed NONE "unknown request code"
    end

  fun decodeStartup s =
    let val n = String.size s in
      if n < 4 then NONE
      else
        let val len = getI32 { tag = NONE, s = s, pos = ref 0, hi = 4 } in
          if len < 8 then malformed NONE "length field < 8"
          else if n < len then NONE
          else SOME (parse { tag = NONE, s = s, lo = 4, hi = len } pStartup, len)
        end
    end

  fun encodeStartup packet =
    let
      fun u16 b n =
        if n < 0 orelse n > 65535 then raise Encode "protocol version out of range"
        else put16 b n
      fun code b (major, minor) = (u16 b major; u16 b minor)
      val body =
        Buffer.build (fn b =>
          case packet of
              Startup { major, minor, params } =>
                if major = requestMajor then raise Encode "protocol version out of range"
                else (code b (major, minor); putParams b params)
            | SSLRequest => code b (requestMajor, sslMinor)
            | GSSENCRequest => code b (requestMajor, gssMinor)
            | CancelRequest { pid, key } =>
                if String.size key < 4 then raise Encode "cancel key too short"
                else (code b (requestMajor, cancelMinor); put32 b pid;
                      Buffer.addString b key))
    in
      Buffer.build (fn b => (put32 b (4 + String.size body); Buffer.addString b body))
    end

  (* ------------------------------------------------------------------ *)
  (* Framing.                                                           *)
  (* ------------------------------------------------------------------ *)
  (* One tagged message from the front of s.  `len` counts itself + body but not
     the type byte; it is compared without adding to it, since it may be the
     largest int. *)
  fun decodeTagged { body, maxFrame, shortLength } s =
    let val n = String.size s in
      if n < 5 then NONE
      else
        let
          val tag = String.sub (s, 0)
          val len = getI32 { tag = SOME tag, s = s, pos = ref 1, hi = 5 }
          val tooLong = case maxFrame of NONE => false | SOME m => len >= m
        in
          if len < 4 then raise shortLength tag
          else if tooLong then malformed (SOME tag) "frame longer than maxFrame"
          else if n - 1 < len then NONE
          else SOME (body tag { tag = SOME tag, s = s, lo = 5, hi = 1 + len }, 1 + len)
        end
    end

  fun decodeSide (side, maxFrame) =
    decodeTagged
      { body = case side of Frontend => frontendBody | Backend => backendBody
      , maxFrame = maxFrame
      , shortLength = fn tag => Malformed { tag = SOME tag, reason = "length field < 4" } }

  fun decodeFrom side = decodeSide (side, NONE)
  fun decodeWith { side, maxFrame } = decodeSide (side, SOME maxFrame)

  (* No type byte is NUL, and the length of a startup packet is far below 2^24,
     so the first byte alone tells an untagged packet from a tagged message. *)
  fun decode s =
    if String.size s > 0 andalso String.sub (s, 0) = #"\000" then
      case decodeStartup s of
          NONE => NONE
        | SOME (Startup { major = 3, minor = 0, params }, used) =>
            SOME (StartupMessage params, used)
        | SOME _ => malformed NONE "not a 3.0 startup message: use decodeStartup"
    else
      decodeTagged
        { body = eitherBody
        , maxFrame = NONE
        , shortLength = fn _ => Fail "Pg.decode: length field < 4" } s

  fun decodeAllBy decodeOne s =
    let
      fun loop (off, acc) =
        if off >= String.size s then (List.rev acc, 0)
        else
          case decodeOne (String.extract (s, off, NONE)) of
              NONE => (List.rev acc, String.size s - off)
            | SOME (m, used) => loop (off + used, m :: acc)
    in loop (0, []) end

  fun decodeAll s = decodeAllBy decode s
  fun decodeAllFrom side = decodeAllBy (decodeFrom side)

  (* ------------------------------------------------------------------ *)
  (* Bind with format codes.                                            *)
  (* ------------------------------------------------------------------ *)
  fun bindWithFormats bind = Unknown (#"B", Buffer.build (fn b => putBind b bind))

  fun bindFormats msg =
    case msg of
        Bind { portal, statement, params } =>
          SOME { portal = portal, statement = statement, paramFormats = [],
                 params = params, resultFormats = [] }
      | Unknown (#"B", raw) =>
          (SOME (parse { tag = SOME #"B", s = raw, lo = 0, hi = String.size raw } pBind)
           handle Malformed _ => NONE)
      | _ => NONE

  fun startup { user, database } =
    StartupMessage
      (("user", user)
       :: (case database of NONE => [] | SOME d => [("database", d)]))

  fun noticeField fields c =
    case List.find (fn (k, _) => k = c) fields of
        NONE => NONE
      | SOME (_, v) => SOME v

  fun md5Password _ = raise Fail "md5Password: out of scope (no vendored MD5)"
end

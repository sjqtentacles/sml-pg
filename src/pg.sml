(* pg.sml

   PostgreSQL wire-protocol v3 codec. See pg.sig for the framing and scope.

   Integer framing is big-endian: Int32 for lengths/oids, Int16 for counts.
   Strings inside bodies are NUL-terminated ("cstrings"); byte-counted column
   values in DataRow are length-prefixed with an Int32 (length -1 = NULL).

   We build bodies with the vendored Buffer (no O(n^2) concatenation) and frame
   them with a 1-byte type code plus an Int32 length that counts itself + body
   (but not the type byte). Decoding mirrors this exactly and is total: it
   returns NONE on truncation so a caller can stream messages out of a buffer. *)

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

  fun putCStr buf s = (Buffer.addString buf s; Buffer.addChar buf #"\000")

  (* ------------------------------------------------------------------ *)
  (* Body builders (the part after type byte + length).                 *)
  (* ------------------------------------------------------------------ *)
  fun authBody ar =
    Buffer.build (fn b =>
      case ar of
          AuthOk                  => put32 b 0
        | AuthCleartextPassword   => put32 b 3
        | AuthMD5Password salt    => (put32 b 5; Buffer.addString b salt)
        | AuthOther (code, raw)   => (put32 b code; Buffer.addString b raw))

  fun noticeBody fields =
    Buffer.build (fn b =>
      (List.app (fn (c, v) => (Buffer.addChar b c; putCStr b v)) fields;
       Buffer.addChar b #"\000"))

  fun bodyOf msg =
    case msg of
        StartupMessage params =>
          Buffer.build (fn b =>
            (put32 b protocolVersion;
             List.app (fn (k, v) => (putCStr b k; putCStr b v)) params;
             Buffer.addChar b #"\000"))
      | PasswordMessage p => Buffer.build (fn b => putCStr b p)
      | Query q           => Buffer.build (fn b => putCStr b q)
      | Parse { name, query, paramTypes } =>
          Buffer.build (fn b =>
            (putCStr b name; putCStr b query;
             put16 b (List.length paramTypes);
             List.app (fn t => put32 b t) paramTypes))
      | Bind { portal, statement, params } =>
          Buffer.build (fn b =>
            (putCStr b portal; putCStr b statement;
             put16 b 0;                       (* parameter format codes: none = all text *)
             put16 b (List.length params);
             List.app (fn NONE => put32 b ~1
                        | SOME v => (put32 b (String.size v); Buffer.addString b v))
                      params;
             put16 b 0))                       (* result format codes: none = all text *)
      | Describe { kind, name } =>
          Buffer.build (fn b => (Buffer.addChar b kind; putCStr b name))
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
            (put16 b (List.length fields);
             List.app (fn (fd : fieldDesc) =>
               (putCStr b (#name fd); put32 b (#tableOid fd);
                put16 b (#columnAttr fd); put32 b (#typeOid fd);
                put16 b (#typeSize fd); put32 b (#typeMod fd);
                put16 b (#formatCode fd))) fields))
      | DataRow cols =>
          Buffer.build (fn b =>
            (put16 b (List.length cols);
             List.app (fn NONE => put32 b ~1
                        | SOME v => (put32 b (String.size v); Buffer.addString b v))
                      cols))
      | CommandComplete tag => Buffer.build (fn b => putCStr b tag)
      | EmptyQueryResponse  => ""
      | ReadyForQuery st    => String.str st
      | ParseComplete       => ""
      | BindComplete        => ""
      | NoData              => ""
      | ErrorResponse fs    => noticeBody fs
      | NoticeResponse fs   => noticeBody fs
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
  (* Decoding helpers over a string + offset.                           *)
  (* ------------------------------------------------------------------ *)
  fun get32 (s, off) =
    let
      fun byte j = Word32.fromInt (Char.ord (String.sub (s, off + j)))
      val w = Word32.orb (Word32.<< (byte 0, 0w24),
              Word32.orb (Word32.<< (byte 1, 0w16),
              Word32.orb (Word32.<< (byte 2, 0w8), byte 3)))
      (* interpret as signed 32-bit *)
      val n = Word32.toIntX w
    in n end

  fun get16 (s, off) =
    let
      val hi = Char.ord (String.sub (s, off))
      val lo = Char.ord (String.sub (s, off + 1))
      val v = hi * 256 + lo
    in if v >= 32768 then v - 65536 else v end

  (* Read a NUL-terminated string starting at off within s[..hi). Returns
     (string, offset just past the NUL). Raises Subscript if no NUL before hi. *)
  fun getCStr (s, off, hi) =
    let
      fun scan i = if i >= hi then raise Subscript
                   else if String.sub (s, i) = #"\000" then i
                   else scan (i + 1)
      val nul = scan off
    in (String.substring (s, off, nul - off), nul + 1) end

  (* Parse a body (a substring s[lo..hi)) given the type byte into a message. *)
  fun parseBody (tb : char option, s, lo, hi) =
    let
      val bodyLen = hi - lo
      fun bodyStr () = String.substring (s, lo, bodyLen)
    in
      case tb of
          NONE =>
            (* StartupMessage: Int32 version then key/value cstrings, zero-terminated *)
            let
              fun loop (off, acc) =
                if off >= hi then List.rev acc
                else if String.sub (s, off) = #"\000" then List.rev acc
                else
                  let val (k, o1) = getCStr (s, off, hi)
                      val (v, o2) = getCStr (s, o1, hi)
                  in loop (o2, (k, v) :: acc) end
            in StartupMessage (loop (lo + 4, [])) end
        | SOME #"Q" => let val (q, _) = getCStr (s, lo, hi) in Query q end
        | SOME #"p" => let val (p, _) = getCStr (s, lo, hi) in PasswordMessage p end
        | SOME #"P" =>
            let
              val (name, o1) = getCStr (s, lo, hi)
              val (query, o2) = getCStr (s, o1, hi)
              val nParams = get16 (s, o2)
              fun rd (i, off, acc) =
                if i >= nParams then List.rev acc
                else rd (i + 1, off + 4, get32 (s, off) :: acc)
            in Parse { name = name, query = query, paramTypes = rd (0, o2 + 2, []) } end
        | SOME #"B" =>
            let
              val (portal, o1) = getCStr (s, lo, hi)
              val (stmt, o2)   = getCStr (s, o1, hi)
              val nFmt = get16 (s, o2)
              val o3 = o2 + 2 + 2 * nFmt
              val nParams = get16 (s, o3)
              fun rd (i, off, acc) =
                if i >= nParams then (List.rev acc, off)
                else
                  let val len = get32 (s, off) in
                    if len < 0 then rd (i + 1, off + 4, NONE :: acc)
                    else rd (i + 1, off + 4 + len,
                             SOME (String.substring (s, off + 4, len)) :: acc)
                  end
              val (params, _) = rd (0, o3 + 2, [])
            in Bind { portal = portal, statement = stmt, params = params } end
        | SOME #"E" =>
            (* Ambiguous type byte: frontend Execute vs backend ErrorResponse.
               Disambiguate by structure: Execute is cstring + Int32 (so the
               body ends exactly one cstring + 4 bytes); ErrorResponse is a
               sequence of (byte, cstring) pairs ending with a zero byte. We
               try Execute first and fall back to ErrorResponse. *)
            (let
               val (portal, o1) = getCStr (s, lo, hi)
             in
               if o1 + 4 = hi then
                 Execute { portal = portal, maxRows = get32 (s, o1) }
               else raise Subscript
             end
             handle _ =>
               let
                 fun loop (off, acc) =
                   if off >= hi then List.rev acc
                   else if String.sub (s, off) = #"\000" then List.rev acc
                   else
                     let val c = String.sub (s, off)
                         val (v, o1) = getCStr (s, off + 1, hi)
                     in loop (o1, (c, v) :: acc) end
               in ErrorResponse (loop (lo, [])) end)
        | SOME #"D" =>
            (* Ambiguous: frontend Describe (kind char + cstring) vs backend
               DataRow (Int16 count + columns). Describe bodies are tiny and
               start with #"S" or #"P"; DataRow starts with a 2-byte count.
               Try Describe shape first. *)
            (let
               val kind = String.sub (s, lo)
             in
               if (kind = #"S" orelse kind = #"P") then
                 let val (nm, o1) = getCStr (s, lo + 1, hi)
                 in if o1 = hi then Describe { kind = kind, name = nm }
                    else raise Subscript end
               else raise Subscript
             end
             handle _ =>
               let
                 val nCols = get16 (s, lo)
                 fun rd (i, off, acc) =
                   if i >= nCols then List.rev acc
                   else
                     let val len = get32 (s, off) in
                       if len < 0 then rd (i + 1, off + 4, NONE :: acc)
                       else rd (i + 1, off + 4 + len,
                                SOME (String.substring (s, off + 4, len)) :: acc)
                     end
               in DataRow (rd (0, lo + 2, [])) end)
        | SOME #"S" =>
            (* Ambiguous: frontend Sync (empty body) vs backend ParameterStatus
               (two cstrings). Empty body => Sync. *)
            if bodyLen = 0 then Sync
            else
              let val (k, o1) = getCStr (s, lo, hi)
                  val (v, _)  = getCStr (s, o1, hi)
              in ParameterStatus (k, v) end
        | SOME #"H" => Flush
        | SOME #"X" => Terminate
        | SOME #"R" =>
            let
              val code = get32 (s, lo)
              val rest = if hi > lo + 4
                         then String.substring (s, lo + 4, hi - lo - 4) else ""
            in
              Authentication
                (case code of
                     0 => AuthOk
                   | 3 => AuthCleartextPassword
                   | 5 => AuthMD5Password rest
                   | _ => AuthOther (code, rest))
            end
        | SOME #"K" =>
            BackendKeyData { pid = get32 (s, lo), key = get32 (s, lo + 4) }
        | SOME #"T" =>
            let
              val n = get16 (s, lo)
              fun rd (i, off, acc) =
                if i >= n then List.rev acc
                else
                  let
                    val (name, o1) = getCStr (s, off, hi)
                    val tableOid = get32 (s, o1)
                    val columnAttr = get16 (s, o1 + 4)
                    val typeOid = get32 (s, o1 + 6)
                    val typeSize = get16 (s, o1 + 10)
                    val typeMod = get32 (s, o1 + 12)
                    val formatCode = get16 (s, o1 + 16)
                    val fd = { name = name, tableOid = tableOid, columnAttr = columnAttr
                             , typeOid = typeOid, typeSize = typeSize, typeMod = typeMod
                             , formatCode = formatCode }
                  in rd (i + 1, o1 + 18, fd :: acc) end
            in RowDescription (rd (0, lo + 2, [])) end
        | SOME #"C" => let val (tag, _) = getCStr (s, lo, hi) in CommandComplete tag end
        | SOME #"I" => EmptyQueryResponse
        | SOME #"Z" => ReadyForQuery (String.sub (s, lo))
        | SOME #"1" => ParseComplete
        | SOME #"2" => BindComplete
        | SOME #"n" => NoData
        | SOME #"N" =>
            let
              fun loop (off, acc) =
                if off >= hi then List.rev acc
                else if String.sub (s, off) = #"\000" then List.rev acc
                else
                  let val c = String.sub (s, off)
                      val (v, o1) = getCStr (s, off + 1, hi)
                  in loop (o1, (c, v) :: acc) end
            in NoticeResponse (loop (lo, [])) end
        | SOME c => Unknown (c, bodyStr ())
    end

  fun decode s =
    let val n = String.size s in
      if n = 0 then NONE
      else
        let
          (* Detect untagged StartupMessage: first byte cannot be a printable
             type code AND the first Int32 (the length) is plausible while the
             following Int32 equals the protocol version. We rely on the simpler
             rule used in practice: if there are >= 8 bytes and bytes[4..7] form
             the protocol version, treat it as a StartupMessage. Otherwise a
             leading type byte is present. *)
          val looksStartup =
            n >= 8 andalso get32 (s, 4) = protocolVersion
        in
          if looksStartup then
            (if n < 4 then NONE
             else
               let val len = get32 (s, 0) in
                 if len < 8 orelse n < len then NONE
                 else SOME (parseBody (NONE, s, 4, len), len)
               end)
          else
            (* Tagged message: type byte + Int32 length + body. *)
            if n < 5 then NONE
            else
              let
                val tb  = String.sub (s, 0)
                val len = get32 (s, 1)   (* counts itself + body, not type byte *)
              in
                if len < 4 then raise Fail "Pg.decode: length field < 4"
                else
                  let val total = 1 + len in
                    if n < total then NONE
                    else SOME (parseBody (SOME tb, s, 5, 1 + len), total)
                  end
              end
        end
    end

  fun decodeAll s =
    let
      fun loop (off, acc) =
        if off >= String.size s then (List.rev acc, 0)
        else
          case decode (String.extract (s, off, NONE)) of
              NONE => (List.rev acc, String.size s - off)
            | SOME (m, used) => loop (off + used, m :: acc)
    in loop (0, []) end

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

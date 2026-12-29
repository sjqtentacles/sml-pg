(* test.sml — tests for sml-pg (PostgreSQL wire-protocol v3 codec). *)

structure Tests =
struct
  open Harness
  structure P = Pg

  (* Round-trip: encode then decode should recover the message and consume the
     whole encoded string. Equality is checked by re-encoding both. *)
  fun roundtrips name msg =
    let
      val bytes = P.encode msg
    in
      check name
        (case P.decode bytes of
             NONE => false
           | SOME (m', used) =>
               used = String.size bytes andalso P.encode m' = bytes)
    end

  fun hexByte c =
    let val s = String.map Char.toLower (Int.fmt StringCvt.HEX (Char.ord c))
    in if String.size s = 1 then "0" ^ s else s end
  fun hex s = String.concatWith " " (List.map hexByte (String.explode s))

  fun run () =
    let
      (* ---- 1. round-trips for each message kind -------------------- *)
      val () = section "round-trips"
      val () = roundtrips "StartupMessage"
                 (P.StartupMessage [("user","alice"),("database","db")])
      val () = roundtrips "startup helper"
                 (P.startup { user = "bob", database = SOME "shop" })
      val () = roundtrips "startup no db"
                 (P.startup { user = "bob", database = NONE })
      val () = roundtrips "Query" (P.Query "SELECT 1")
      val () = roundtrips "PasswordMessage" (P.PasswordMessage "secret")
      val () = roundtrips "Parse"
                 (P.Parse { name = "s1", query = "SELECT $1", paramTypes = [23] })
      val () = roundtrips "Bind"
                 (P.Bind { portal = "", statement = "s1",
                           params = [SOME "42", NONE] })
      val () = roundtrips "Describe statement"
                 (P.Describe { kind = #"S", name = "s1" })
      val () = roundtrips "Execute"
                 (P.Execute { portal = "", maxRows = 0 })
      val () = roundtrips "Sync" P.Sync
      val () = roundtrips "Flush" P.Flush
      val () = roundtrips "Terminate" P.Terminate
      val () = roundtrips "Authentication Ok" (P.Authentication P.AuthOk)
      val () = roundtrips "Authentication Cleartext"
                 (P.Authentication P.AuthCleartextPassword)
      val () = roundtrips "Authentication MD5"
                 (P.Authentication (P.AuthMD5Password "\001\002\003\004"))
      val () = roundtrips "ParameterStatus"
                 (P.ParameterStatus ("server_version", "16.0"))
      val () = roundtrips "BackendKeyData"
                 (P.BackendKeyData { pid = 1234, key = 5678 })
      val () = roundtrips "CommandComplete" (P.CommandComplete "SELECT 3")
      val () = roundtrips "EmptyQueryResponse" P.EmptyQueryResponse
      val () = roundtrips "ReadyForQuery" (P.ReadyForQuery #"I")
      val () = roundtrips "ParseComplete" P.ParseComplete
      val () = roundtrips "BindComplete" P.BindComplete
      val () = roundtrips "NoData" P.NoData
      val () = roundtrips "ErrorResponse"
                 (P.ErrorResponse [(#"S","ERROR"),(#"C","42P01"),(#"M","no table")])
      val () = roundtrips "NoticeResponse"
                 (P.NoticeResponse [(#"S","NOTICE"),(#"M","hi")])

      (* ---- 2. multi-field RowDescription / DataRow ----------------- *)
      val () = section "row description / data row"
      val fd1 = { name = "id", tableOid = 16384, columnAttr = 1,
                  typeOid = 23, typeSize = 4, typeMod = ~1, formatCode = 0 }
      val fd2 = { name = "name", tableOid = 16384, columnAttr = 2,
                  typeOid = 25, typeSize = ~1, typeMod = ~1, formatCode = 0 }
      val () = roundtrips "RowDescription 2 fields" (P.RowDescription [fd1, fd2])
      val () = roundtrips "DataRow with NULL"
                 (P.DataRow [SOME "7", NONE, SOME "alice"])
      val () =
        check "RowDescription decodes to 2 fields"
        (case P.decode (P.encode (P.RowDescription [fd1, fd2])) of
            SOME (P.RowDescription [g1, g2], _) =>
              #name g1 = "id" andalso #typeOid g1 = 23 andalso #typeSize g2 = ~1
          | _ => false)
      val () =
        check "DataRow NULL column preserved"
        (case P.decode (P.encode (P.DataRow [SOME "7", NONE, SOME "x"])) of
            SOME (P.DataRow [SOME "7", NONE, SOME "x"], _) => true
          | _ => false)

      (* ---- 3. exact byte layouts ----------------------------------- *)
      val () = section "exact byte layout"
      (* Query "SELECT 1": 'Q' | len=4+9 | "SELECT 1\0"  (len=13=0x0D) *)
      val qBytes = P.encode (P.Query "SELECT 1")
      val () = checkString "Query byte layout"
                 ("51 00 00 00 0d 53 45 4c 45 43 54 20 31 00", hex qBytes)
      (* ReadyForQuery 'I': 'Z' | len=5 | 'I' *)
      val () = checkString "ReadyForQuery byte layout"
                 ("5a 00 00 00 05 49", hex (P.encode (P.ReadyForQuery #"I")))
      (* StartupMessage {user=u}: len | 00 03 00 00 | "user\0u\0" \0 *)
      val sBytes = P.encode (P.startup { user = "u", database = NONE })
      val () = checkString "StartupMessage byte layout"
                 ("00 00 00 10 00 03 00 00 75 73 65 72 00 75 00 00", hex sBytes)

      (* ---- 4. truncation returns NONE ------------------------------ *)
      val () = section "truncation"
      val () = checkBool "empty buffer -> NONE" (true, P.decode "" = NONE)
      val () = checkBool "partial header -> NONE"
                 (true, P.decode (String.substring (qBytes, 0, 3)) = NONE)
      val () = checkBool "header but short body -> NONE"
                 (true, P.decode (String.substring (qBytes, 0, 8)) = NONE)
      val () = checkBool "startup short -> NONE"
                 (true, P.decode (String.substring (sBytes, 0, 10)) = NONE)

      (* ---- 5. streaming: consume successive messages --------------- *)
      val () = section "streaming"
      val stream = P.encode (P.Authentication P.AuthOk)
                 ^ P.encode (P.ParameterStatus ("client_encoding","UTF8"))
                 ^ P.encode (P.BackendKeyData { pid = 1, key = 2 })
                 ^ P.encode (P.ReadyForQuery #"I")
      val (msgs, leftover) = P.decodeAll stream
      val () = checkInt "decoded 4 messages" (4, List.length msgs)
      val () = checkInt "no leftover bytes" (0, leftover)
      val () =
        check "stream decodes in order"
        (case msgs of
            [P.Authentication P.AuthOk,
             P.ParameterStatus ("client_encoding","UTF8"),
             P.BackendKeyData {pid=1,key=2},
             P.ReadyForQuery #"I"] => true
          | _ => false)
      (* A trailing partial message is reported as leftover, earlier ones parse *)
      val partial = stream ^ String.substring (qBytes, 0, 3)
      val (msgs2, left2) = P.decodeAll partial
      val () = checkInt "stream w/ partial: 4 full" (4, List.length msgs2)
      val () = checkInt "stream w/ partial: 3 leftover" (3, left2)

      (* ---- 6. ambiguous type-byte disambiguation ------------------- *)
      val () = section "ambiguous tags"
      (* 'E' frontend Execute vs backend ErrorResponse *)
      val () =
        check "E -> Execute"
        (case P.decode (P.encode (P.Execute { portal = "p", maxRows = 5 })) of
            SOME (P.Execute { portal = "p", maxRows = 5 }, _) => true
          | _ => false)
      val () =
        check "E -> ErrorResponse"
        (case P.decode (P.encode (P.ErrorResponse [(#"M","boom")])) of
            SOME (P.ErrorResponse [(#"M","boom")], _) => true
          | _ => false)
      (* 'D' Describe vs DataRow *)
      val () =
        check "D -> Describe"
        (case P.decode (P.encode (P.Describe { kind = #"P", name = "" })) of
            SOME (P.Describe { kind = #"P", name = "" }, _) => true
          | _ => false)
      (* 'S' Sync vs ParameterStatus *)
      val () =
        check "S -> Sync"
        (case P.decode (P.encode P.Sync) of
            SOME (P.Sync, _) => true
          | _ => false)

      (* ---- 7. misc ------------------------------------------------- *)
      val () = section "misc"
      val () = checkInt "protocolVersion is 196608" (196608, P.protocolVersion)
      val () =
        case P.decode (P.encode (P.ErrorResponse [(#"C","42P01"),(#"M","oops")])) of
            SOME (P.ErrorResponse fs, _) =>
              (checkString "noticeField C" ("42P01", valOf (P.noticeField fs #"C"));
               checkBool "noticeField missing" (true, P.noticeField fs #"Z" = NONE))
          | _ => check "noticeField" false
      val () = checkRaises "md5Password out of scope"
                 (fn () => P.md5Password { user = "u", password = "p", salt = "salt" })

      (* ---- 8. bodies stay inside their frame ----------------------- *)
      val () = section "malformed bodies"
      fun malformed name s =
        check name ((ignore (P.decode s); false) handle P.Malformed _ => true | _ => false)
      (* a frame with an arbitrary body *)
      fun frame (t, body) = P.encode (P.Unknown (t, body))
      val ready = P.encode (P.ReadyForQuery #"I")
      val () = malformed "Z with empty body" "Z\000\000\000\004"
      val () = malformed "Z with empty body, more bytes behind"
                 ("Z\000\000\000\004" ^ P.encode (P.Query "SELECT 1"))
      val () = malformed "D value longer than the frame"
                 (frame (#"D", "\000\001\000\000\000\005ab") ^ ready)
      val () = malformed "K with a 4-byte body" (frame (#"K", "\000\000\000\001") ^ ready)
      val () = malformed "Q without NUL" (frame (#"Q", "SELECT 1") ^ ready)
      val () = malformed "Q with bytes after its NUL" (frame (#"Q", "a\000b\000"))
      val () = malformed "N without terminator" (frame (#"N", "Mhi\000"))
      val () = malformed "T with fewer fields than announced" (frame (#"T", "\000\001"))
      val () = malformed "R salt shorter than 4" (frame (#"R", "\000\000\000\005ab") ^ ready)
      val () = malformed "D value length -2" (frame (#"D", "\000\001\255\255\255\254"))
      val () = check "length field < 4 still raises Fail"
                 ((ignore (P.decode "Q\000\000\000\003"); false) handle Fail _ => true | _ => false)

      (* ---- 9. direction-aware decoding ----------------------------- *)
      val () = section "decodeFrom"
      fun from side s = Option.map #1 (P.decodeFrom side s)
      val shortError = "E\000\000\000\015SERROR\000Mx\000\000"
      val err = P.ErrorResponse [(#"S","ERROR"),(#"M","x")]
      val () = check "backend E with 4 bytes after its first NUL"
                 (from P.Backend shortError = SOME err)
      val () = check "decode reads it as an ErrorResponse too"
                 (Option.map #1 (P.decode shortError) = SOME err)
      val () = check "frontend E is Execute"
                 (from P.Frontend (P.encode (P.Execute { portal = "Sx", maxRows = 16777216 }))
                  = SOME (P.Execute { portal = "Sx", maxRows = 16777216 }))
      (* 0x01010000 rows: "Sx" NUL 01 01 00 00 also has the shape of an error *)
      val () = check "decode: Execute with a large row limit"
                 (Option.map #1 (P.decode (P.encode (P.Execute { portal = "Sx", maxRows = 16842752 })))
                  = SOME (P.Execute { portal = "Sx", maxRows = 16842752 }))
      val copyOut = frame (#"H", "\000\000\001\000\000")
      val () = check "backend H is not Flush"
                 (from P.Backend copyOut = SOME (P.Unknown (#"H", "\000\000\001\000\000")))
      val () = check "decode: H with a body is not Flush"
                 (Option.map #1 (P.decode copyOut)
                  = SOME (P.Unknown (#"H", "\000\000\001\000\000")))
      val () = check "frontend H is Flush" (from P.Frontend (P.encode P.Flush) = SOME P.Flush)
      val close = frame (#"C", "Sstmt1\000")
      val () = check "frontend C (Close) is not CommandComplete"
                 (from P.Frontend close = SOME (P.Unknown (#"C", "Sstmt1\000")))
      val () = check "backend C is CommandComplete"
                 (from P.Backend (P.encode (P.CommandComplete "SELECT 3"))
                  = SOME (P.CommandComplete "SELECT 3"))
      val sasl = "c=biws,r=abc,p=xyz"
      val () = check "p that is not one string is Unknown"
                 (from P.Frontend (frame (#"p", sasl)) = SOME (P.Unknown (#"p", sasl))
                  andalso Option.map #1 (P.decode (frame (#"p", sasl)))
                          = SOME (P.Unknown (#"p", sasl)))
      val () = check "backend D is DataRow, frontend D is Describe"
                 (from P.Backend (P.encode (P.DataRow [NONE])) = SOME (P.DataRow [NONE])
                  andalso from P.Frontend (P.encode (P.Describe { kind = #"S", name = "n" }))
                          = SOME (P.Describe { kind = #"S", name = "n" }))
      val () = check "a type the side does not send is Unknown"
                 (from P.Backend (P.encode (P.Query "q")) = SOME (P.Unknown (#"Q", "q\000")))
      (* protocol 3.2: the key is the rest of the message *)
      val longKey = "\000\000\004\210abcdefgh"
      val () = check "K with an 8-byte key is Unknown"
                 (((from P.Backend (frame (#"K", longKey)) = SOME (P.Unknown (#"K", longKey))
                    andalso Option.map #1 (P.decode (frame (#"K", longKey)))
                            = SOME (P.Unknown (#"K", longKey)))) handle P.Malformed _ => false)
      val () = check "decodeAllFrom"
                 (P.decodeAllFrom P.Backend (shortError ^ ready ^ "Z\000")
                  = ([err, P.ReadyForQuery #"I"], 2))
      val () = check "decodeFrom: length field < 4 is Malformed"
                 ((ignore (P.decodeFrom P.Backend "Z\000\000\000\003"); false)
                  handle P.Malformed { tag = SOME #"Z", ... } => true | _ => false)

      (* ---- 10. untagged packets ------------------------------------ *)
      val () = section "startup packets"
      val ssl = "\000\000\000\008\004\210\022\047"     (* 80877103 *)
      fun startupIs name (bytes, packet) =
        (check (name ^ " decodes") (P.decodeStartup bytes = SOME (packet, String.size bytes));
         checkString (name ^ " encodes") (hex bytes, hex (P.encodeStartup packet)))
      val () = startupIs "SSLRequest" (ssl, P.SSLRequest)
      val () = startupIs "GSSENCRequest" ("\000\000\000\008\004\210\022\048", P.GSSENCRequest)
      val () = startupIs "CancelRequest"
                 ("\000\000\000\016\004\210\022\046\000\000\004\210abcd",
                  P.CancelRequest { pid = 1234, key = "abcd" })
      val () = startupIs "3.2 startup"
                 ("\000\000\000\016\000\003\000\002user\000u\000\000",
                  P.Startup { major = 3, minor = 2, params = [("user","u")] })
      val () = check "3.0 startup, as from encode"
                 (P.decodeStartup sBytes
                  = SOME (P.Startup { major = 3, minor = 0, params = [("user","u")] }, 16))
      val () = checkBool "startup truncated -> NONE"
                 (true, P.decodeStartup (String.substring (ssl, 0, 7)) = NONE)
      val () = malformed "decode does not wait for ever on SSLRequest" ssl
      val copyData = P.Unknown (#"d", "\003\000\000" ^ CharVector.tabulate (249, fn _ => #"x"))
      val () = check "tagged frame with 00 03 00 00 in bytes 4..7"
                 (P.decode (P.encode copyData) = SOME (copyData, 257))

      (* ---- 11. length limits --------------------------------------- *)
      val () = section "length field"
      val () = check "length 2^31-1 is just incomplete"
                 ((P.decode "Q\127\255\255\255" = NONE) handle _ => false)
      fun limited m = P.decodeWith { side = P.Frontend, maxFrame = m }
      val () = check "maxFrame: a frame of exactly that size"
                 (limited 14 qBytes = SOME (P.Query "SELECT 1", 14))
      val () = check "maxFrame: rejected from the header alone"
                 ((ignore (limited 13 (String.substring (qBytes, 0, 5))); false)
                  handle P.Malformed _ => true | _ => false)

      (* ---- 12. encode rejects what it cannot represent ------------- *)
      val () = section "encode checks"
      fun rejects name msg =
        check name ((ignore (P.encode msg); false) handle P.Encode _ => true | _ => false)
      val () = rejects "NUL in a startup value"
                 (P.StartupMessage [("user", "a\000database\000x")])
      val () = rejects "empty startup name" (P.StartupMessage [("", "x"), ("user", "a")])
      val () = rejects "NUL in a query" (P.Query "a\000b")
      val () = rejects "Describe kind" (P.Describe { kind = #"X", name = "" })
      val () = rejects "NUL notice code" (P.ErrorResponse [(#"\000", "x")])
      val () = rejects "65536 columns" (P.DataRow (List.tabulate (65536, fn _ => NONE)))
      val () = rejects "columnAttr over 16 bits"
                 (P.RowDescription [{ name = "a", tableOid = 0, columnAttr = 32768, typeOid = 23,
                                      typeSize = 4, typeMod = ~1, formatCode = 0 }])
      val () = check "NUL inside a value is data"
                 (P.decode (P.encode (P.DataRow [SOME "a\000b"]))
                  = SOME (P.DataRow [SOME "a\000b"], 14))

      (* ---- 13. Bind counts and formats ----------------------------- *)
      val () = section "Bind"
      val () = check "40000 parameters"
                 (case P.decode (P.encode (P.Bind { portal = "", statement = "",
                                   params = List.tabulate (40000, fn _ => NONE) })) of
                      SOME (P.Bind { params, ... }, 160013) => List.length params = 40000
                    | _ => false)
      val () = check "65535 columns"
                 (case P.decode (P.encode (P.DataRow (List.tabulate (65535, fn _ => NONE)))) of
                      SOME (P.DataRow cols, _) => List.length cols = 65535
                    | _ => false)
      val binary = { portal = "", statement = "", paramFormats = [1],
                     params = [SOME "abcd"], resultFormats = [1] }
      val binaryBytes = "B\000\000\000\024\000\000\000\001\000\001\000\001"
                        ^ "\000\000\000\004abcd\000\001\000\001"
      val () = checkString "binary Bind byte layout"
                 (hex binaryBytes, hex (P.encode (P.bindWithFormats binary)))
      val () = check "binary Bind keeps its formats"
                 (case P.decodeFrom P.Frontend binaryBytes of
                      SOME (m, 25) => P.bindFormats m = SOME binary
                                      andalso P.encode m = binaryBytes
                    | _ => false)
      val () = check "all-zero formats decode to Bind"
                 (Option.map #1 (P.decode (P.encode (P.bindWithFormats
                    { portal = "p", statement = "s", paramFormats = [0],
                      params = [NONE], resultFormats = [0, 0] })))
                  = SOME (P.Bind { portal = "p", statement = "s", params = [NONE] }))
      val () = check "bindFormats of a plain Bind"
                 (P.bindFormats (P.Bind { portal = "p", statement = "s", params = [NONE] })
                  = SOME { portal = "p", statement = "s", paramFormats = [],
                           params = [NONE], resultFormats = [] })
      val () = check "bindFormats of an Unknown that is not a Bind"
                 ((P.bindFormats (P.Unknown (#"B", "x")) = NONE) handle _ => false)
      val () = check "format count must be 0, 1 or one per parameter"
                 ((ignore (P.bindWithFormats { portal = "", statement = "", paramFormats = [1, 0],
                                               params = [NONE], resultFormats = [] }); false)
                  handle P.Encode _ => true | _ => false)
    in
      Harness.run ()
    end
end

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
    in
      Harness.run ()
    end
end

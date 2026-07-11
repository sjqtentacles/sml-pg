(* demo.sml - construct and parse PostgreSQL wire-protocol v3 messages
   entirely in memory: a frontend startup handshake, a simple query, a mocked
   backend reply stream, and an error response. No sockets, no real server;
   fully deterministic. *)

structure P = Pg

fun optStr NONE = "NULL"
  | optStr (SOME s) = s

val () = print "-- Frontend: startup handshake --\n"
val startupBytes = P.encode (P.startup { user = "alice", database = SOME "shop" })
val () = print ("  encoded StartupMessage: " ^ Int.toString (String.size startupBytes) ^ " bytes\n")
val () =
  case P.decode startupBytes of
      NONE => print "  decode failed\n"
    | SOME (P.StartupMessage params, used) =>
        print ("  decoded " ^ Int.toString used ^ " bytes, params: "
               ^ String.concatWith ", " (List.map (fn (k, v) => k ^ "=" ^ v) params) ^ "\n")
    | SOME _ => print "  unexpected message\n"

val () = print "\n-- Frontend: simple query --\n"
val queryBytes = P.encode (P.Query "SELECT id, name FROM users")
val () = print ("  encoded Query: " ^ Int.toString (String.size queryBytes) ^ " bytes\n")

val () = print "\n-- Backend: mocked reply stream --\n"
(* A fixed sequence of backend messages, as a server would send them in
   response to the query above, concatenated into one buffer and decoded in
   a single pass. *)
val fd1 = { name = "id", tableOid = 16384, columnAttr = 1,
            typeOid = 23, typeSize = 4, typeMod = ~1, formatCode = 0 }
val fd2 = { name = "name", tableOid = 16384, columnAttr = 2,
            typeOid = 25, typeSize = ~1, typeMod = ~1, formatCode = 0 }
val reply =
  String.concat
    [ P.encode (P.Authentication P.AuthOk)
    , P.encode (P.ParameterStatus ("server_version", "16.0"))
    , P.encode (P.BackendKeyData { pid = 4242, key = 9999 })
    , P.encode (P.RowDescription [fd1, fd2])
    , P.encode (P.DataRow [SOME "1", SOME "alice"])
    , P.encode (P.DataRow [SOME "2", NONE])
    , P.encode (P.CommandComplete "SELECT 2")
    , P.encode (P.ReadyForQuery #"I")
    ]
val (msgs, leftover) = P.decodeAll reply
val () = print ("  decoded " ^ Int.toString (List.length msgs) ^ " messages, "
               ^ Int.toString leftover ^ " trailing bytes\n")
val () =
  List.app
    (fn P.Authentication P.AuthOk => print "  Authentication: Ok\n"
      | P.ParameterStatus (k, v) => print ("  ParameterStatus: " ^ k ^ "=" ^ v ^ "\n")
      | P.BackendKeyData { pid, key } =>
          print ("  BackendKeyData: pid=" ^ Int.toString pid ^ " key=" ^ Int.toString key ^ "\n")
      | P.RowDescription fields =>
          print ("  RowDescription: " ^ String.concatWith ", " (List.map #name fields) ^ "\n")
      | P.DataRow cols =>
          print ("  DataRow: " ^ String.concatWith ", " (List.map optStr cols) ^ "\n")
      | P.CommandComplete tag => print ("  CommandComplete: " ^ tag ^ "\n")
      | P.ReadyForQuery status => print ("  ReadyForQuery: " ^ String.str status ^ "\n")
      | _ => print "  (other)\n")
    msgs

val () = print "\n-- Backend: error response --\n"
val errBytes =
  P.encode (P.ErrorResponse
    [(#"S", "ERROR"), (#"C", "42P01"), (#"M", "relation \"users\" does not exist")])
val () =
  case P.decode errBytes of
      SOME (P.ErrorResponse fields, _) =>
        print ("  " ^ valOf (P.noticeField fields #"S") ^ ": "
               ^ valOf (P.noticeField fields #"M")
               ^ " (" ^ valOf (P.noticeField fields #"C") ^ ")\n")
    | _ => print "  decode failed\n"

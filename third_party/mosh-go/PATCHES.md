# Local patches to github.com/unixshells/mosh-go

Vendored from v0.5.3-0.20260405220648-8dca5c67ec8e (MIT, see LICENSE) and wired
in with a `replace` directive in ../../go.mod.

1. **Roam only on authenticated datagrams** (`server.go` recvUDP, `transport.go`
   authSeq). Upstream set `clientAddr` for every datagram of at least
   `minDatagram` bytes, before knowing whether it decrypted, so a single junk UDP
   packet from anyone redirected the session's encrypted output and counted as
   the client connecting. The address now changes only when the transport's
   authenticated receive sequence advances, matching upstream mosh.
   Test: `roam_test.go`.

Drop this copy once upstream ships an equivalent fix.

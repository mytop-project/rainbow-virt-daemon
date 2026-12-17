# API spec

The checked-in interface of the runtime. Two parts, both reviewed with any change to the code behind them:

1. `protocol.md`: the socket operations (names, request lines, reply shapes), starting with the read-only operations of
   replacement step 1. It is written from the Kotlin daemon's behavior in `mytop-containers` and is the contract the
   conformance suite replays against both daemons.
2. `include/rvd.h`: the C ABI other programs link (the Qt manager does not; it speaks the socket).

`protocol.md` has the transport, versions, errors and the first operations; `include/rvd.h` has only the interface version.

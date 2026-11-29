# android-multiuser-20261129 — MDNS listener and shutdown fixes

- An embedded server reports a UDP bind failure during startup. Once the port is available, the same server can start again.
- Stopping the server closes active tunnel sessions and upstream connections and waits for deferred work to finish.
- This release includes UDP response buffer reuse, traffic accounting on user revocation, and stable speed limits across unchanged panel refreshes.

The release includes Android client libraries and standalone client and server builds for desktop systems and OpenWrt.

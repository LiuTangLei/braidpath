web-transport-quinn 0.13.0 by Luke Curley, from crates.io (Apache-2.0, see ../../LICENSE).
Library sources only. Local changes in session.rs, settings.rs and connect.rs
allow early HTTP/3 SETTINGS with explicit TLS rejection recovery, coalesce
WebTransport stream headers with initial data, and omit CONNECT headers from
debug output. A resumed connection can finish exchanging SETTINGS before a
caller selects the winning path. Only the selected path sends CONNECT, after
TLS confirmation and the current peer SETTINGS.

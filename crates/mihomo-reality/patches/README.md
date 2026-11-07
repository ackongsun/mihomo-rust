# rustls client hooks

`vendor/rustls` is the complete published rustls 0.23.46 source package,
upstream commit `f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb`, with the patch
`0001-rustls-0.23.46-client-hooks.patch` applied. The upstream Apache, ISC and
MIT licenses are retained. Cargo's local cache markers and package Cargo.lock
are omitted; the application workspace owns dependency resolution.

To reproduce, unpack the crates.io `rustls-0.23.46.crate`, enter that directory,
then run `patch -p1 < 0001-rustls-0.23.46-client-hooks.patch`.

The original six-file Reality hook from eycorsican/reality-rustls commit
`23d1c82a7fe33d98949833888f824d7638604fa7` is retained separately as
`reference-rustls-0.23.36-reality.patch` (48 added / 4 removed lines). It is
reference material for 0.23.36, not the patch to apply to this vendor version.
The implementation keeps the current engine and its subsequent security fixes.

Changes beyond the reference patch:

- Optional trusted ClientHello profile callback runs before offered-cipher and
  offered-extension snapshots. Known extension semantics are parsed into rustls
  state while exact bytes (including GREASE, order and profile-only extensions)
  are retained for encoding. The callback input cannot change random/session ID.
- Reality authentication runs after profile finalization, before PSK binders
  and transcript hashing. The internal session ID is synchronized with the
  authenticated value. HRR, real ECH and resumed connections are rejected by a
  fixed error rather than ambiguously rebuilding authentication state.
- Both callbacks default to `None`, preserving ordinary TLS behavior. Server
  CertificateVerify, Finished, cipher selection and record parsing stay in
  rustls. No TLS verification steps are replaced by the ClientHello hook.

The published crate intentionally omits `src/testdata` and integration tests;
upstream unit tests cannot run from the crate archive alone. This vendor is
excluded as a workspace member. Project tests exercise the patched library as
a dependency. Running the complete upstream suite additionally requires the
matching upstream repository's test assets and test support workspace. This
restriction does not establish upstream tests as passed.

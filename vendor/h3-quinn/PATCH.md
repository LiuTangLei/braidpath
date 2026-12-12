# BraidPath changes to h3-quinn 0.0.10

The source comes from the crates.io release identified in
[.cargo_vcs_info.json](.cargo_vcs_info.json) under the [MIT license](LICENSE).
The application lockfile selects the patched Quinn and h3-quinn packages.

- The receive adapter uses `read_chunks` for up to 16 immediately available
  ordered segments under one Quinn connection lock. It returns the first
  segment immediately, drains the others in order before polling again and
  drops any remaining segments on STOP_SENDING. A pending read leaves the
  stream in the adapter, including for cancellation and stream ID queries.
- The send adapter calls `write_chunks` with the encoded frame header and
  body. A contiguous body keeps its `WriteBuf` alive through
  `Bytes::from_owner` until Quinn releases it. A fragmented body is
  collected into a contiguous buffer. A partial write leaves the unsent
  suffix in the adapter across polls. The buffer type must be `Send + 'static`.
- The manifest uses registry dependencies, drops the unused direct Tokio
  dependencies and requires bytes 1.10 or newer. The application uses
  `bytes::Bytes` for both directions.

The application test
`h3_batches_resume_partial_writes_and_pending_reads_without_losing_bytes`
exercises the adapter over real Quinn streams with a frame larger than the
initial receive window.

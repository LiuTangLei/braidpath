#ifndef BRAIDPATH_NATIVE_H
#define BRAIDPATH_NATIVE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct bp_site bp_site;
typedef struct bp_path bp_path;
typedef struct bp_frame bp_frame;
typedef void (*bp_release)(uintptr_t);
typedef int (*bp_dispatch)(uint64_t, uint8_t, uint32_t, bp_frame *, void *, size_t, void *, size_t);

enum { BP_CLOSE, BP_DATAGRAM, BP_UNI, BP_BIDI, BP_ACCEPTED, BP_REJECTED, BP_SHORT_UNI, BP_ORDERED_UNI };

bp_site *bp_site_new(const uint8_t *, size_t);
void bp_site_free(bp_site *);
bp_path *bp_path_new(const bp_site *, uint64_t, const uint8_t *, size_t,
                     const uint8_t *, size_t, bp_dispatch);
void bp_path_free(bp_path *);
uint64_t bp_path_stats(const bp_path *, uint64_t sent, uint64_t lost, uint64_t cwnd, uint64_t rtt_us, uint64_t datagram_limit);

// The cutoff applies to the entire frame, including a separate header.
size_t bp_copy_limit(void);
// A zero handle borrows a small array only for this call. For a nonzero
// handle Rust calls release(handle) once, even on rejection or teardown.
int bp_path_input(const bp_path *, uint8_t, uint32_t, const uint8_t *, size_t,
                  size_t, uintptr_t, bp_release);
void bp_unpin(uintptr_t);

// With a NULL frame Go copies the views before returning. Otherwise a
// successful callback owns the frame until bp_frame_done. Stream completion
// also acknowledges a copied frame. A NULL path skips the acknowledgement.
int bp_deliver(uint64_t, uint8_t, uint32_t, bp_frame *, void *, size_t, void *, size_t);
// The final flag reports new local QUIC loss on this connection.
void bp_frame_done(bp_frame *, const bp_path *, uint32_t, bool ok, bool loss);
#endif

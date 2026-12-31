/* The C ABI of the handsal signer. Everything that crosses it is a list of byte strings, borrowed for the length
 * of the one call that carries it: nothing is allocated on one side and freed on the other. The contract of the
 * items is in the crate, signer/ffi/src/lib.rs. */
#ifndef HANDSAL_FFI_H
#define HANDSAL_FFI_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;
    size_t len;
} handsal_bytes;

/* Receives a list of items and reads them before it returns. */
typedef void (*handsal_sink)(void *sink, const handsal_bytes *items, size_t count);

/* One call of the platform, answered through reply before it returns, or not at all. */
typedef void (*handsal_platform)(void *context, const handsal_bytes *call, size_t count, void *sink,
                                 handsal_sink reply);

/* One command of the signer, on the calling thread. */
void handsal_signer_call(handsal_platform platform, void *context, const handsal_bytes *request, size_t count,
                         void *sink, handsal_sink reply);

/* In the library of the device test app only. */
void handsal_conformance_call(const handsal_bytes *request, size_t count, void *sink, handsal_sink reply);

#endif

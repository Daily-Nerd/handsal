/* byte[][] to handsal_bytes and back, for the two JNI files. */
#ifndef HANDSAL_BYTES_JNI_H
#define HANDSAL_BYTES_JNI_H

#include <jni.h>
#include <stdlib.h>

#include "handsal_ffi.h"

/* More items than any call of the ABI has: a longer list is not one of them. */
#define MAX_ITEMS 64

struct borrowed {
    size_t count;
    jbyteArray arrays[MAX_ITEMS];
    jbyte *bytes[MAX_ITEMS];
    handsal_bytes list[MAX_ITEMS];
};

static void give_back(JNIEnv *env, struct borrowed *items) {
    for (size_t i = 0; i < items->count; i++) {
        (*env)->ReleaseByteArrayElements(env, items->arrays[i], items->bytes[i], JNI_ABORT);
        (*env)->DeleteLocalRef(env, items->arrays[i]);
    }
    items->count = 0;
}

/* 0 when `from` cannot be borrowed whole: too long, a null item, or no memory. */
static int borrow(JNIEnv *env, jobjectArray from, struct borrowed *items) {
    items->count = 0;
    if (from == NULL) {
        return 0;
    }
    jsize count = (*env)->GetArrayLength(env, from);
    if (count > MAX_ITEMS || (*env)->EnsureLocalCapacity(env, count + 16) != 0) {
        return 0;
    }
    for (jsize i = 0; i < count; i++) {
        jbyteArray array = (*env)->GetObjectArrayElement(env, from, i);
        jbyte *bytes = array == NULL ? NULL : (*env)->GetByteArrayElements(env, array, NULL);
        if (bytes == NULL) {
            give_back(env, items);
            return 0;
        }
        items->arrays[items->count] = array;
        items->bytes[items->count] = bytes;
        items->list[items->count].data = (const uint8_t *)bytes;
        items->list[items->count].len = (size_t)(*env)->GetArrayLength(env, array);
        items->count++;
    }
    return 1;
}

/* NULL with a pending exception on failure. */
static jobjectArray to_java(JNIEnv *env, const handsal_bytes *items, size_t count) {
    jclass bytes = (*env)->FindClass(env, "[B");
    jobjectArray out = bytes == NULL ? NULL : (*env)->NewObjectArray(env, (jsize)count, bytes, NULL);
    if (out == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        jbyteArray item = (*env)->NewByteArray(env, (jsize)items[i].len);
        if (item == NULL) {
            return NULL;
        }
        if (items[i].len > 0) {
            (*env)->SetByteArrayRegion(env, item, 0, (jsize)items[i].len, (const jbyte *)items[i].data);
        }
        (*env)->SetObjectArrayElement(env, out, (jsize)i, item);
        (*env)->DeleteLocalRef(env, item);
    }
    return out;
}

struct answer {
    JNIEnv *env;
    jobjectArray array;
};

static void collect(void *sink, const handsal_bytes *items, size_t count) {
    struct answer *answer = sink;
    answer->array = to_java(answer->env, items, count);
}

#endif

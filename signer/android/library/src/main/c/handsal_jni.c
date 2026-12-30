/* The JNI side of the ABI: byte[][] in both directions, and nothing else.
 *
 * Threads: the signer call runs on the Java thread that made it and calls the platform on that same thread, so the
 * JNIEnv of the call is the only one used and nothing of it is kept.
 * Memory: Java owns the arrays and this file borrows their bytes for the length of one call. No global reference.
 * Exceptions: one thrown by the platform, or by building its arguments, is cleared and the platform gives no
 * reply, which the signer reads as `internal` (the Java side keeps the cause). One thrown while the answer is
 * built stays pending and reaches the caller. */
#include <jni.h>
#include <stdlib.h>

#include "handsal_bytes_jni.h"

struct upcall {
    JNIEnv *env;
    jobject bridge;
    jmethodID method;
};

static void platform(void *context, const handsal_bytes *call, size_t count, void *sink, handsal_sink reply) {
    struct upcall *up = context;
    JNIEnv *env = up->env;
    if ((*env)->PushLocalFrame(env, 16) != 0) {
        (*env)->ExceptionClear(env);
        return;
    }
    jobjectArray args = to_java(env, call, count);
    if (args != NULL) {
        jobjectArray answer = (*env)->CallObjectMethod(env, up->bridge, up->method, args);
        if (!(*env)->ExceptionCheck(env) && answer != NULL) {
            struct borrowed items;
            if (borrow(env, answer, &items)) {
                reply(sink, items.list, items.count);
                give_back(env, &items);
            }
        }
    }
    (*env)->ExceptionClear(env);
    (*env)->PopLocalFrame(env, NULL);
}

static jobjectArray JNICALL native_call(JNIEnv *env, jobject bridge, jobjectArray request) {
    jclass type = (*env)->GetObjectClass(env, bridge);
    struct upcall up = {env, bridge, (*env)->GetMethodID(env, type, "upcall", "([[B)[[B")};
    struct answer answer = {env, NULL};
    struct borrowed items;
    if (up.method == NULL || !borrow(env, request, &items)) {
        return NULL;
    }
    handsal_signer_call(platform, &up, items.list, items.count, &answer, collect);
    give_back(env, &items);
    return answer.array;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass type = (*env)->FindClass(env, "dev/handsal/signer/Bridge");
    static const JNINativeMethod methods[] = {{"nativeCall", "([[B)[[B", (void *)native_call}};
    if (type == NULL || (*env)->RegisterNatives(env, type, methods, 1) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

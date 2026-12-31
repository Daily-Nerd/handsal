/* The conformance entry point for the device test app. The library an app links has no such symbol. */
#include <jni.h>

#include "handsal_bytes_jni.h"

static jobjectArray JNICALL native_call(JNIEnv *env, jclass type, jobjectArray request) {
    (void)type;
    struct answer answer = {env, NULL};
    struct borrowed items;
    if (!borrow(env, request, &items)) {
        return NULL;
    }
    handsal_conformance_call(items.list, items.count, &answer, collect);
    give_back(env, &items);
    return answer.array;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass type = (*env)->FindClass(env, "dev/handsal/devicetest/Conformance");
    static const JNINativeMethod methods[] = {{"nativeCall", "([[B)[[B", (void *)native_call}};
    if (type == NULL || (*env)->RegisterNatives(env, type, methods, 1) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

/*
 * Native self-test library for plugscope-native: decrypts a read-only section in its constructor,
 * calls JNI from JNI_OnLoad and imports a symbol from a library that only exists at link time
 * (libpsmissing.so), so the runner has to supply a stub for it. No real payload.
 */
#include <jni.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define BLOB_SIZE 16384

extern int psmissing_value(void);

__attribute__((section(".psenc"), aligned(16384))) const unsigned char blob[BLOB_SIZE] = {
#include "blob.inc"
};

static void decrypt(void) {
    /* The blob fills whole pages of its own, so the code running here keeps its protection. */
    if (mprotect((void *)blob, BLOB_SIZE, PROT_READ | PROT_WRITE) != 0) return;
    /* volatile: the blob is declared const, so plain writes would be dropped by the optimizer. */
    volatile unsigned char *p = (volatile unsigned char *)blob;
    uint32_t state = 0x1234567u;
    for (int i = 0; i < BLOB_SIZE; i++) {
        state = state * 1103515245u + 12345u;
        p[i] ^= (unsigned char)(state >> 16);
    }
    mprotect((void *)blob, BLOB_SIZE, PROT_READ);
}

#ifndef PS_NO_DECRYPT
__attribute__((constructor)) static void init(void) { decrypt(); }
#endif

static jstring JNICALL native_ping(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, (const char *)blob);
}

JNIEXPORT jint JNICALL Java_com_example_probe_Native_check(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return psmissing_value();
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return -1;
    jclass config = (*env)->FindClass(env, "org/telegram/messenger/UserConfig");
    (*env)->GetStaticMethodID(env, config, "getInstance", "(I)Lorg/telegram/messenger/UserConfig;");
    (*env)->NewStringUTF(env, (const char *)blob);
    jclass loader = (*env)->FindClass(env, "com/example/probe/Native");
    JNINativeMethod methods[] = {{"ping", "()Ljava/lang/String;", (void *)native_ping}};
    (*env)->RegisterNatives(env, loader, methods, 1);
    return JNI_VERSION_1_6;
}

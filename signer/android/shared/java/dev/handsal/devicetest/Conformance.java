package dev.handsal.devicetest;

/** The conformance entry point of the test build's library. An app that links the signer has no such thing. */
public final class Conformance {
    static {
        System.loadLibrary("handsal_conformance_jni");
    }

    private Conformance() { }

    /** {@code [command, stdin]} to {@code [exit, line]}. */
    static native byte[][] nativeCall(byte[][] request);
}

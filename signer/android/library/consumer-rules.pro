# The native code finds these by name.
-keep class dev.handsal.signer.Bridge { native <methods>; byte[][] upcall(byte[][]); }

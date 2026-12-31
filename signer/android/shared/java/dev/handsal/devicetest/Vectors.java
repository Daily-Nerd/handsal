package dev.handsal.devicetest;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Runs the signer vectors of {@code vectors.bin} (see vectors.py) through the core on this machine. */
public final class Vectors {
    public final int ran;
    public final List<String> failed;

    private Vectors(int ran, List<String> failed) {
        this.ran = ran;
        this.failed = failed;
    }

    private static byte[] framed(DataInputStream in) throws IOException {
        byte[] value = new byte[in.readInt()];
        in.readFully(value);
        return value;
    }

    public static Vectors run(InputStream file) throws IOException {
        DataInputStream in = new DataInputStream(file);
        int count = in.readInt();
        List<String> failed = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String name = new String(framed(in), StandardCharsets.UTF_8);
            byte[] command = framed(in);
            byte[] stdin = framed(in);
            String anchor = new String(framed(in), StandardCharsets.UTF_8);
            String exit = new String(framed(in), StandardCharsets.UTF_8);
            byte[][] got = Conformance.nativeCall(new byte[][] {command, stdin});
            if (got == null || !exit.equals(new String(got[0], StandardCharsets.UTF_8))
                    || !anchor.equals(new String(got[1], StandardCharsets.UTF_8))) {
                failed.add(name);
            }
        }
        return new Vectors(count, failed);
    }
}

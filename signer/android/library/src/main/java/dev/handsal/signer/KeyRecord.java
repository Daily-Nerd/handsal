package dev.handsal.signer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

/** The stored record of the one key: who it signs as, its class and its two public points. No key material. */
final class KeyRecord {
    private static final String FORMAT = "handsal-key/1";

    final String label;
    final String person;
    final String keyClass;
    final byte[] sign;
    final byte[] agree;

    KeyRecord(String label, String person, String keyClass, byte[] sign, byte[] agree) {
        this.label = label;
        this.person = person;
        this.keyClass = keyClass;
        this.sign = sign;
        this.agree = agree;
    }

    byte[] encode() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeUTF(FORMAT);
        out.writeUTF(label);
        out.writeUTF(person);
        out.writeUTF(keyClass);
        out.write(sign);
        out.write(agree);
        return bytes.toByteArray();
    }

    /** The record that is exactly {@code bytes}; anything shorter, longer or of another format is an error. */
    static KeyRecord decode(byte[] bytes) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
        if (!FORMAT.equals(in.readUTF())) {
            throw new IOException("not a key record");
        }
        KeyRecord record = new KeyRecord(in.readUTF(), in.readUTF(), in.readUTF(), new byte[65], new byte[65]);
        in.readFully(record.sign);
        in.readFully(record.agree);
        if (in.read() != -1) {
            throw new IOException("bytes after the key record");
        }
        return record;
    }
}

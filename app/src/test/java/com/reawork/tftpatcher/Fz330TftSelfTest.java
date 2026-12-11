package com.reawork.tftpatcher;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public final class Fz330TftSelfTest {
    private static final int ENCRYPTED_SIZE = 4_019_008;
    private static final String EXPECTED_SHA256 =
            "3b5a729d2f7977b278bd0588fa9f93934cd593255ccc00df68ff369f127c4034";
    private static int assertions;

    public static void main(String[] args) throws Exception {
        Path assets = args.length > 0
                ? Path.of(args[0])
                : Path.of("app/src/main/assets");
        byte[] encrypted = Files.readAllBytes(assets.resolve("MZ3_30_TFT_v607_stock.bin"));
        require(encrypted.length == ENCRYPTED_SIZE, "shared TFT asset size");
        require(EXPECTED_SHA256.equals(hex(
                MessageDigest.getInstance("SHA-256").digest(encrypted))),
                "shared TFT asset SHA-256");

        byte[] plain = new NinebotTea().decrypt(encrypted);
        require(plain.length >= 24, "decrypted firmware header length");
        require(plain[0] == 'D' && plain[1] == '2' && plain[2] == 'X' && plain[3] == '5',
                "decrypted TFT magic");
        require((plain[20] & 0xff) == 0x00 && (plain[21] & 0xff) == 0x02
                        && (plain[22] & 0xff) == 0x05 && (plain[23] & 0xff) == 0x0f,
                "TFT version 2.5.15");
        int entries = verifyZipCrcs(plain);
        require(entries > 0, "firmware ZIP entries exist");
        System.out.println("Fz330TftSelfTest PASS (" + assertions
                + " assertions, " + entries + " ZIP entries)");
    }

    private static int verifyZipCrcs(byte[] firmware) throws Exception {
        int zipOffset = -1;
        for (int i = 0; i + 3 < firmware.length; i++) {
            if (firmware[i] == 'P' && firmware[i + 1] == 'K'
                    && firmware[i + 2] == 3 && firmware[i + 3] == 4) {
                zipOffset = i;
                break;
            }
        }
        require(zipOffset >= 0, "ZIP local header found");
        int entries = 0;
        byte[] buffer = new byte[8192];
        try (ZipInputStream zip = new ZipInputStream(
                new ByteArrayInputStream(firmware, zipOffset, firmware.length - zipOffset))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                int read;
                while ((read = zip.read(buffer)) != -1) {
                    // Reading each entry to EOF makes ZipInputStream verify its CRC.
                }
                zip.closeEntry();
                entries++;
            }
        }
        return entries;
    }

    private static String hex(byte[] value) {
        StringBuilder output = new StringBuilder(value.length * 2);
        for (byte item : value) {
            output.append(String.format(Locale.US, "%02x", item & 0xff));
        }
        return output.toString();
    }

    private static void require(boolean condition, String label) {
        assertions++;
        if (!condition) throw new AssertionError(label);
    }
}

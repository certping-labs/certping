// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.secrets.local;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Secrets as AES-256-GCM encrypted files in one directory, the no-cloud secret store.
 *
 * <p>The same format is implemented by the server and the agent, which share the
 * directory on a single-server install. A handle is {@code local:<name>}; the file is
 * {@code <directory>/<name>.secret} holding {@code version(1) | iv(12) | ciphertext+tag}, with the
 * name as additional authenticated data so a file renamed to another secret will not decrypt.
 * Writes go to a temporary file first and are moved into place, so a reader never sees half a
 * secret.
 */
public final class LocalSecretFiles {

    public static final String HANDLE_PREFIX = "local:";
    private static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_-]{1,160}$");
    private static final String SHARED_KEY_SETTING = "CERTPING_LOCAL_SECRET_KEY";
    private static final String SUFFIX = ".secret";
    private static final byte VERSION = 1;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Path directory;
    private final SecretKeySpec key;
    private final String keySetting;

    public LocalSecretFiles(Path directory, String base64Key) {
        this(directory, base64Key, SHARED_KEY_SETTING);
    }

    /** {@code keySetting}: the environment variable the key comes from, for error messages. */
    LocalSecretFiles(Path directory, String base64Key, String keySetting) {
        this.keySetting = keySetting;
        if (base64Key == null || base64Key.isBlank()) {
            throw new IllegalStateException("The LOCAL secret store needs a key: set " + keySetting + " to "
                    + "the base64 of 32 random bytes (openssl rand -base64 32)"
                    + (SHARED_KEY_SETTING.equals(keySetting) ? ", the same on server and agent" : ""));
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(base64Key.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(keySetting + " is not valid base64", e);
        }
        if (raw.length != 32) {
            throw new IllegalStateException(keySetting + " must decode to 32 bytes, got " + raw.length);
        }
        this.key = new SecretKeySpec(raw, "AES");
        this.directory = directory;
        try {
            Files.createDirectories(directory);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot create the LOCAL secret store directory " + directory, e);
        }
    }

    public static boolean isHandle(String handle) {
        return handle != null && handle.startsWith(HANDLE_PREFIX) && isName(handle.substring(HANDLE_PREFIX.length()));
    }

    public static boolean isName(String name) {
        return name != null && NAME.matcher(name).matches();
    }

    public static String handleOf(String name) {
        return HANDLE_PREFIX + name;
    }

    public static String nameOf(String handle) {
        if (!isHandle(handle)) {
            throw new IllegalArgumentException("Not a LOCAL secret handle: " + handle);
        }
        return handle.substring(HANDLE_PREFIX.length());
    }

    public void write(String name, String value) throws IOException {
        requireName(name);
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);
        byte[] sealed;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            sealed = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encrypting secret failed", e);
        }
        ByteBuffer out = ByteBuffer.allocate(1 + IV_BYTES + sealed.length).put(VERSION).put(iv).put(sealed);
        Path target = file(name);
        Path temp = Files.createTempFile(directory, "." + name, ".tmp");
        try {
            restrict(temp);
            Files.write(temp, out.array());
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /** Empty when no such secret exists. */
    public Optional<String> read(String name) throws IOException {
        requireName(name);
        byte[] data;
        try {
            data = Files.readAllBytes(file(name));
        } catch (NoSuchFileException e) {
            return Optional.empty();
        }
        if (data.length < 1 + IV_BYTES + TAG_BITS / 8 || data[0] != VERSION) {
            throw new IllegalStateException("Secret file for '" + name + "' is not in a known format");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, data, 1, IV_BYTES));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(data, 1 + IV_BYTES, data.length - 1 - IV_BYTES);
            return Optional.of(new String(plain, StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret '" + name + "' does not decrypt with " + keySetting
                    + (SHARED_KEY_SETTING.equals(keySetting) ? ": the server and agent must share it" : ""), e);
        }
    }

    public boolean exists(String name) {
        requireName(name);
        return Files.exists(file(name));
    }

    public boolean delete(String name) throws IOException {
        requireName(name);
        return Files.deleteIfExists(file(name));
    }

    Path directory() {
        return directory;
    }

    List<String> names() throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            return files.map(file -> file.getFileName().toString())
                    .filter(file -> file.endsWith(SUFFIX))
                    .map(file -> file.substring(0, file.length() - SUFFIX.length()))
                    .filter(LocalSecretFiles::isName).sorted().toList();
        }
    }

    /** Forces a written secret and its directory entry to disk. */
    void flush(String name) throws IOException {
        for (Path path : List.of(file(name), directory)) {
            try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
                channel.force(true);
            }
        }
    }

    /** Removes what a write that never finished left behind; no handle was ever returned for it. */
    void deleteUnfinishedWrites(Predicate<String> name) throws IOException {
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, ".*.tmp")) {
            for (Path file : files) {
                if (name.test(file.getFileName().toString().substring(1))) {
                    Files.deleteIfExists(file);
                }
            }
        }
    }

    private Path file(String name) {
        return directory.resolve(name + SUFFIX);
    }

    private static void requireName(String name) {
        if (!isName(name)) {
            throw new IllegalArgumentException("Secret name must match [A-Za-z0-9_-]{1,160}, got: " + name);
        }
    }

    private static void restrict(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-rw----"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Not a POSIX file system; the directory's own permissions apply.
        }
    }
}

package com.example.lockdowndpc.security;

import android.annotation.SuppressLint;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;

import java.io.FileDescriptor;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/** One provider's in-memory handoff from content write to content call. */
final class ShellPinTransfer {
    static final String EXTRA_NONCE = "pin-nonce";
    static final String STATUS_STDIN_REQUIRED = "pin-stdin-required";
    static final long TTL_MILLIS = 30_000;
    static final int MAX_BYTES = 64;

    private static final int MAX_PENDING = 8;
    private static final Pattern NONCE = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern PATH = Pattern.compile("/pin/([a-z-]{1,32})/([0-9a-f]{32})");

    private final Map<String, Pending> pending = new HashMap<>();
    private final Handler expiryHandler = new Handler(Looper.getMainLooper());
    private final Predicate<FileDescriptor> writerClosed;

    ShellPinTransfer() {
        this(ShellPinTransfer::pipeWriterClosed);
    }

    ShellPinTransfer(Predicate<FileDescriptor> writerClosed) {
        this.writerClosed = writerClosed;
    }

    @SuppressLint("InlinedApi")
    synchronized ParcelFileDescriptor open(int callingUid, Uri uri, String mode)
            throws FileNotFoundException {
        if (callingUid != Process.SHELL_UID) {
            throw new SecurityException("refused-caller");
        }
        var path = PATH.matcher(uri.getEncodedPath() == null ? "" : uri.getEncodedPath());
        if (!"w".equals(mode) || !path.matches()) {
            throw new FileNotFoundException("invalid-pin-transfer");
        }
        String nonce = path.group(2);
        if (pending.containsKey(nonce) || pending.size() >= MAX_PENDING) {
            throw new FileNotFoundException("pin-transfer-unavailable");
        }
        ParcelFileDescriptor[] pipe;
        try {
            pipe = ParcelFileDescriptor.createPipe();
        } catch (IOException exception) {
            throw new FileNotFoundException("pin-transfer-unavailable");
        }
        Pending entry = new Pending(nonce, path.group(1), pipe[0]);
        pending.put(nonce, entry);
        if (!expiryHandler.postDelayed(entry, TTL_MILLIS)) {
            pending.remove(nonce);
            close(pipe[0]);
            close(pipe[1]);
            throw new FileNotFoundException("pin-transfer-unavailable");
        }
        return pipe[1];
    }

    Credentials consume(String method, String nonce, boolean replace) {
        if (nonce == null || !NONCE.matcher(nonce).matches()) {
            return null;
        }
        Pending entry = take(nonce);
        if (entry == null) {
            return null;
        }
        try (InputStream stream = new ParcelFileDescriptor.AutoCloseInputStream(entry.reader)) {
            if (SystemClock.elapsedRealtime() >= entry.expiresAt || !entry.method.equals(method)
                    || !writerClosed.test(entry.reader.getFileDescriptor())) {
                return null;
            }
            return readCredentials(stream, replace);
        } catch (IOException exception) {
            return null;
        }
    }

    private synchronized Pending take(String nonce) {
        Pending entry = pending.remove(nonce);
        if (entry != null) {
            expiryHandler.removeCallbacks(entry);
        }
        return entry;
    }

    private static boolean pipeWriterClosed(FileDescriptor reader) {
        // content write finishes before content call. POLLHUP confirms there can be no
        // more bytes, so a stalled writer cannot hold a Binder thread in a read.
        StructPollfd poll = new StructPollfd();
        poll.fd = reader;
        poll.events = (short) OsConstants.POLLIN;
        try {
            return Os.poll(new StructPollfd[]{poll}, 0) == 1
                    && (poll.revents & OsConstants.POLLHUP) != 0;
        } catch (ErrnoException exception) {
            return false;
        }
    }

    private static Credentials readCredentials(InputStream stream, boolean replace) throws IOException {
        byte[] bytes = new byte[MAX_BYTES + 1];
        try {
            int length = 0;
            while (length < bytes.length) {
                int count = stream.read(bytes, length, bytes.length - length);
                if (count == -1) {
                    break;
                }
                length += count;
            }
            if (length > MAX_BYTES) {
                return null;
            }
            for (int i = 0; i < length; i++) {
                byte value = bytes[i];
                if ((value < ' ' || value > '~') && value != '\n' && value != '\r') {
                    return null;
                }
            }
            String payload = new String(bytes, 0, length, StandardCharsets.US_ASCII).replace("\r\n", "\n");
            // A truncated write must never turn a prefix into a different PIN.
            if (!payload.endsWith("\n")) {
                return null;
            }
            payload = payload.substring(0, payload.length() - 1);
            String[] fields = payload.split("\n", -1);
            if (payload.indexOf('\r') >= 0 || fields.length != (replace ? 2 : 1)
                    || fields[0].isEmpty() || (replace && fields[1].isEmpty())) {
                return null;
            }
            return replace ? new Credentials(fields[0], fields[1]) : new Credentials(null, fields[0]);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static void close(ParcelFileDescriptor reader) {
        try {
            reader.close();
        } catch (IOException ignored) {
            // No credentials are reported in transfer errors.
        }
    }

    record Credentials(String current, String pin) {}

    private final class Pending implements Runnable {
        final String nonce;
        final String method;
        final ParcelFileDescriptor reader;
        final long expiresAt = SystemClock.elapsedRealtime() + TTL_MILLIS;

        Pending(String nonce, String method, ParcelFileDescriptor reader) {
            this.nonce = nonce;
            this.method = method;
            this.reader = reader;
        }

        @Override
        public void run() {
            synchronized (ShellPinTransfer.this) {
                if (pending.remove(nonce, this)) {
                    close(reader);
                }
            }
        }
    }
}

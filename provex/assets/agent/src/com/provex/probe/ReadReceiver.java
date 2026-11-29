package com.provex.probe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Process;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.json.JSONObject;

/** Read at most 1 KiB under an ordinary app UID; retain only its digest. */
public final class ReadReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String nonce = intent.getStringExtra("nonce");
        if (nonce == null || !nonce.matches("[a-f0-9]{16,64}")) return;
        JSONObject output = new JSONObject();
        try {
            output.put("nonce", nonce);
            output.put("caller_uid", Process.myUid());
            String packageName = intent.getStringExtra("victim_package");
            String path = intent.getStringExtra("private_path");
            String uriText = intent.getStringExtra("uri");
            if (packageName == null || !packageName.matches("[A-Za-z_][A-Za-z0-9_.]*") ||
                    path != null && (!(path.startsWith("/data/user/0/" + packageName + "/") ||
                    path.startsWith("/data/data/" + packageName + "/")) ||
                    path.contains("/../") || path.endsWith("/..") ||
                    path.contains("/./") || path.endsWith("/.")) ||
                    uriText == null || !uriText.startsWith("content://"))
                throw new IllegalArgumentException("invalid_read_target");
            if (path != null) {
                boolean directDenied;
                try (FileInputStream direct = new FileInputStream(path)) {
                    directDenied = direct.read() < 0;
                } catch (Exception denied) {
                    directDenied = true;
                }
                output.put("direct_read_denied", directDenied);
            }
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            int length = 0;
            int zeroReads = 0;
            byte[] buffer = new byte[256];
            try (InputStream stream = context.getContentResolver().openInputStream(Uri.parse(uriText))) {
                if (stream == null) throw new IllegalStateException("null_stream");
                for (;;) {
                    int count = stream.read(buffer);
                    if (count < 0) break;
                    if (count == 0) {
                        if (++zeroReads >= 4) throw new IllegalStateException("zero_length_reads");
                        continue;
                    }
                    zeroReads = 0;
                    length += count;
                    if (length > 1024) throw new IllegalStateException("read_limit_reached");
                    digest.update(buffer, 0, count);
                }
            }
            StringBuilder hex = new StringBuilder(64);
            for (byte value : digest.digest()) {
                hex.append(Character.forDigit((value >> 4) & 15, 16));
                hex.append(Character.forDigit(value & 15, 16));
            }
            output.put("status", "read_completed");
            output.put("byte_length", length);
            output.put("sha256", hex.toString());
        } catch (Exception error) {
            try {
                output.put("status", "read_failed");
                output.put("error_class", error.getClass().getSimpleName());
            } catch (Exception ignored) { }
        }
        try {
            File file = new File(context.getFilesDir(), "read-" + nonce + ".json");
            try (FileOutputStream stream = new FileOutputStream(file)) {
                stream.write(output.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) { }
    }
}

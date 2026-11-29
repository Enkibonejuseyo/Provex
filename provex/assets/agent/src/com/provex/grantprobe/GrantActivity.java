package com.provex.grantprobe;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/** Observe a returned URI grant without opening the target Provider. */
public final class GrantActivity extends Activity {
    private static final int REQUEST = 419;
    private String nonce;
    private Uri uri;
    private JSONObject evidence;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        nonce = getIntent().getStringExtra("nonce");
        String targetPackage = getIntent().getStringExtra("target_package");
        String component = getIntent().getStringExtra("component");
        String authority = getIntent().getStringExtra("authority");
        if (nonce == null || !nonce.matches("[a-f0-9]{32}") ||
                !validPackage(targetPackage) || !validComponent(component) ||
                !validAuthority(authority)) {
            finish();
            return;
        }
        uri = new Uri.Builder().scheme("content").authority(authority)
                .appendPath("provex-grant-" + nonce).build();
        evidence = new JSONObject();
        try {
            evidence.put("nonce", nonce);
            evidence.put("uri", uri.toString());
            evidence.put("caller_uid", Process.myUid());
            evidence.put("before_read", granted(Intent.FLAG_GRANT_READ_URI_PERMISSION));
            evidence.put("before_write", granted(Intent.FLAG_GRANT_WRITE_URI_PERMISSION));
            evidence.put("status", "started");
            save();
            Intent target = new Intent();
            target.setClassName(targetPackage, component);
            target.setData(uri);
            target.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION |
                            Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            startActivityForResult(target, REQUEST);
        } catch (Exception error) {
            recordError(error);
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST || evidence == null) return;
        try {
            evidence.put("status", "returned");
            evidence.put("result_code", resultCode);
            evidence.put("returned_uri_matches", data != null && uri.equals(data.getData()));
            evidence.put("returned_read_flag", data != null &&
                    (data.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0);
            evidence.put("returned_write_flag", data != null &&
                    (data.getFlags() & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) != 0);
            evidence.put("after_read", granted(Intent.FLAG_GRANT_READ_URI_PERMISSION));
            evidence.put("after_write", granted(Intent.FLAG_GRANT_WRITE_URI_PERMISSION));
            save();
        } catch (Exception error) {
            recordError(error);
        }
        finish();
    }

    private static boolean validPackage(String value) {
        return value != null && value.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+");
    }

    private static boolean validComponent(String value) {
        return value != null && value.matches("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)+");
    }

    private static boolean validAuthority(String value) {
        return value != null && value.matches("[A-Za-z0-9_][A-Za-z0-9_.-]*");
    }

    private boolean granted(int mode) {
        return checkUriPermission(uri, Process.myPid(), Process.myUid(), mode)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void recordError(Exception error) {
        if (evidence == null) return;
        try {
            evidence.put("status", "error");
            evidence.put("error_class", error.getClass().getName());
            save();
        } catch (Exception ignored) { }
        finish();
    }

    private void save() throws Exception {
        File file = new File(getFilesDir(), "reply-" + nonce + ".json");
        try (FileOutputStream stream = new FileOutputStream(file)) {
            stream.write(evidence.toString().getBytes(StandardCharsets.UTF_8));
        }
    }
}

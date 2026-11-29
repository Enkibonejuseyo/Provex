package com.provex.consumerprobe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ComponentName;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import java.util.ArrayList;

/** Starts the victim as the URI owner so Android can grant Provider access. */
public final class LaunchActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        forward(getIntent());
        finish();
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        forward(intent);
        finish();
    }

    private void forward(Intent request) {
        String targetPackage = request.getStringExtra("target_package");
        String component = request.getStringExtra("target_component");
        String action = request.getStringExtra("target_action");
        String uriText = request.getStringExtra("target_uri");
        String mime = request.getStringExtra("target_mime");
        if (targetPackage != null && component != null && action != null && uriText != null && mime != null) {
            Uri uri = Uri.parse(uriText);
            Intent victim = new Intent(action);
            victim.setComponent(new ComponentName(targetPackage, component));
            victim.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            victim.setClipData(ClipData.newRawUri("provex", uri));
            if (Intent.ACTION_VIEW.equals(action)) {
                victim.setDataAndType(uri, mime);
            } else {
                victim.setType(mime);
                if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                    ArrayList<Uri> streams = new ArrayList<>();
                    streams.add(uri);
                    victim.putParcelableArrayListExtra(Intent.EXTRA_STREAM, streams);
                } else {
                    victim.putExtra(Intent.EXTRA_STREAM, uri);
                }
            }
            startActivity(victim);
        }
    }
}

package com.provex.probe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/** A bounded, ordinary-app-UID ContentResolver query for Provex. */
public final class QueryReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String nonce = intent.getStringExtra("nonce");
        if (nonce == null || !nonce.matches("[a-f0-9]{16,64}")) return;
        JSONObject output = new JSONObject();
        try {
            output.put("nonce", nonce);
            String uri = intent.getStringExtra("uri");
            String where = intent.getStringExtra("where");
            String sort = intent.getStringExtra("sort");
            String[] args = intent.getStringArrayExtra("args");
            String[] projection = intent.getStringArrayExtra("projection");
            String responseMode = intent.getStringExtra("response_mode");
            if (responseMode == null) responseMode = "count_and_schema";
            if (!responseMode.equals("count_and_schema") && !responseMode.equals("full_rows"))
                throw new IllegalArgumentException("invalid_response_mode");
            output.put("response_mode", responseMode);
            output.put("args_count", args == null ? -1 : args.length);
            if (uri == null || !uri.startsWith("content://")) throw new IllegalArgumentException("invalid_uri");
            try (Cursor cursor = context.getContentResolver().query(Uri.parse(uri), projection, where, args, sort)) {
                if (cursor == null) {
                    output.put("status", "null_cursor");
                } else {
                    output.put("status", "completed");
                    JSONArray columns = new JSONArray();
                    for (String name : cursor.getColumnNames()) columns.put(name);
                    output.put("columns", columns);
                    JSONArray rows = responseMode.equals("full_rows") ? new JSONArray() : null;
                    int count = 0;
                    while (count < 32 && cursor.moveToNext()) {
                        if (rows != null) {
                            JSONArray row = new JSONArray();
                            for (int i = 0; i < cursor.getColumnCount(); i++) {
                                String value = cursor.getString(i);
                                row.put(value == null ? JSONObject.NULL : value.length() > 1024 ? value.substring(0, 1024) : value);
                            }
                            rows.put(row);
                        }
                        count++;
                    }
                    output.put("row_count_sampled", count);
                    if (rows != null) output.put("rows", rows);
                    output.put("truncated", cursor.moveToNext());
                }
            }
        } catch (Exception error) {
            try {
                output.put("status", "error");
                output.put("error_class", error.getClass().getName());
                // Provider exception text can contain returned data or query input.
                if ("full_rows".equals(output.optString("response_mode")))
                    output.put("error_message", String.valueOf(error.getMessage()));
            } catch (Exception ignored) { }
        }
        try {
            File file = new File(context.getFilesDir(), "reply-" + nonce + ".json");
            try (FileOutputStream stream = new FileOutputStream(file)) {
                stream.write(output.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) { }
    }
}

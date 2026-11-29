package com.provex.consumerprobe;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.FileNotFoundException;
import java.nio.charset.StandardCharsets;

/** Controlled external Provider for Activity file-import tests. */
public final class ProbeProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }

    private static byte[] marker(Uri uri) throws FileNotFoundException {
        String nonce = uri.getQueryParameter("nonce");
        if (nonce == null || !nonce.matches("[a-f0-9]{16,64}"))
            throw new FileNotFoundException("invalid_nonce");
        return ("PROVEX-CONSUMER-" + nonce).getBytes(StandardCharsets.UTF_8);
    }

    @Override public String getType(Uri uri) { return "application/octet-stream"; }

    @Override public Cursor query(Uri uri, String[] projection, String selection,
                                  String[] selectionArgs, String sortOrder) {
        final int size;
        try {
            size = marker(uri).length;
        } catch (FileNotFoundException invalid) {
            return null;
        }
        String name = uri.getQueryParameter("name");
        String nameMode = uri.getQueryParameter("name_mode");
        String data = uri.getQueryParameter("data");
        boolean missingName = "missing".equals(nameMode);
        if ((nameMode != null && !missingName) ||
                (missingName && (name != null || data != null)) ||
                (!missingName && name == null) ||
                (name != null && name.length() > 512) ||
                (data != null && data.length() > 512)) return null;
        MatrixCursor cursor;
        if (data == null) {
            cursor = new MatrixCursor(new String[]{"_display_name", "_size", "_id"});
            cursor.addRow(new Object[]{missingName ? null : name, size, 1});
        } else {
            cursor = new MatrixCursor(new String[]{"_display_name", "_data", "_size", "_id"});
            cursor.addRow(new Object[]{name, data, size, 1});
        }
        return cursor;
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        try {
            byte[] bytes = marker(uri);
            File file = new File(getContext().getCacheDir(),
                    "provex-content-" + uri.getQueryParameter("nonce"));
            try (FileOutputStream stream = new FileOutputStream(file, false)) {
                stream.write(bytes);
            }
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (IOException error) {
            FileNotFoundException failure = new FileNotFoundException(error.getMessage());
            failure.initCause(error);
            throw failure;
        }
    }

    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }
    @Override public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }
}

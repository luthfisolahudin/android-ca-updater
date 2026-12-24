package org.androidca.probe;

import android.app.Instrumentation;
import android.os.Bundle;
import java.net.URL;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Collections;
import javax.net.ssl.HttpsURLConnection;

public final class Probe extends Instrumentation {
    private Bundle args;

    @Override public void onCreate(Bundle arguments) {
        args = arguments;
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            String host = args.getString("host");
            if (host == null) {
                KeyStore store = KeyStore.getInstance("AndroidCAStore");
                store.load(null);
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                StringBuilder ids = new StringBuilder();
                for (String alias : Collections.list(store.aliases())) {
                    if (!alias.startsWith("user:")) continue;
                    byte[] der = store.getCertificate(alias).getEncoded();
                    for (byte b : digest.digest(der)) ids.append(String.format("%02x", b & 255));
                    ids.append(",");
                }
                result.putString("roots", ids.toString());
            } else {
                int timeout = Integer.parseInt(args.getString("timeout"));
                HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + host + "/").openConnection();
                c.setInstanceFollowRedirects(false);
                c.setRequestMethod("HEAD");
                c.setConnectTimeout(timeout);
                c.setReadTimeout(timeout);
                try {
                    result.putString("http", Integer.toString(c.getResponseCode()));
                } finally {
                    c.disconnect();
                }
            }
        } catch (Exception e) {
            result.putString("error", e.getClass().getSimpleName());
        }
        finish(0, result);
    }
}

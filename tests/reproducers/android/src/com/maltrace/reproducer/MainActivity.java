package com.maltrace.reproducer;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

public class MainActivity extends Activity {
    private static final String TEST_DOMAIN = "repro-c2.maltrace.invalid";
    private static final String TEST_IP = "198.51.100.47";
    private static final int TEST_PORT = 4444;
    private static final int MASS_FILE_COUNT = 55;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        final String action = intent != null ? intent.getStringExtra("action") : "";
        if (action == null || action.isEmpty()) {
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                dispatchAction(action);
            }
        }).start();
    }

    private void dispatchAction(String action) {
        if ("dex".equals(action) || "all".equals(action)) {
            triggerDexFile();
        }
        if ("mass_file".equals(action) || "all".equals(action)) {
            triggerMassFiles();
        }
        if ("exec".equals(action) || "all".equals(action)) {
            triggerExec();
        }
        if ("tcp".equals(action) || "all".equals(action)) {
            triggerTcp();
        }
        if ("dns".equals(action) || "all".equals(action)) {
            triggerDns();
        }
    }

    private void triggerDns() {
        try {
            InetAddress.getByName(TEST_DOMAIN);
        } catch (Exception ignored) {
        }
    }

    private void triggerTcp() {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(TEST_IP, TEST_PORT), 1200);
        } catch (Exception ignored) {
        } finally {
            try {
                socket.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void triggerDexFile() {
        File dexFile = new File(getFilesDir(), "repro_payload.dex");
        try (FileOutputStream fos = new FileOutputStream(dexFile)) {
            fos.write(new byte[]{'d', 'e', 'x', '\n', '0', '3', '5', 0});
        } catch (Exception ignored) {
        }
        try (FileInputStream fis = new FileInputStream(dexFile)) {
            fis.read();
        } catch (Exception ignored) {
        }
    }

    private void triggerMassFiles() {
        File dir = new File(getCacheDir(), "maltrace_mass_repro");
        dir.mkdirs();
        for (int i = 0; i < MASS_FILE_COUNT; i++) {
            File f = new File(dir, "item_" + i + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(65);
            } catch (Exception ignored) {
            }
        }
        for (int i = 0; i < MASS_FILE_COUNT; i++) {
            new File(dir, "item_" + i + ".tmp").delete();
        }
    }

    private void triggerExec() {
        try {
            Process proc = Runtime.getRuntime().exec(new String[]{"/system/bin/id"});
            proc.waitFor();
        } catch (Exception ignored) {
        }
    }
}

package app.radon;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

final class ConnectionTools {
    enum LanState { OFF, STARTING, READY, STOPPING }

    record LanSettings(String address, int port, String password) {
        String uri() { return "socks5://radon:" + password + "@" + address + ":" + port; }
    }

    private final Context context;
    private final RadonSession session;
    private final Handler main = new Handler(Looper.getMainLooper());
    Runnable listener;

    boolean exitChecking;
    JSONArray exits;
    String exitMessage = "";
    String domain = "";
    boolean dnsChecking;
    JSONObject dnsResults;
    String dnsTitle = "";
    String dnsMessage = "";
    LanState lanState = LanState.OFF;
    LanSettings lanSettings;
    String lanMessage = "";

    ConnectionTools(Context context, RadonSession session) {
        this.context = context;
        this.session = session;
    }

    void update() {
        if (listener != null) listener.run();
    }

    void checkExit() {
        var vpn = session.connectedService();
        if (vpn != null && !exitChecking) vpn.checkToolExits();
    }

    void toggleSharing() {
        var vpn = session.connectedService();
        if (vpn == null) return;
        if (lanState == LanState.OFF) vpn.startLanSharing();
        else if (lanState == LanState.READY || lanState == LanState.STARTING) vpn.stopLanSharing();
    }

    void checkDomain(String input) {
        if (dnsChecking) return;
        final String name;
        try {
            String trimmed = input.trim();
            if (trimmed.endsWith(".")) trimmed = trimmed.substring(0, trimmed.length() - 1);
            name = IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES);
            if (name.length() > 253 || !name.contains(".") || name.endsWith(".") || name.matches("[0-9.]+")) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException invalid) {
            dnsMessage = "Введите домен, например example.com";
            update();
            return;
        }
        var dns = session.routing.dns();
        domain = name;
        dnsTitle = dns.name();
        dnsResults = null;
        dnsMessage = "";
        dnsChecking = true;
        update();
        new Thread(() -> {
            JSONObject results = null;
            Process process = null;
            try {
                String addresses = dns.address().isEmpty() ? RoutingSettings.lookupDnsAddresses(dns.host()) : dns.address();
                process = new ProcessBuilder(WarpScanner.binary(context), "-compare-dns-domain", name,
                        "-dns-provider", dns.host(), "-dns-ip", addresses)
                        .redirectError(new File("/dev/null")).start();
                if (process.waitFor(12, TimeUnit.SECONDS) && process.exitValue() == 0) {
                    var bytes = RoutingSettings.readOutput(process.getInputStream(), 8192);
                    results = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
                }
            } catch (Exception ignored) {
            } finally {
                if (process != null) process.destroyForcibly();
            }
            var completed = results;
            main.post(() -> {
                dnsChecking = false;
                dnsResults = completed;
                dnsMessage = completed == null ? "Не удалось завершить сравнение" : "";
                update();
            });
        }, "radon-dns-compare").start();
    }

    static String password() {
        byte[] key = new byte[18];
        new SecureRandom().nextBytes(key);
        return Base64.encodeToString(key, Base64.NO_PADDING | Base64.NO_WRAP | Base64.URL_SAFE);
    }
}

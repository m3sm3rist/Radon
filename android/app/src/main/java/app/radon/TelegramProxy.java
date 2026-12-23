package app.radon;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import java.security.SecureRandom;

final class TelegramProxy {
    static final String LOOPBACK = "127.0.0.1";
    static final String DEFAULT_DC = "149.154.167.220";
    static final int DEFAULT_PORT = 1443;

    enum State {
        OFF("Выключен"), STARTING("Запускается"), RUNNING("Включён"), STOPPING("Останавливается");
        final String title;
        State(String title) { this.title = title; }
    }

    record Settings(int port, String dc2, String dc4, String secret,
                    boolean cdn, boolean cdnTls, boolean cdnMediaFirst, String cdnDomain) {
        Uri link(boolean telegram) {
            return (telegram ? new Uri.Builder().scheme("tg").authority("proxy")
                    : new Uri.Builder().scheme("https").authority("t.me").path("proxy"))
                    .appendQueryParameter("server", LOOPBACK)
                    .appendQueryParameter("port", Integer.toString(port))
                    .appendQueryParameter("secret", "dd" + secret)
                    .build();
        }
    }

    private final SharedPreferences preferences;
    State state = State.OFF;
    String failure = "";
    String route = "";
    Runnable listener;

    TelegramProxy(Context context) {
        preferences = context.getSharedPreferences("radon_telegram_proxy", Context.MODE_PRIVATE);
    }

    synchronized void migrate() {
        if (preferences.contains("secret")) settings();
    }

    synchronized Settings settings() {
        var saved = preferences.getString("secret", "");
        String secret = SecretStore.open("telegram", saved);
        if (!secret.matches("[0-9a-f]{32}")) {
            byte[] key = new byte[16];
            new SecureRandom().nextBytes(key);
            var hex = new StringBuilder(32);
            for (byte value : key) {
                hex.append(Character.forDigit((value >>> 4) & 15, 16));
                hex.append(Character.forDigit(value & 15, 16));
            }
            secret = hex.toString();
        }
        if (!SecretStore.encrypted(saved) && !preferences.edit().putString("secret", SecretStore.seal("telegram", secret)).commit())
            throw new IllegalStateException("Не удалось сохранить ключ Telegram");
        return new Settings(preferences.getInt("port", DEFAULT_PORT), preferences.getString("dc2", DEFAULT_DC),
                preferences.getString("dc4", DEFAULT_DC), secret, preferences.getBoolean("cdn", false) && !preferences.getString("cdn_domain", "").isEmpty(),
                true, preferences.getBoolean("cdn_media_first", false),
                preferences.getString("cdn_domain", ""));
    }

    void save(int port, String dc2, String dc4, boolean cdn, boolean cdnTls, boolean cdnMediaFirst, String cdnDomain) {
        preferences.edit().putInt("port", port).putString("dc2", dc2).putString("dc4", dc4)
                .putBoolean("cdn", cdn).putBoolean("cdn_tls", true).putBoolean("cdn_media_first", cdnMediaFirst)
                .putString("cdn_domain", cdnDomain).apply();
        set(State.OFF, "");
    }

    void set(State next, String detail) {
        state = next;
        failure = detail;
        if (next != State.RUNNING) route = "";
        if (listener != null) listener.run();
    }

    void updateRoute(String detail) {
        if (state != State.RUNNING || detail.equals(route)) return;
        route = detail;
        if (listener != null) listener.run();
    }

    static boolean validDC(String value) {
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) return false;
        for (String octet : octets) {
            if (!octet.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(octet) > 255) return false;
        }
        try { return AddressPolicy.external(java.net.InetAddress.getByName(value)); }
        catch (java.net.UnknownHostException invalid) { return false; }
    }

    static boolean validCdnDomain(String value) {
        if (value.isEmpty()) return true;
        if (value.length() > 243 || !value.contains(".") || value.matches("[0-9.]+")) return false;
        for (String label : value.split("\\.", -1)) {
            if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) return false;
        }
        return true;
    }
}

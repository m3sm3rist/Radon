package app.radon;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class RoutingSettings {
    enum Route {
        WARP("WARP"), PROXY("WARP с прокси"), BYPASS("Вне VPN");

        final String label;
        Route(String label) { this.label = label; }
    }

    record App(String name, String packageName, android.graphics.drawable.Drawable icon) {}
    record Dns(String id, String name, String host, String address, boolean ai) {}
    record DnsProbe(String status, String detail, boolean available) {}
    record Snapshot(Map<String, Route> apps, String proxy, Dns dns) {}

    private static final java.util.concurrent.ExecutorService DNS_LOOKUPS = Executors.newFixedThreadPool(4);
    static final List<Dns> DNS = List.of(
            new Dns("default", "Как в WARP", "cloudflare-dns.com", "1.1.1.1", false),
            new Dns("cloudflare", "Cloudflare", "cloudflare-dns.com", "1.1.1.1", false),
            new Dns("google", "Google Public DNS", "dns.google", "8.8.8.8", false),
            new Dns("quad9", "Quad9", "dns.quad9.net", "9.9.9.9", false),
            new Dns("geohide", "GeoHide", "dns.geohide.ru", "", true),
            new Dns("magicdns", "Magic DNS", "dns.magicdns.ru", "", true),
            new Dns("dns-ai", "DNS AI", "dns.dns-ai.ru", "", true),
            new Dns("dagami", "Dagami", "dns.dagami.ru", "", true),
            new Dns("bezmezhau", "Без межаў", "dns.bezmezhau.com", "", true),
            new Dns("malw", "malw.link", "dns.malw.link", "", true));

    private final SharedPreferences preferences;
    final ProxyProfiles proxies;

    RoutingSettings(Context context) {
        preferences = context.getSharedPreferences("radon_routes", Context.MODE_PRIVATE);
        proxies = new ProxyProfiles(preferences);
    }

    boolean multiHop() { return preferences.getBoolean("multi_hop", false) && proxies.active() != null; }
    void setMultiHop(boolean value) { preferences.edit().putBoolean("multi_hop", value).apply(); }
    Dns dns() {
        String selected = preferences.getString("dns", "default");
        return DNS.stream().filter(entry -> entry.id().equals(selected)).findFirst().orElse(DNS.get(0));
    }
    void setDns(Dns value) { preferences.edit().putString("dns", value.id()).apply(); }

    Route route(String packageName) { return parseRoute(preferences.getString("app." + packageName, "")); }

    void setRoute(String packageName, Route route) {
        var edit = preferences.edit();
        if (route == Route.WARP) edit.remove("app." + packageName);
        else edit.putString("app." + packageName, route.name());
        edit.apply();
    }

    Snapshot snapshot() {
        var apps = new HashMap<String, Route>();
        for (var entry : preferences.getAll().entrySet()) {
            if (entry.getKey().startsWith("app.") && entry.getValue() instanceof String value) {
                apps.put(entry.getKey().substring(4), parseRoute(value));
            }
        }
        var selected = proxies.active();
        return new Snapshot(Map.copyOf(apps), multiHop() && selected != null ? selected.uri() : "", dns());
    }

    private static Route parseRoute(String name) {
        return switch (name) {
            case "BYPASS" -> Route.BYPASS;
            case "PROXY" -> Route.PROXY;
            default -> Route.WARP;
        };
    }

    static List<App> apps(Context context) {
        PackageManager manager = context.getPackageManager();
        var launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        var seen = new java.util.HashSet<String>();
        var apps = new ArrayList<App>();
        for (var entry : manager.queryIntentActivities(launcher, 0)) {
            String name = entry.activityInfo.packageName;
            if (!name.equals(context.getPackageName()) && seen.add(name)) {
                try {
                    apps.add(new App(entry.loadLabel(manager).toString(), name, entry.loadIcon(manager)));
                } catch (RuntimeException removed) {
                    // Packages can disappear during enumeration.
                }
            }
        }
        apps.sort(Comparator.comparing(app -> app.name().toLowerCase(Locale.getDefault())));
        return apps;
    }

    static ProxyProfiles.Endpoint validateProxy(Context context, String uri) throws Exception {
        Process process = new ProcessBuilder(WarpScanner.binary(context), "-check-proxy", "-")
                .redirectErrorStream(true).start();
        try {
                try (var out = process.getOutputStream()) { out.write(uri.getBytes(StandardCharsets.UTF_8)); }
                if (!process.waitFor(3, TimeUnit.SECONDS)) throw new IOException("Проверка ссылки заняла слишком много времени");
                String detail = new String(readOutput(process.getInputStream(), 700), StandardCharsets.UTF_8).trim();
                if (process.exitValue() != 0) {
                    throw new IOException(detail.isEmpty() ? "Формат ссылки не поддерживается" : detail);
                }
                var endpoint = new org.json.JSONObject(detail);
                return new ProxyProfiles.Endpoint(endpoint.getString("host"), endpoint.getInt("port"));
        } finally {
            process.destroyForcibly();
        }
    }

    static DnsProbe checkDns(Context context, Dns dns) throws Exception {
        String addresses = dns.address().isEmpty() ? lookupDnsAddresses(dns.host()) : dns.address();
        var process = new ProcessBuilder(WarpScanner.binary(context), "-check-dns", dns.host(), "-dns-ip", addresses)
                .redirectErrorStream(true).start();
        try {
            if (!process.waitFor(8, TimeUnit.SECONDS)) return new DnsProbe("Таймаут проверки", "", false);
            String result = new String(readOutput(process.getInputStream(), 512), StandardCharsets.UTF_8).trim();
            if (process.exitValue() != 0) {
                String status = result.startsWith("bootstrap:") ? "Не удалось найти IP" : "Нет ответа DoT/DoH";
                return new DnsProbe(status, result, false);
            }
            String[] fields = result.split(" ", 2);
            if (fields.length == 2 && (fields[0].equals("DoT") || fields[0].equals("DoH"))) {
                return new DnsProbe("Доступен · " + fields[0] + " · " + Long.parseLong(fields[1]) + " мс", "", true);
            }
            return new DnsProbe("Ошибка проверки", "Некорректный результат проверки DNS", false);
        } finally {
            process.destroy();
        }
    }

    static String lookupDnsAddresses(String host) throws InterruptedException {
        var lookup = DNS_LOOKUPS.submit(() -> InetAddress.getAllByName(host));
        try {
            var addresses = new ArrayList<String>();
            for (InetAddress address : lookup.get(2, TimeUnit.SECONDS)) {
                if (AddressPolicy.external(address)) {
                    addresses.add(address.getHostAddress());
                }
            }
            return String.join(",", addresses);
        } catch (ExecutionException | TimeoutException unavailable) {
            return "";
        } finally {
            lookup.cancel(true);
        }
    }

    static byte[] readOutput(InputStream input, int limit) throws IOException {
        byte[] data = new byte[limit];
        int offset = 0;
        while (offset < limit) {
            int length = input.read(data, offset, limit - offset);
            if (length < 0) break;
            offset += length;
        }
        return java.util.Arrays.copyOf(data, offset);
    }

}

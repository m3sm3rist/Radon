package app.radon;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.format.Formatter;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.text.DateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;

final class ConnectionDiagnostics {
    record Line(String label, String value) {}
    record Event(long time, String stage, String detail, boolean failed) {}
    record Probe(long time, Network network, List<Line> lines) {}
    record Section(String title, List<Line> lines) {}
    static final String PING = "RTT DNS по UDP", JITTER = "Джиттер", LOSS = "Потери в DNS-пробе";

    private static final int MAX_EVENTS = 1200;
    private static final String HOST = "www.cloudflare.com";
    private final Context context;
    private final android.content.SharedPreferences preferences;
    private final ArrayDeque<Event> journal = new ArrayDeque<>();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable publish = this::publishJournal;
    private boolean publicationPending;
    Runnable journalListener;

    ConnectionDiagnostics(Context context) {
        this.context = context;
        preferences = context.getSharedPreferences("radon_diagnostics", Context.MODE_PRIVATE);
        try {
            var entries = new JSONArray(preferences.getString("journal", "[]"));
            for (int i = Math.max(0, entries.length() - MAX_EVENTS); i < entries.length(); i++) {
                var entry = entries.getJSONObject(i);
                journal.add(new Event(entry.getLong("time"), entry.getString("stage"),
                        entry.getString("detail"), entry.getBoolean("failed")));
            }
        } catch (JSONException ignored) { }
    }

    void record(String stage, String detail, boolean failed) {
        if (journal.size() >= MAX_EVENTS) journal.removeFirst();
        journal.add(new Event(System.currentTimeMillis(), stage, detail, failed));
        if (!publicationPending) {
            publicationPending = true;
            main.postDelayed(publish, 250);
        }
    }

    private void publishJournal() {
        publicationPending = false;
        var entries = new JSONArray();
        for (var event : journal) {
            try {
                entries.put(new JSONObject().put("time", event.time()).put("stage", event.stage())
                        .put("detail", event.detail()).put("failed", event.failed()));
            } catch (JSONException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
        preferences.edit().putString("journal", entries.toString()).apply();
        if (journalListener != null) journalListener.run();
    }

    boolean hasEvents() { return !journal.isEmpty(); }

    void clear() {
        main.removeCallbacks(publish);
        publicationPending = false;
        journal.clear();
        preferences.edit().remove("journal").apply();
        if (journalListener != null) journalListener.run();
    }

    String logText() {
        var text = new StringBuilder();
        var clock = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM);
        for (var event : journal) {
            if (text.length() > 0) text.append('\n');
            text.append(clock.format(new Date(event.time()))).append("  ")
                    .append(event.failed() ? "ERROR" : "INFO").append("  [").append(event.stage())
                    .append("] ").append(event.detail());
        }
        return text.toString();
    }

    Network activeNetwork() {
        return context.getSystemService(ConnectivityManager.class).getActiveNetwork();
    }

    List<Line> network() {
        var manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        if (network == null) return List.of(new Line("Активная сеть", "Отсутствует"));
        var capabilities = manager.getNetworkCapabilities(network);
        var properties = manager.getLinkProperties(network);
        var rows = new ArrayList<Line>();
        if (capabilities != null) {
            var modes = new ArrayList<String>();
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) modes.add("VPN");
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) modes.add("Wi-Fi");
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) modes.add("Мобильная");
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) modes.add("Ethernet");
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) modes.add("Bluetooth");
            rows.add(new Line("Активная сеть", modes.isEmpty() ? "Подключена" : String.join(" · ", modes)));
            rows.add(new Line("Доступ в интернет по Android",
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                            ? "Требуется вход в сеть"
                            : capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                            ? "Подтверждён" : "Не подтверждён"));
        }
        if (properties != null) {
            String iface = properties.getInterfaceName();
            if (iface != null) rows.add(new Line("Интерфейс Android", iface));
            if (Build.VERSION.SDK_INT >= 29 && properties.getMtu() > 0) {
                rows.add(new Line("MTU по Android", properties.getMtu() + " Б"));
            }
            var addresses = new ArrayList<String>();
            for (var address : properties.getLinkAddresses()) {
                var ip = address.getAddress();
                if (!ip.isLinkLocalAddress()) addresses.add(ip.getHostAddress() + "/" + address.getPrefixLength());
            }
            if (!addresses.isEmpty()) rows.add(new Line("Локальные адреса", String.join(" · ", addresses)));
            var resolvers = new ArrayList<String>();
            for (var address : properties.getDnsServers()) resolvers.add(address.getHostAddress());
            if (!resolvers.isEmpty()) rows.add(new Line("DNS интерфейса", String.join(" · ", resolvers)));
            if (Build.VERSION.SDK_INT >= 28) {
                var privateDns = properties.getPrivateDnsServerName();
                rows.add(new Line("Private DNS Android", privateDns != null ? privateDns :
                        properties.isPrivateDnsActive() ? "Автоматический · активен" : "Не активен"));
            }
        }
        return rows;
    }

    Probe check(Network network) {
        var rows = new ArrayList<Line>();
        if (network == null) return new Probe(System.currentTimeMillis(), null,
                List.of(new Line("Активная проверка", "Нет активной сети")));
        long start = SystemClock.elapsedRealtime();
        try (var socket = network.getSocketFactory().createSocket()) {
            var ip = InetAddress.getByAddress(new byte[]{1, 1, 1, 1});
            socket.connect(new InetSocketAddress(ip, 443), 2500);
            rows.add(new Line("TCP 1.1.1.1:443", "Соединение открыто · " + elapsed(start)));
        } catch (IOException error) {
            rows.add(new Line("TCP 1.1.1.1:443", errorName(error)));
        }
        start = SystemClock.elapsedRealtime();
        try {
            var addresses = network.getAllByName(HOST);
            rows.add(new Line("Разрешение DNS", addresses.length + " адресов · " + elapsed(start)));
        } catch (IOException error) {
            rows.add(new Line("Разрешение DNS", errorName(error)));
            rows.add(new Line("HTTPS Cloudflare", "Проверка требует разрешения DNS"));
            return new Probe(System.currentTimeMillis(), network, List.copyOf(rows));
        }
        HttpsURLConnection connection = null;
        start = SystemClock.elapsedRealtime();
        try {
            connection = (HttpsURLConnection) network.openConnection(new URL("https://" + HOST + "/cdn-cgi/trace"), Proxy.NO_PROXY);
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(3500);
            connection.setReadTimeout(3500);
            int status = connection.getResponseCode();
            rows.add(new Line("HTTPS Cloudflare", "HTTP " + status + " · " + elapsed(start)));
            if (status == 200) {
                try (var input = connection.getInputStream()) {
                    byte[] data = new byte[4096];
                    int size = 0;
                    while (size < data.length) {
                        int chunk = input.read(data, size, data.length - size);
                        if (chunk <= 0) break;
                        size += chunk;
                    }
                    if (size > 0) addTrace(rows, new String(data, 0, size, java.nio.charset.StandardCharsets.US_ASCII));
                }
            }
        } catch (IOException error) {
            rows.add(new Line("HTTPS Cloudflare", errorName(error)));
        } finally {
            if (connection != null) connection.disconnect();
        }
        return new Probe(System.currentTimeMillis(), network, List.copyOf(rows));
    }

    private static void addTrace(List<Line> rows, String trace) {
        for (var line : trace.split("\\r?\\n")) {
            int split = line.indexOf('=');
            if (split < 0) continue;
            String value = line.substring(split + 1);
            switch (line.substring(0, split)) {
                case "ip" -> { if (value.matches("[0-9a-fA-F:.]{3,45}")) rows.add(new Line("Внешний IP запроса", value)); }
                case "loc" -> { if (value.matches("[A-Z]{2}")) rows.add(new Line("Страна IP по Cloudflare", value)); }
                case "colo" -> { if (value.matches("[A-Z]{3}")) rows.add(new Line("ЦОД HTTPS-проверки", value)); }
                case "warp" -> { if (value.matches("on|off|plus")) rows.add(new Line("Признак WARP по Cloudflare", value)); }
                default -> { }
            }
        }
    }

    List<Section> snapshot(RadonSession session, String state) {
        var sections = new ArrayList<Section>();
        var connection = new ArrayList<Line>();
        connection.add(new Line("Состояние", state));
        var transport = session.activeTransport();
        connection.add(new Line("Транспорт", transport.label));
        if (transport != session.transport) connection.add(new Line("Предпочтительный транспорт", session.transport.label));
        if (transport == Transport.AMNEZIA) {
            var preset = session.activePreset();
            connection.add(new Line("Пресет AWG", preset.title + " · " + preset.detail));
        }
        var endpoint = session.activeEndpoint();
        if (endpoint != null) {
            connection.add(new Line("Эндпоинт", endpoint.display() +
                    (endpoint.transportLabel().isEmpty() ? "" : " · " + endpoint.transportLabel())));
            connection.add(new Line("RTT при сканировании", latency(endpoint.rtt())));
        }
        if (session.scanMillis > 0) {
            connection.add(new Line("Последний поиск", session.endpoints.size() + " адресов · " + session.scanMillis + " мс"));
        }
        connection.add(new Line("Профиль WARP",
                (transport == Transport.MASQUE ? session.hasMasqueAccount : session.hasAccount)
                        ? "Сохранён" : "Отсутствует"));
        boolean active = session.phase == RadonSession.Phase.CONNECTED;
        if (active) {
            connection.add(new Line("MTU туннеля", session.effectiveMtu + " Б"));
            if (session.effectiveMssBudget > 0) {
                int budget = session.effectiveMssBudget;
                connection.add(new Line("TCP MSS, верхняя граница", "IPv4 " + (budget - 40) + " Б · IPv6 " + (budget - 60) + " Б"));
            }
            connection.add(new Line("Время подключения", duration(SystemClock.elapsedRealtime() - session.connectedSince)));
        }
        connection.add(new Line("Adaptive MTU", session.adaptiveMtu ? "Включён" : "Выключен"));
        connection.add(new Line("Adaptive Engine", session.adaptiveOptions().enabled() ? "Включён" : "Выключен"));
        if (!session.message.isBlank()) connection.add(new Line("Последнее сообщение", session.message));
        sections.add(new Section("Туннель WARP", connection));
        sections.add(new Section("Сеть Android", network()));
        if (active && !session.networkBeforeVpn.isEmpty()) {
            sections.add(new Section("Сеть при запуске VPN", session.networkBeforeVpn));
        }

        var dns = session.routing.dns();
        var routes = session.routing.snapshot();
        var routing = new ArrayList<Line>();
        routing.add(new Line("DNS Radon", dns.name() + " · " + dns.host()));
        routing.add(new Line("Настроенный DNS-транспорт",
                dns.id().equals("default") && routes.proxy().isEmpty() ? "Системный DNS интерфейса VPN" : "DoT · резерв DoH"));
        routing.add(new Line("Multi-Hop", routes.proxy().isEmpty() ? "Выключен" : "Включён"));
        var proxy = session.routing.proxies.active();
        if (!routes.proxy().isEmpty() && proxy != null) {
            routing.add(new Line("Тип прокси", proxy.protocol()));
            routing.add(new Line("Этап прокси", !session.proxyHealth.isEmpty() ? session.proxyHealth
                    : session.connectionStage >= 2 ? "HTTPS подтверждён через прокси"
                    : session.connectionStage == 1 ? "WARP подтверждён · проверка прокси" : "Ожидает WARP"));
        }
        long bypass = routes.apps().values().stream().filter(route -> route == RoutingSettings.Route.BYPASS).count();
        long proxied = routes.apps().values().stream().filter(route -> route == RoutingSettings.Route.PROXY).count();
        routing.add(new Line("Правила приложений", "Через прокси " + proxied + " · обход VPN " + bypass));
        sections.add(new Section("DNS и маршрутизация", routing));

        var metrics = new ArrayList<>(qualityRows(session));
        metrics.add(new Line("Трафик последней сессии", traffic(session)));
        sections.add(new Section("Качество и трафик", metrics));
        if (session.probe != null && java.util.Objects.equals(session.probe.network(), activeNetwork())) {
            var measured = new ArrayList<>(session.probe.lines());
            measured.add(new Line("Время проверки", timestamp(session.probe.time())));
            sections.add(new Section("Проверка сети Radon", measured));
        }
        sections.add(new Section("Система", List.of(
                new Line("Версия", appVersion(context)),
                new Line("Android", Build.VERSION.RELEASE + " · API " + Build.VERSION.SDK_INT),
                new Line("VPN-разрешение", android.net.VpnService.prepare(context) == null ? "Предоставлено" : "Требуется"),
                new Line("Уведомления", VpnNotification.allowed(context) ? "Разрешены" : "Отключены"))));
        return sections;
    }

    static List<Line> qualityRows(RadonSession session) {
        var quality = session.quality;
        if (quality != null) return List.of(new Line(PING, latency(quality.ping())),
                new Line(JITTER, latency(quality.jitter())),
                new Line(LOSS, String.format(Locale.getDefault(), "%.1f%%", quality.loss())));
        String pending = session.phase == RadonSession.Phase.CONNECTED ? "Замер ещё не получен" : "Нужен активный VPN";
        return List.of(new Line(PING, pending), new Line(JITTER, "—"), new Line(LOSS, "—"));
    }

    String report(List<Section> sections) {
        var text = new StringBuilder("Radon · Диагностика\n").append(timestamp(System.currentTimeMillis())).append('\n');
        text.append("\nЖурнал\n").append(logText()).append('\n');
        for (var section : sections) {
            text.append('\n').append(section.title()).append('\n');
            for (var line : section.lines()) text.append(line.label()).append(" — ").append(line.value()).append('\n');
        }
        return text.toString();
    }

    String traffic(RadonSession session) {
        return context.getString(R.string.traffic_total, Formatter.formatFileSize(context, session.sessionDownload),
                Formatter.formatFileSize(context, session.sessionUpload));
    }

    static String timestamp(long time) {
        return DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(new Date(time));
    }

    private static String appVersion(Context context) {
        try {
            return context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName;
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
            return "Radon";
        }
    }

    private static String duration(long time) {
        long seconds = Math.max(0, time / 1000);
        return String.format(Locale.getDefault(), "%d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60);
    }

    private static String latency(double millis) { return Double.isNaN(millis) ? "Нет ответа" : Math.round(millis) + " мс"; }
    private static String elapsed(long start) { return (SystemClock.elapsedRealtime() - start) + " мс"; }

    private static String errorName(IOException error) {
        if (error instanceof java.net.UnknownHostException) return "Имя не разрешено";
        if (error instanceof java.net.SocketTimeoutException) return "Истекло время ожидания";
        if (error instanceof javax.net.ssl.SSLException) return "Ошибка TLS";
        if (error instanceof java.net.ConnectException) return "TCP-соединение недоступно";
        return "Сетевая ошибка (" + error.getClass().getSimpleName() + ")";
    }
}

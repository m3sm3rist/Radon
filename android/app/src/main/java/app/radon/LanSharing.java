package app.radon;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;

import java.io.IOException;
import java.net.Inet4Address;
import java.util.function.Consumer;

final class LanSharing {
    private record Wifi(Network network, LinkAddress address) {}

    private final NativeVpnService vpn;
    private final ConnectionTools tools;
    private final Handler main;
    private final Consumer<String> send;
    private final int id;
    private final ConnectivityManager manager;
    private Wifi wifi;
    private ScanProtector protector;
    private String password;
    private boolean watching;
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onLost(Network network) {
            if (wifi != null && wifi.network().equals(network)) stop("Прокси остановлен · Wi-Fi отключён");
        }

        @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
            if (wifi != null && wifi.network().equals(network) && !properties.getLinkAddresses().contains(wifi.address())) {
                stop("Прокси остановлен · адрес Wi-Fi изменился");
            }
        }
    };

    LanSharing(NativeVpnService vpn, ConnectionTools tools, Handler main, Consumer<String> send, int id) {
        this.vpn = vpn;
        this.tools = tools;
        this.main = main;
        this.send = send;
        this.id = id;
        manager = vpn.getSystemService(ConnectivityManager.class);
    }

    void start() {
        try {
            wifi = findWifi();
            if (wifi == null) {
                close("Подключитесь к Wi-Fi с адресом IPv4");
                return;
            }
            password = ConnectionTools.password();
            protector = new ScanProtector(vpn, "radon-wifi-", wifi.network());
            manager.registerNetworkCallback(new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback, main);
            watching = true;
            if (!stillConnected()) {
                close("Сеть Wi-Fi изменилась");
                return;
            }
            tools.lanState = ConnectionTools.LanState.STARTING;
            tools.lanMessage = "";
            tools.update();
            send.accept("LAN_START " + id + " " + wifi.address() + " " + password + " " + protector.name);
            main.postDelayed(() -> {
                if (wifi != null && tools.lanState == ConnectionTools.LanState.STARTING) {
                    stop("Не удалось запустить SOCKS5");
                }
            }, 5500);
        } catch (IOException | RuntimeException unavailable) {
            close("Не удалось подготовить SOCKS5 для этой сети");
        }
    }

    private boolean stillConnected() {
        var properties = manager.getLinkProperties(wifi.network());
        return properties != null && properties.getLinkAddresses().contains(wifi.address());
    }

    private Wifi findWifi() {
        Wifi local = null;
        for (var network : manager.getAllNetworks()) {
            var caps = manager.getNetworkCapabilities(network);
            var properties = manager.getLinkProperties(network);
            if (caps == null || properties == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue;
            for (var address : properties.getLinkAddresses()) {
                var ip = address.getAddress();
                if (!(ip instanceof Inet4Address) || ip.isLoopbackAddress() || ip.isLinkLocalAddress()
                        || ip.isAnyLocalAddress() || !ip.isSiteLocalAddress() || address.getPrefixLength() < 16 || address.getPrefixLength() > 30) continue;
                var candidate = new Wifi(network, address);
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return candidate;
                local = candidate;
                break;
            }
        }
        return local;
    }

    void onReply(String[] fields) {
        if (wifi == null || fields.length < 3 || !fields[1].equals(Integer.toString(id))) return;
        switch (fields[2]) {
            case "READY" -> {
                if (tools.lanState != ConnectionTools.LanState.STARTING) return;
                if (!stillConnected() || fields.length != 4) {
                    stop("Прокси остановлен · Wi-Fi изменился");
                    return;
                }
                int port;
                try { port = Integer.parseInt(fields[3]); } catch (NumberFormatException invalid) { port = 0; }
                if (port < 1 || port > 65535) {
                    stop("Движок вернул некорректный порт SOCKS5");
                    return;
                }
                tools.lanState = ConnectionTools.LanState.READY;
                tools.lanSettings = new ConnectionTools.LanSettings(wifi.address().getAddress().getHostAddress(), port, password);
                tools.update();
            }
            case "ERROR" -> {
                if (tools.lanState != ConnectionTools.LanState.STOPPING) close("Не удалось открыть SOCKS5 в этой сети Wi-Fi");
            }
            case "STOPPED" -> close(tools.lanMessage);
            default -> { }
        }
    }

    void stop(String reason) {
        if (wifi == null || tools.lanState == ConnectionTools.LanState.STOPPING) return;
        tools.lanState = ConnectionTools.LanState.STOPPING;
        tools.lanSettings = null;
        tools.lanMessage = reason;
        send.accept("LAN_STOP " + id);
        tools.update();
        main.postDelayed(() -> {
            if (wifi != null && tools.lanState == ConnectionTools.LanState.STOPPING) {
                tools.lanMessage = "Нет подтверждения остановки прокси. Отключаем VPN";
                tools.update();
                vpn.disconnect();
            }
        }, 4000);
    }

    void close(String reason) {
        if (watching) {
            watching = false;
            manager.unregisterNetworkCallback(callback);
        }
        if (protector != null) {
            try { protector.close(); } catch (IOException ignored) { }
            protector = null;
        }
        wifi = null;
        password = null;
        tools.lanSettings = null;
        tools.lanState = ConnectionTools.LanState.OFF;
        tools.lanMessage = reason;
        tools.update();
    }
}

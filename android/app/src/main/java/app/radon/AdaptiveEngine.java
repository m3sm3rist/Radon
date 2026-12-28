package app.radon;

import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Handler;
import android.os.Looper;

import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Main-thread recovery policy for one foreground VPN service lifetime. */
final class AdaptiveEngine implements AutoCloseable {
    record Options(boolean enabled, boolean switchPreset, boolean switchTransport) {}
    record Mode(Transport transport, AwgPreset preset) {}
    private record Step(Mode mode, WarpScanner.Endpoint endpoint) {}
    private record Tried(Mode mode, String address, String variant) {}

    private final NativeVpnService vpn;
    private final RadonSession session;
    private final Options options;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ConnectivityManager connectivity;
    private final java.util.concurrent.ExecutorService scanner = Executors.newSingleThreadExecutor();
    private final ArrayDeque<Step> plan = new ArrayDeque<>();
    private final HashSet<Tried> tried = new HashSet<>();
    private final HashMap<Network, LinkProperties> networks = new HashMap<>();
    private final HashMap<Network, Boolean> validation = new HashMap<>();
    private NativeVpnService.Target anchor;
    private Future<?> scan;
    private int generation;
    private int round;
    private boolean recovering, waiting, closed, watching;
    private final Runnable retry = this::advance;
    private final Runnable topologyChange = this::networkChanged;

    private final ConnectivityManager.NetworkCallback watcher = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) {
            if (closed) return;
            networks.put(network, null);
            topologyChanged();
        }
        @Override public void onLost(Network network) {
            if (closed) return;
            networks.remove(network);
            validation.remove(network);
            topologyChanged();
        }
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
            if (closed || !networks.containsKey(network)) return;
            boolean next = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            if (!java.util.Objects.equals(validation.put(network, next), next)) topologyChanged();
        }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
            if (closed || !networks.containsKey(network)) return;
            if (!properties.equals(networks.put(network, properties))) topologyChanged();
        }
    };

    AdaptiveEngine(NativeVpnService vpn, RadonSession session, Options options) {
        this.vpn = vpn;
        this.session = session;
        this.options = options;
        connectivity = vpn.getSystemService(ConnectivityManager.class);
        var request = new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        try {
            connectivity.registerNetworkCallback(request, watcher, main);
            watching = true;
        } catch (RuntimeException unavailable) {
            session.diagnostics.record("Adaptive Engine", "Android не предоставил уведомления о смене сети", true);
        }
    }

    void failed(NativeVpnService.Target target, String reason) {
        if (closed) return;
        if (!recovering) {
            recovering = true;
            anchor = target;
            round = 0;
            fillPlan();
        }
        session.nativeRecovering(vpn, reason);
        schedule(1_200);
    }

    void ready() {
        if (!recovering) return;
        recovering = waiting = false;
        plan.clear();
        tried.clear();
        main.removeCallbacks(retry);
        session.diagnostics.record("Adaptive Engine", "Работа туннеля восстановлена", false);
    }

    LinkProperties underlyingLink() {
        // Keep Android's default routing. Guessing between two live paths
        // would make MTU larger than the actual egress link.
        return networks.size() == 1 ? networks.values().iterator().next() : null;
    }

    private NetworkScores history;

    NetworkScores scores() {
        var link = underlyingLink();
        if (history == null || link != null) history = new NetworkScores(vpn, link);
        return history;
    }

    private void fillPlan() {
        var ranking = scores();
        tried.clear();
        Mode mode = new Mode(anchor.transport(), anchor.preset());
        plan.add(new Step(mode, anchor.endpoint()));
        if (mode.transport() == session.transport && (mode.transport() != Transport.AMNEZIA || mode.preset() == session.endpointScanPreset)) {
            ranking.rank(session.endpoints, mode.transport(), mode.preset()).stream().filter(endpoint -> !sameEndpoint(endpoint, anchor.endpoint())).limit(2)
                    .forEach(endpoint -> plan.add(new Step(mode, endpoint)));
        }
        plan.add(new Step(mode, null));
        fallbackModes(mode, options, session.awgPreset, session.hasAccount, session.hasMasqueAccount)
                .stream().sorted(java.util.Comparator.comparingInt(ranking::modeScore).reversed())
                .forEach(fallback -> plan.add(new Step(fallback, null)));
    }

    static List<Mode> fallbackModes(Mode mode, Options options, AwgPreset preferredPreset, boolean wg, boolean masque) {
        var fallbacks = new java.util.ArrayList<Mode>();
        if (mode.transport() == Transport.AMNEZIA && options.switchPreset()) {
            for (var preset : AwgPreset.values()) {
                if (preset != mode.preset()) fallbacks.add(new Mode(Transport.AMNEZIA, preset));
            }
        }
        if (options.switchTransport()) {
            for (var transport : Transport.values()) {
                if (transport != mode.transport() && (transport == Transport.MASQUE ? masque : wg)) {
                    fallbacks.add(new Mode(transport, preferredPreset));
                    if (transport == Transport.AMNEZIA && options.switchPreset()) {
                        for (var preset : AwgPreset.values()) {
                            if (preset != preferredPreset) fallbacks.add(new Mode(transport, preset));
                        }
                    }
                }
            }
        }
        return List.copyOf(fallbacks);
    }

    private void advance() {
        if (closed || !recovering) return;
        waiting = false;
        if (watching && networks.isEmpty()) {
            session.nativeRecovering(vpn, "Ожидание доступной сети");
            schedule(15_000);
            return;
        }
        Step step;
        do {
            step = plan.poll();
        } while (step != null && step.endpoint() != null
                && !tried.add(new Tried(step.mode(), step.endpoint().address(), step.endpoint().variant())));
        if (step == null) {
            int delay = 15 << Math.min(round++, 3);
            fillPlan();
            session.nativeRecovering(vpn, "Следующая попытка через " + delay + " с");
            schedule(delay * 1_000L);
        } else if (step.endpoint() == null) {
            scan(step.mode());
        } else {
            connect(step);
        }
    }

    private void connect(Step step) {
        var mode = step.mode();
        try {
            String v4, v6;
            if (mode.transport() == anchor.transport()) {
                v4 = anchor.v4();
                v6 = anchor.v6();
            } else if (mode.transport() == Transport.MASQUE) {
                var profile = MasqueProfile.load(vpn);
                v4 = profile.v4();
                v6 = profile.v6();
            } else {
                var profile = WarpAccount.load(vpn);
                v4 = profile.v4;
                v6 = profile.v6;
            }
            session.nativeRecovering(vpn, "Подключение к " + step.endpoint().address() + " · " + modeName(mode));
            vpn.startRecoveryTarget(new NativeVpnService.Target(mode.transport(), mode.preset(), step.endpoint(), v4, v6));
        } catch (Exception error) {
            session.diagnostics.record("Adaptive Engine", "Не удалось загрузить профиль " + modeName(mode), true);
            schedule(1_200);
        }
    }

    private void scan(Mode mode) {
        session.nativeRecovering(vpn, "Поиск резервных адресов · " + modeName(mode));
        int token = ++generation;
        scan = scanner.submit(() -> {
            List<WarpScanner.Endpoint> candidates = List.of();
            String failure = "";
            try (var protector = new ScanProtector(vpn)) {
                var result = WarpScanner.scan(vpn, mode.transport(), true, mode.preset(), protector.name,
                        text -> main.post(() -> {
                            if (!closed && token == generation) session.diagnostics.record("Сканер восстановления", text, false);
                        }));
                candidates = result.endpoints();
                failure = result.failure();
            } catch (Exception unavailable) {
                failure = "Поиск завершился с ошибкой";
            }
            var found = candidates;
            var detail = failure;
            main.post(() -> {
                if (closed || token != generation) return;
                scan = null;
                session.diagnostics.record("Adaptive Engine", detail.isEmpty()
                        ? "Найдено резервных адресов: " + found.size() : detail, !detail.isEmpty());
                var fresh = scores().rank(found, mode.transport(), mode.preset()).stream().filter(endpoint -> !tried.contains(new Tried(mode, endpoint.address(), endpoint.variant())))
                        .limit(2).collect(java.util.stream.Collectors.toList());
                for (int i = fresh.size() - 1; i >= 0; i--) plan.addFirst(new Step(mode, fresh.get(i)));
                schedule(350);
            });
        });
    }

    private void schedule(long delay) {
        if (closed) return;
        waiting = true;
        main.removeCallbacks(retry);
        main.postDelayed(retry, delay);
    }

    private void topologyChanged() {
        main.removeCallbacks(topologyChange);
        main.postDelayed(topologyChange, 1_500);
    }

    private void networkChanged() {
        if (closed) return;
        session.diagnostics.record("Adaptive Engine", networks.isEmpty()
                ? "Внешняя сеть пропала" : "Состав внешних сетей изменился", false);
        if (!recovering) vpn.checkTunnelHealth();
        else if (waiting && !networks.isEmpty()) schedule(200);
    }

    private static boolean sameEndpoint(WarpScanner.Endpoint a, WarpScanner.Endpoint b) {
        return a.address().equals(b.address()) && a.variant().equals(b.variant());
    }

    static String modeName(Mode mode) {
        return mode.transport().label + (mode.transport() == Transport.AMNEZIA ? " · " + mode.preset().title : "");
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        main.removeCallbacks(retry);
        main.removeCallbacks(topologyChange);
        if (watching) connectivity.unregisterNetworkCallback(watcher);
        if (scan != null) scan.cancel(true);
        scanner.shutdownNow();
    }
}

package app.radon;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;


import java.io.FileNotFoundException;
import java.util.List;
import java.util.concurrent.Executors;

final class RadonSession {
    enum Phase { IDLE, REGISTERING, IMPORTING, SCANNING, CONNECTING, CONNECTED, RECOVERING, DISCONNECTING }

    private final Context context;
    private final RadonSound sounds;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final java.util.concurrent.ExecutorService worker = Executors.newSingleThreadExecutor();
    private NativeVpnService nativeVpn;
    private final java.util.concurrent.ExecutorService qualityWorker = Executors.newSingleThreadExecutor();
    private final java.util.concurrent.ExecutorService diagnosticWorker = Executors.newSingleThreadExecutor();
    private java.util.concurrent.Future<?> qualityTask;
    private int qualityGeneration;
    private final Runnable qualityRound = this::measureQuality;
    TunnelQuality.Result quality;

    Phase phase = Phase.IDLE;
    boolean hasAccount;
    boolean hasMasqueAccount;
    Transport transport;
    private final android.content.SharedPreferences preferences;
    AwgPreset awgPreset;
    AwgPreset endpointScanPreset;
    boolean adaptiveMtu;
    int effectiveMtu = TunnelMtu.DEFAULT;
    int effectiveMssBudget;
    final ConnectionDiagnostics diagnostics;
    List<ConnectionDiagnostics.Line> networkBeforeVpn = List.of();
    ConnectionDiagnostics.Probe probe;
    boolean checkingConnection;
    private int diagnosticGeneration;
    Runnable controlListener;
    boolean testingPresets;
    List<WarpScanner.PresetResult> presetResults = List.of();
    List<WarpScanner.Endpoint> endpoints = List.of();
    WarpScanner.Endpoint selected;
    long scanMillis;
    String message = "";
    Runnable listener;

    final RoutingSettings routing;
    final ProxyChecks proxyChecks;
    final android.content.SharedPreferences traffic;
    int connectionStage;
    boolean connectRequested;
    long sessionDownload, sessionUpload, connectedSince;
    private long runDownload, runUpload;
    private NativeVpnService.Target activeTarget;
    String proxyHealth = "";
    Runnable statsListener;
    Runnable qualityListener;
    record TrafficSample(long download, long upload) {}
    final java.util.ArrayDeque<TrafficSample> samples = new java.util.ArrayDeque<>();
    private long previousSampleAt;

    RadonSession(Context context) {
        this.context = context;
        routing = new RoutingSettings(context);
        diagnostics = new ConnectionDiagnostics(context);
        proxyChecks = new ProxyChecks(context, routing.proxies);
        traffic = context.getSharedPreferences("radon_traffic", Context.MODE_PRIVATE);
        hasAccount = WarpAccount.path(context).isFile();
        hasMasqueAccount = MasqueProfile.path(context).isFile();
        preferences = context.getSharedPreferences("radon", Context.MODE_PRIVATE);
        transport = Transport.parse(preferences.getString("transport", Transport.WIREGUARD.tag));
        awgPreset = AwgPreset.parse(preferences.getString("awg_preset", ""));
        adaptiveMtu = preferences.getBoolean("adaptive_mtu", false);
        sounds = new RadonSound(context, connectionSoundsEnabled());
    }

    boolean connectionSoundsEnabled() { return preferences.getBoolean("connection_sounds", true); }

    void setConnectionSounds(boolean enabled) {
        preferences.edit().putBoolean("connection_sounds", enabled).apply();
        sounds.setEnabled(enabled);
    }

    boolean busy() { return phase != Phase.IDLE && phase != Phase.CONNECTED; }

    boolean canDisconnect() { return phase == Phase.CONNECTED || phase == Phase.RECOVERING; }

    NativeVpnService connectedService() { return phase == Phase.CONNECTED ? nativeVpn : null; }

    AdaptiveEngine.Options adaptiveOptions() {
        return new AdaptiveEngine.Options(preferences.getBoolean("engine_enabled", false),
                preferences.getBoolean("engine_preset", false), preferences.getBoolean("engine_transport", false));
    }

    void setAdaptiveOptions(AdaptiveEngine.Options options) {
        if (phase != Phase.IDLE) return;
        preferences.edit().putBoolean("engine_enabled", options.enabled())
                .putBoolean("engine_preset", options.switchPreset())
                .putBoolean("engine_transport", options.switchTransport()).apply();
        diagnostics.record("Adaptive Engine", options.enabled() ? "Автовосстановление включено" : "Автовосстановление выключено", false);
        changed();
    }

    Transport activeTransport() { return activeTarget == null ? transport : activeTarget.transport(); }
    AwgPreset activePreset() { return activeTarget == null ? awgPreset : activeTarget.preset(); }
    WarpScanner.Endpoint activeEndpoint() { return activeTarget == null ? selected : activeTarget.endpoint(); }

    ConfigExport.Request wireGuardExport() {
        var protocol = activeTransport();
        var endpoint = activeEndpoint();
        if (!hasAccount || protocol == Transport.MASQUE || endpoint == null || busy()) return null;
        int mtu = phase == Phase.CONNECTED ? effectiveMtu : adaptiveMtu ? 0 : TunnelMtu.DEFAULT;
        boolean defaultDns = routing.dns().id().equals("default") && !routing.multiHop();
        return new ConfigExport.Request(protocol, activePreset(), endpoint.address(), mtu, defaultDns);
    }

    void exportConfig(android.net.Uri destination, ConfigExport.Request request) {
        worker.execute(() -> {
            boolean success;
            try {
                ConfigExport.write(context, destination, request);
                success = true;
            } catch (Exception error) {
                success = false;
            }
            boolean saved = success;
            main.post(() -> {
                String result = saved ? "Конфиг сохранён" : "Не удалось сохранить конфиг";
                diagnostics.record("Экспорт WARP", result, !saved);
                android.widget.Toast.makeText(context, result, android.widget.Toast.LENGTH_LONG).show();
            });
        });
    }

    private void changed() {
        if (phase != Phase.CONNECTED) {
            stopQuality();
            quality = null;
        } else if (qualityTask == null && listener != null) {
            measureQuality();
        }
        refreshNotification();
        RadonWidget.update(context, this);
        RadonTile.requestUpdate(context);
        if (listener != null) listener.run();
        if (controlListener != null) controlListener.run();
    }

    void refreshNotification() {
        VpnNotification.update(context, this);
    }

    void listen(Runnable refresh) {
        listener = refresh;
        if (refresh == null) stopQuality();
        else if (phase == Phase.CONNECTED && qualityTask == null) measureQuality();
    }

    private void stopQuality() {
        main.removeCallbacks(qualityRound);
        qualityGeneration++;
        if (qualityTask != null) qualityTask.cancel(true);
        qualityTask = null;
    }

    private void measureQuality() {
        if (phase != Phase.CONNECTED || listener == null) {
            qualityTask = null;
            return;
        }
        int generation = qualityGeneration;
        qualityTask = qualityWorker.submit(() -> {
            TunnelQuality.Result result = null;
            try {
                result = TunnelQuality.measure(context);
            } catch (InterruptedException cancelled) {
                Thread.currentThread().interrupt();
                return;
            } catch (java.io.IOException unavailable) {
                // A changing VPN network invalidates the entire sample.
            }
            TunnelQuality.Result sample = result;
            main.post(() -> {
                if (phase != Phase.CONNECTED || generation != qualityGeneration) return;
                quality = sample;
                if (qualityListener != null) qualityListener.run();
                main.postDelayed(qualityRound, 12_000);
            });
        });
    }

    private void show(Phase next, String text) {
        show(next, text, !text.isEmpty());
    }

    private void show(Phase next, String text, boolean failed) {
        main.post(() -> {
            if (!text.isEmpty()) diagnostics.record(phaseLabel(), text, failed);
            else if (next != phase && next != Phase.IDLE) diagnostics.record("Состояние", phaseLabel(next), false);
            phase = next;
            if (next == Phase.IDLE) {
                if (connectRequested && failed) sounds.failed();
                connectRequested = false;
            }
            message = text;
            changed();
        });
    }

    void tell(String text) {
        message = text;
        changed();
    }

    String phaseLabel() { return phaseLabel(phase); }

    private String phaseLabel(Phase value) {
        return switch (value) {
            case IDLE -> "Отключено";
            case REGISTERING -> "Регистрация WARP";
            case IMPORTING -> "Импорт профиля";
            case SCANNING -> testingPresets ? "Сравнение пресетов AWG" : "Поиск эндпоинтов";
            case CONNECTING -> connectionStage > 0 && routing.multiHop() ? "Проверка прокси" : "Подключение WARP";
            case CONNECTED -> "Подключено";
            case RECOVERING -> "Восстановление VPN";
            case DISCONNECTING -> "Отключение";
        };
    }

    void event(String stage, String detail, boolean failed) {
        diagnostics.record(stage, detail, failed);
        if (listener != null) listener.run();
    }

    void checkConnection() {
        if (busy() || checkingConnection) return;
        var network = diagnostics.activeNetwork();
        int generation = ++diagnosticGeneration;
        checkingConnection = true;
        probe = null;
        diagnostics.record("Диагностика", "Запущены TCP, DNS и HTTPS по активной сети", false);
        if (listener != null) listener.run();
        var task = diagnosticWorker.submit(() -> {
            ConnectionDiagnostics.Probe result;
            try {
                result = diagnostics.check(network);
            } catch (RuntimeException unavailable) {
                result = new ConnectionDiagnostics.Probe(System.currentTimeMillis(), network,
                        List.of(new ConnectionDiagnostics.Line("Активная проверка", "Android не предоставил доступ к сети")));
            }
            var completed = result;
            main.post(() -> finishCheck(generation, completed));
        });
        main.postDelayed(() -> {
            if (generation != diagnosticGeneration || !checkingConnection) return;
            task.cancel(true);
            finishCheck(generation, new ConnectionDiagnostics.Probe(System.currentTimeMillis(), network,
                    List.of(new ConnectionDiagnostics.Line("Активная проверка", "Истёк общий тайм-аут"))));
        }, 15_000);
    }

    private void finishCheck(int generation, ConnectionDiagnostics.Probe result) {
        if (generation != diagnosticGeneration || !checkingConnection) return;
        probe = java.util.Objects.equals(result.network(), diagnostics.activeNetwork())
                ? result : new ConnectionDiagnostics.Probe(System.currentTimeMillis(), diagnostics.activeNetwork(),
                List.of(new ConnectionDiagnostics.Line("Активная проверка", "Сеть изменилась. Повторите проверку")));
        checkingConnection = false;
        for (var line : probe.lines()) diagnostics.record("Диагностика", line.label() + " · " + line.value(), false);
        if (listener != null) listener.run();
    }

    void select(WarpScanner.Endpoint endpoint) {
        if (phase != Phase.IDLE || endpoint == null) return;
        boolean builtIn = WarpEndpoints.isDefault(endpoint);
        if (!builtIn && !endpoints.contains(endpoint)) return;
        selected = endpoint;
        String detail = WarpEndpoints.detail(endpoint);
        diagnostics.record("Эндпоинты", "Выбран " + endpoint.display()
                + (detail.isEmpty() ? "" : " · " + detail)
                + (builtIn || endpoint.transportLabel().isEmpty() ? "" : " · " + endpoint.transportLabel()), false);
        message = "";
        changed();
    }

    void choose(Transport next) {
        if (phase != Phase.IDLE || next == transport) return;
        transport = next;
        diagnostics.record("Транспорт", "Выбран " + next.label, false);
        preferences.edit().putString("transport", next.tag).apply();
        endpoints = List.of();
        selected = null;
        scanMillis = 0;
        message = "";
        changed();
    }

    void choosePreset(AwgPreset preset) {
        if (phase != Phase.IDLE || awgPreset == preset) return;
        awgPreset = preset;
        diagnostics.record("AWG", "Пресет «" + preset.title + "» · " + preset.detail, false);
        preferences.edit().putString("awg_preset", preset.id).apply();
        message = "";
        changed();
    }

    void setAdaptiveMtu(boolean enabled) {
        if (phase != Phase.IDLE) return;
        adaptiveMtu = enabled;
        diagnostics.record("MTU", "Adaptive MTU " + (enabled ? "включён" : "выключен"), false);
        preferences.edit().putBoolean("adaptive_mtu", enabled).apply();
        changed();
    }

    void testPresets() {
        if (phase != Phase.IDLE || transport != Transport.AMNEZIA) return;
        var sample = new java.util.LinkedHashSet<String>();
        if (selected != null && !WarpEndpoints.isDefault(selected)) sample.add(selected.address());
        for (var endpoint : endpoints) sample.add(endpoint.address());
        testingPresets = true;
        connectRequested = false;
        presetResults = List.of();
        phase = hasAccount ? Phase.SCANNING : Phase.REGISTERING;
        diagnostics.record("AWG", "Запущено сравнение пресетов", false);
        message = "";
        changed();
        worker.execute(() -> {
            List<WarpScanner.PresetResult> results = List.of();
            String failure = "";
            try {
                loadWarpAccount();
                show(Phase.SCANNING, "");
                results = WarpScanner.comparePresets(context, List.copyOf(sample), text -> scanTrace("AWG", text));
                if (adaptiveOptions().enabled()) {
                    var history = new NetworkScores(context, null);
                    results = new java.util.ArrayList<>(results);
                    results.sort(java.util.Comparator.comparingDouble(history::presetScore).reversed());
                }
            } catch (Exception | LinkageError error) {
                failure = describe(error);
            }
            var completed = results;
            var detail = failure;
            main.post(() -> {
                testingPresets = false;
                presetResults = completed;
                phase = Phase.IDLE;
                message = detail;
                if (!detail.isEmpty()) diagnostics.record("AWG", detail, true);
                for (var result : completed) {
                    diagnostics.record("AWG", result.preset().title + " · " + result.success() + "/" + result.attempts()
                            + " · медиана " + Math.round(result.medianMs()) + " мс", result.success() == 0);
                }
                changed();
            });
        });
    }

    private WarpAccount loadWarpAccount() throws Exception {
        WarpAccount account;
        try {
            account = WarpAccount.load(context);
            scanTrace("Профиль", "Загружен сохранённый профиль WireGuard");
        } catch (FileNotFoundException missing) {
            show(Phase.REGISTERING, "");
            scanTrace("Профиль", "Запрошен новый профиль WireGuard");
            account = WarpAccount.register(context);
            scanTrace("Профиль", "Профиль WireGuard зарегистрирован и сохранён");
        }
        main.post(() -> { hasAccount = true; changed(); });
        return account;
    }

    private void scanTrace(String stage, String text) {
        main.post(() -> diagnostics.record(stage, text, false));
    }

    void nativeStarted(NativeVpnService service, NativeVpnService.Target target) {
        nativeVpn = service;
        activeTarget = target;
        if (phase != Phase.RECOVERING) sessionDownload = sessionUpload = connectedSince = 0;
        runDownload = runUpload = 0;
        connectionStage = 0;
        proxyHealth = "";
        previousSampleAt = 0;
        samples.clear();
        event("VPN Android", "Служба запущена", false);
    }

    void nativeStage(NativeVpnService service, int stage) {
        if (nativeVpn != service || phase != Phase.CONNECTING && phase != Phase.RECOVERING) return;
        connectionStage = stage;
        diagnostics.record(stage == 1 ? "WARP" : "Прокси",
                stage == 1 ? "Туннель подтверждён" : "HTTPS через прокси подтверждён", false);
        changed();
    }

    void nativeStats(NativeVpnService service, long down, long up) {
        if (nativeVpn != service || down < runDownload || up < runUpload) return;
        long now = SystemClock.elapsedRealtime();
        long duration = previousSampleAt == 0 ? 1_000 : Math.max(1, now - previousSampleAt);
        previousSampleAt = now;
        long downloaded = down - runDownload, uploaded = up - runUpload;
        if (samples.size() == 60) samples.removeFirst();
        samples.addLast(new TrafficSample((long) (downloaded * 1_000d / duration),
                (long) (uploaded * 1_000d / duration)));
        traffic.edit().putLong("down", traffic.getLong("down", 0) + downloaded)
                .putLong("up", traffic.getLong("up", 0) + uploaded).apply();
        runDownload = down;
        runUpload = up;
        sessionDownload += downloaded;
        sessionUpload += uploaded;
        if (statsListener != null) statsListener.run();
        if (phase == Phase.CONNECTED) refreshNotification();
    }

    void nativeReady(NativeVpnService service) {
        if (nativeVpn != service || phase != Phase.CONNECTING && phase != Phase.RECOVERING) return;
        phase = Phase.CONNECTED;
        if (connectedSince == 0) {
            connectedSince = SystemClock.elapsedRealtime();
            traffic.edit().putLong("sessions", traffic.getLong("sessions", 0) + 1).apply();
        }
        diagnostics.record("VPN", "Подключение готово", false);
        sounds.connected();
        message = proxyHealth;
        changed();
    }

    void nativeRecovering(NativeVpnService service, String detail) {
        if (nativeVpn != service || phase == Phase.DISCONNECTING) return;
        if (phase != Phase.RECOVERING) sounds.connecting();
        phase = Phase.RECOVERING;
        connectionStage = 0;
        proxyHealth = "";
        if (!message.equals(detail)) diagnostics.record("Adaptive Engine", detail, false);
        message = detail;
        changed();
    }

    void nativeProxyHealth(NativeVpnService service, String failure) {
        if (nativeVpn != service || phase == Phase.DISCONNECTING || proxyHealth.equals(failure)) return;
        proxyHealth = failure;
        connectionStage = failure.isEmpty() ? 2 : 1;
        diagnostics.record("Adaptive Engine", failure.isEmpty() ? "Прокси снова доступен" : failure, !failure.isEmpty());
        if (phase == Phase.CONNECTED) message = failure;
        changed();
    }

    void nativeStopped(NativeVpnService service, String error) {
        if (nativeVpn != service) return;
        nativeVpn = null;
        activeTarget = null;
        proxyHealth = "";
        if (phase != Phase.CONNECTING && phase != Phase.CONNECTED && phase != Phase.DISCONNECTING && phase != Phase.RECOVERING) return;
        boolean unexpected = phase != Phase.DISCONNECTING && !error.isEmpty();
        phase = Phase.IDLE;
        connectRequested = false;
        message = error;
        diagnostics.record("VPN", error.isEmpty() ? "Отключено по команде" : error, !error.isEmpty());
        if (unexpected) sounds.failed();
        else sounds.stopped();
        changed();
    }

    void nativeStopFailed(NativeVpnService service) {
        if (nativeVpn != service) return;
        phase = Phase.CONNECTED;
        message = "VPN ещё активен. Повторите отключение";
        diagnostics.record("VPN", message, true);
        changed();
    }

    void scan(boolean connect) {
        scan(connect, false);
    }

    void scan(boolean connect, boolean expanded) {
        if (phase != Phase.IDLE) return;
        if (connect && routing.proxies.unavailable()) {
            show(Phase.IDLE, "Не удалось открыть профили прокси. Разблокируйте устройство и перезапустите Radon.");
            return;
        }
        if (connect && routing.multiHop() && android.os.Build.VERSION.SDK_INT < 29) {
            diagnostics.record("Multi-Hop", "Маршрутизация требует Android 10 или новее", true);
            sounds.connecting();
            sounds.failed();
            tell("Маршрутизация через прокси доступна на Android 10 и новее");
            return;
        }
        connectRequested = connect;
        if (connect) sounds.connecting();
        Transport protocol = transport;
        AwgPreset preset = awgPreset;
        boolean adaptive = adaptiveMtu;
        var engine = adaptiveOptions();
        connectionStage = 0;
        boolean profileExists = protocol == Transport.MASQUE ? hasMasqueAccount : hasAccount;
        WarpScanner.Endpoint previous = connect ? selected : null;
        phase = previous != null ? Phase.CONNECTING : profileExists ? Phase.SCANNING : Phase.REGISTERING;
        diagnostics.record(connect ? "Подключение" : "Сканирование", protocol.label
                + (protocol == Transport.AMNEZIA ? " · " + preset.title : "")
                + (previous == null ? expanded ? " · расширенный поиск" : " · быстрый поиск" : " · " + previous.address()), false);
        message = "";
        if (previous == null) {
            endpoints = List.of();
            selected = null;
            scanMillis = 0;
        }
        changed();

        worker.execute(() -> {
            try {
                WarpAccount account = null;
                MasqueProfile masque = null;
                if (protocol == Transport.MASQUE) {
                    try {
                        masque = MasqueProfile.load(context);
                        scanTrace("Профиль", "Загружен сохранённый профиль MASQUE");
                    } catch (FileNotFoundException missing) {
                        show(Phase.REGISTERING, "");
                        scanTrace("Профиль", "Запрошен новый профиль MASQUE");
                        masque = MasqueProfile.register(context);
                        scanTrace("Профиль", "Профиль MASQUE зарегистрирован и сохранён");
                    }
                    main.post(() -> { hasMasqueAccount = true; changed(); });
                } else {
                    account = loadWarpAccount();
                }

                WarpScanner.Endpoint endpoint = previous;
                if (endpoint == null) {
                    show(Phase.SCANNING, "");
                    WarpScanner.Result result = WarpScanner.scan(context, protocol, expanded, preset,
                            text -> scanTrace("Сканер", text));
                    var ranked = engine.enabled() ? new NetworkScores(context, null).rank(result.endpoints(), protocol, preset)
                            : result.endpoints();
                    main.post(() -> {
                        endpoints = ranked;
                        scanMillis = result.elapsedMillis();
                        endpointScanPreset = preset;
                        selected = endpoints.isEmpty() ? null : endpoints.get(0);
                        diagnostics.record("Эндпоинты", "Найдено " + endpoints.size() + " · " + scanMillis + " мс", endpoints.isEmpty());
                        if (selected != null) diagnostics.record("Эндпоинты", "Автоматически выбран " + selected.address(), false);
                        changed();
                    });
                    if (result.endpoints().isEmpty()) {
                        if (connect && engine.enabled()) {
                            var replacement = scanBootstrap(new AdaptiveEngine.Mode(protocol, preset), engine, expanded);
                            if (replacement != null) {
                                show(Phase.CONNECTING, "");
                                var target = WarpEndpoints.resolved(replacement.endpoint());
                                NativeVpnService.start(context, replacement.transport(), target,
                                        replacement.v4(), replacement.v6(), replacement.preset(), adaptive);
                                return;
                            }
                        }
                        show(Phase.IDLE, result.failure(), true);
                        return;
                    }
                    endpoint = ranked.get(0);
                }
                if (!connect) {
                    show(Phase.IDLE, "");
                } else {
                    String v4 = masque == null ? account.v4 : masque.v4();
                    String v6 = masque == null ? account.v6 : masque.v6();
                    show(Phase.CONNECTING, "");
                    NativeVpnService.start(context, protocol, WarpEndpoints.resolved(endpoint),
                            v4, v6, preset, adaptive);
                }
            } catch (Exception | LinkageError error) {
                show(Phase.IDLE, describe(error));
            }
        });
    }

    private NativeVpnService.Target scanBootstrap(AdaptiveEngine.Mode preferred, AdaptiveEngine.Options options,
                                                   boolean alreadyExpanded) {
        var modes = new java.util.ArrayList<AdaptiveEngine.Mode>();
        if (!alreadyExpanded) modes.add(preferred);
        modes.addAll(AdaptiveEngine.fallbackModes(preferred, options, preferred.preset(),
                WarpAccount.path(context).isFile(), MasqueProfile.path(context).isFile()));
        for (var mode : modes) {
            var label = AdaptiveEngine.modeName(mode);
            scanTrace("Adaptive Engine", "Расширенный поиск при запуске · " + label);
            try {
                var result = WarpScanner.scan(context, mode.transport(), true, mode.preset(),
                        text -> scanTrace("Сканер", text));
                if (result.endpoints().isEmpty()) {
                    scanTrace("Adaptive Engine", result.failure());
                    continue;
                }
                if (mode.equals(preferred)) {
                    main.post(() -> {
                        endpoints = result.endpoints();
                        scanMillis = result.elapsedMillis();
                        endpointScanPreset = mode.preset();
                        selected = endpoints.get(0);
                        changed();
                    });
                }
                var endpoint = result.endpoints().get(0);
                if (mode.transport() == Transport.MASQUE) {
                    var profile = MasqueProfile.load(context);
                    return new NativeVpnService.Target(mode.transport(), mode.preset(), endpoint, profile.v4(), profile.v6());
                }
                var profile = WarpAccount.load(context);
                return new NativeVpnService.Target(mode.transport(), mode.preset(), endpoint, profile.v4, profile.v6);
            } catch (Exception error) {
                scanTrace("Adaptive Engine", "Не удалось проверить " + label);
            }
        }
        return null;
    }

    void importAccount(android.net.Uri uri) {
        if (phase != Phase.IDLE) return;
        phase = Phase.IMPORTING;
        diagnostics.record("Профиль", "Начат импорт профиля WARP", false);
        connectRequested = false;
        message = "";
        changed();
        worker.execute(() -> {
            try {
                WarpAccount.importFrom(context, uri);
                main.post(() -> {
                    hasAccount = WarpAccount.path(context).isFile();
                    hasMasqueAccount = MasqueProfile.path(context).isFile();
                    endpoints = List.of();
                    selected = null;
                    scanMillis = 0;
                });
                show(Phase.IDLE, "Профиль WARP импортирован", false);
            } catch (Exception error) {
                show(Phase.IDLE, "Проверьте формат файла warpscout-account.json");
            }
        });
    }

    void disconnect() {
        if (!canDisconnect()) return;
        phase = Phase.DISCONNECTING;
        sounds.stopped();
        diagnostics.record("VPN", "Запрошено отключение", false);
        message = "";
        changed();
        if (nativeVpn != null) nativeVpn.disconnect();
        else show(Phase.IDLE, "Служба VPN остановлена");
    }

    private static String describe(Throwable error) {
        if (error instanceof java.net.UnknownHostException || error instanceof java.net.ConnectException
                || error instanceof java.net.SocketTimeoutException || error instanceof java.io.InterruptedIOException) {
            return "Cloudflare недоступен. Проверьте сеть или импортируйте профиль WARP";
        }
        if (error instanceof IllegalStateException || error instanceof java.io.IOException) {
            String text = error.getMessage();
            if (text != null && (text.startsWith("Регистрация WARP:") || text.startsWith("Туннель ")
                    || text.startsWith("Не удалось выполнить") || text.startsWith("Сканер "))) return text;
        }
        return "Операция WARP не удалась. Проверьте профиль и настройки VPN в Android";
    }
}

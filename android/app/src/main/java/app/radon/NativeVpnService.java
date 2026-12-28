package app.radon;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;

import org.json.JSONObject;
import org.json.JSONArray;
import org.json.JSONException;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.nio.file.Files;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;

public final class NativeVpnService extends VpnService {
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile TunnelRun active;
    private boolean destroyed;
    private boolean closing;
    private String closeReason = "";
    private AdaptiveEngine adaptive;
    private boolean adaptiveMtu;
    private RoutingSettings.Snapshot routeSnapshot;
    private final Object tunLock = new Object();
    private ParcelFileDescriptor retainedTun;
    private LanSharing lanSharing;
    private int nextToolId;

    record Target(Transport transport, AwgPreset preset, WarpScanner.Endpoint endpoint, String v4, String v6) {}

    private static final class TunnelRun {
        final Transport transport;
        final boolean http2;
        final String protocol;
        final RadonVpnNetwork ipv6;
        final RoutingSettings.Snapshot settings;
        final AwgPreset preset;
        final TunnelMtu mtu;
        final Target target;
        NetworkScores scores;
        volatile boolean pathFailure;
        int keepalive = 25;
        final boolean adaptive;
        final AtomicBoolean checkHealth = new AtomicBoolean();
        final ConcurrentLinkedQueue<String> toolCommands = new ConcurrentLinkedQueue<>();
        int exitRequest;
        final HashSet<Integer> proxyUids = new HashSet<>();
        final HashSet<String> bypass = new HashSet<>();
        volatile boolean stopping;
        Process process;

        TunnelRun(Target target, RoutingSettings.Snapshot settings, TunnelMtu mtu, boolean adaptive) {
            this.target = target;
            this.transport = target.transport();
            this.http2 = transport == Transport.MASQUE && "h2".equals(target.endpoint().variant());
            this.protocol = http2 ? "masque-h2" : transport.tag;
            this.ipv6 = RadonVpnNetwork.of(protocol, target.v6());
            this.settings = settings;
            this.preset = target.preset();
            this.mtu = mtu;
            this.adaptive = adaptive;
        }
    }

    static void start(Context context, Transport transport, WarpScanner.Endpoint endpoint, String v4, String v6,
                      AwgPreset preset, boolean adaptiveMtu) {
        var request = new Intent(context, NativeVpnService.class)
                .putExtra("transport", transport.tag).putExtra("endpoint", endpoint.address())
                .putExtra("variant", endpoint.variant())
                .putExtra("label", endpoint.label())
                .putExtra("rtt", endpoint.rtt())
                .putExtra("v4", v4).putExtra("v6", v6)
                .putExtra("awg_preset", preset.id).putExtra("adaptive_mtu", adaptiveMtu);
        context.startForegroundService(request);
    }

    private int restartPolicy() {
        return android.os.Build.VERSION.SDK_INT >= 29 && isAlwaysOn() ? START_STICKY : START_NOT_STICKY;
    }

    @Override public int onStartCommand(Intent request, int flags, int startId) {
        if (destroyed) return START_NOT_STICKY;
        if (active != null || adaptive != null) return restartPolicy();
        if (request == null || !request.hasExtra("endpoint")) {
            // System Always-On launches without our UI extras. Use the normal saved settings path.
            if (android.net.VpnService.prepare(this) != null) { stopSelfResult(startId); return START_NOT_STICKY; }
            try {
                startForeground(VpnNotification.ID, VpnNotification.build(this, session()));
                session().scan(true);
                main.postDelayed(new Runnable() {
                    @Override public void run() {
                        if (destroyed || active != null || adaptive != null) return;
                        if (session().phase == RadonSession.Phase.IDLE) stopSelfResult(startId);
                        else main.postDelayed(this, 1000);
                    }
                }, 1000);
            } catch (RuntimeException denied) { stopSelfResult(startId); return START_NOT_STICKY; }
            return restartPolicy();
        }
        closing = false;
        closeReason = "";
        Transport transport = Transport.parse(request.getStringExtra("transport"));
        String label = request.getStringExtra("label");
        var selected = new WarpScanner.Endpoint(request.getStringExtra("endpoint"), request.getDoubleExtra("rtt", 0),
                request.getStringExtra("variant"), label == null ? "" : label);
        var target = new Target(transport, AwgPreset.parse(request.getStringExtra("awg_preset")), selected,
                request.getStringExtra("v4"), request.getStringExtra("v6"));
        routeSnapshot = session().routing.snapshot();
        adaptiveMtu = request.getBooleanExtra("adaptive_mtu", false);
        var options = session().adaptiveOptions();
        if (options.enabled()) adaptive = new AdaptiveEngine(this, session(), options);
        var run = prepareRun(target);
        try {
            startForeground(VpnNotification.ID, VpnNotification.build(this, session()));
        } catch (RuntimeException unavailable) {
            closeAdaptive();
            stopTunnel(run, "Android не разрешил запустить службу VPN", false);
            return START_NOT_STICKY;
        }
        launch(run);
        return restartPolicy();
    }

    private TunnelRun prepareRun(Target target) {
        var mtu = TunnelMtu.resolve(this, adaptiveMtu, target.transport(),
                RadonVpnNetwork.of(target.transport().tag, target.v6()).hasIPv6(),
                adaptive == null ? null : adaptive.underlyingLink());
        var scores = adaptive == null ? null : adaptive.scores();
        if (scores != null) mtu = scores.tune(target, mtu);
        var run = new TunnelRun(target, routeSnapshot, mtu, adaptive != null);
        run.scores = scores;
        if (scores != null) {
            run.keepalive = scores.keepalive(target);
            session().diagnostics.record("Adaptive Engine 2.0", "MTU " + mtu.tun()
                    + (target.transport() == Transport.MASQUE ? "" : " · Keepalive " + run.keepalive + " с"), false);
        }
        active = run;
        session().effectiveMtu = mtu.tun();
        session().effectiveMssBudget = mtu.mssBudget();
        if (!hasRetainedTun()) session().networkBeforeVpn = session().diagnostics.network();
        session().nativeStarted(this, target);
        session().diagnostics.record("VPN Android", "Эндпоинт " + target.endpoint().display()
                + " · " + (run.http2 ? "MASQUE HTTP/2" : run.transport.label), false);
        return run;
    }

    private void launch(TunnelRun run) { new Thread(() -> runTunnel(run), "radon-vpn").start(); }

    void startRecoveryTarget(Target target) {
        if (!closing && !destroyed && active == null && adaptive != null) launch(prepareRun(target));
    }

    void checkTunnelHealth() {
        var run = active;
        if (run != null && !run.stopping) run.checkHealth.set(true);
    }

    private ConnectionTools tools() { return ((RadonApplication) getApplication()).tools; }

    void checkToolExits() {
        var run = active;
        if (run == null || run.stopping || run.exitRequest != 0) return;
        int request = ++nextToolId;
        run.exitRequest = request;
        var tools = tools();
        tools.exits = null;
        tools.exitMessage = "";
        tools.exitChecking = true;
        tools.update();
        run.toolCommands.add("EXIT " + request);
        main.postDelayed(() -> {
            if (active == run && run.exitRequest == request) {
                run.exitRequest = 0;
                tools.exitChecking = false;
                tools.exitMessage = "Истекло время проверки маршрутов";
                tools.update();
            }
        }, 12_000);
    }

    void startLanSharing() {
        var run = active;
        if (run == null || run.stopping || tools().lanState != ConnectionTools.LanState.OFF) return;
        lanSharing = new LanSharing(this, tools(), main, run.toolCommands::add, ++nextToolId);
        lanSharing.start();
    }

    void stopLanSharing() {
        if (lanSharing != null) lanSharing.stop("");
    }

    private void toolReply(TunnelRun run, String reply) {
        if (active != run || run.stopping) return;
        if (reply.startsWith("LAN ")) {
            if (lanSharing != null) lanSharing.onReply(reply.split(" "));
            return;
        }
        String[] parts = reply.split(" ", 3);
        if (run.exitRequest == 0 || parts.length != 3 || !parts[1].equals(Integer.toString(run.exitRequest))) return;
        run.exitRequest = 0;
        var tools = tools();
        tools.exitChecking = false;
        try {
            tools.exits = new JSONArray(parts[2]);
        } catch (JSONException invalid) {
            tools.exitMessage = "Движок не вернул результат";
        }
        tools.update();
    }

    private void runTunnel(TunnelRun run) {
        File work = null;
        String stage = "Подготовка маршрутов";
        try {
            prepareRoutes(run);
            postEvent(run, "Маршруты", "Настроено правил для приложений: " + run.settings.apps().size()
                    + " · через прокси: " + run.proxyUids.size() + " UID · обход VPN: " + run.bypass.size());
            stage = "Запуск сетевого движка";
            work = Files.createTempDirectory(getCacheDir().toPath(), "vpn-").toFile();
            File path = new File(work, "sock");
            File account = run.transport == Transport.MASQUE ? MasqueProfile.path(this) : WarpAccount.path(this);
            var dns = run.settings.dns();
            boolean encrypted = !dns.id().equals("default") || !run.settings.proxy().isEmpty();
            var network = new JSONObject().put("account", SecretStore.account(account)).put("warp_ip", run.target.v4())
                    .put("warp_ipv6", run.ipv6.tunnelIPv6())
                    .put("dns_host", encrypted ? dns.host() : "")
                    .put("dns_ip", dns.address()).put("proxy", run.settings.proxy())
                    .put("awg_preset", run.preset.id).put("mtu", run.mtu.tun()).put("mss_budget", run.mtu.mssBudget())
                    .put("adaptive_engine", run.adaptive).put("keepalive", run.keepalive);
            // Size-check before launching the child; the URI never appears in argv or on disk.
            byte[] routeConfig = network.toString().getBytes(StandardCharsets.UTF_8);
            if (routeConfig.length > 256 * 1024) throw new IOException("VPN route configuration exceeds size limit");
            Process child;
            synchronized (run) {
                if (run.stopping) return;
                child = new ProcessBuilder(WarpScanner.binary(this), "-protocol", run.protocol,
                        "-android-tunnel", path.getAbsolutePath(), "-account", "embedded",
                        "-endpoint", run.target.endpoint().address(), "-routes", "-")
                        .redirectErrorStream(true).redirectOutput(new File("/dev/null")).start();
                run.process = child;
            }
            postEvent(run, "Движок", "Запущен процесс туннеля; ожидается локальный канал");
            try (LocalSocket channel = connect(run, path, child)) {
                stage = "Создание TUN и внешнего сокета";
                handoff(run, channel);
                // Go accepts the control socket and both descriptors before reading stdin.
                // Writing before handoff can block when the payload fills the pipe buffer.
                stage = "Передача маршрутов";
                try (var stdin = child.getOutputStream()) {
                    stdin.write(routeConfig);
                } finally {
                    java.util.Arrays.fill(routeConfig, (byte) 0);
                }
                postEvent(run, "TUN", "Интерфейс создан · MTU " + run.mtu.tun() + " Б · IPv4" +
                        (run.ipv6.hasIPv6() ? " и IPv6" : " · IPv6 заблокирован") + " · внешний сокет исключён из TUN");
                postEvent(run, "DNS", encrypted ? "Настроен DoT с резервом DoH · " + dns.host()
                        : "Настроен DNS WARP · 1.1.1.1, 1.0.0.1");
                stage = "Проверка WARP";
                channel.setSoTimeout(28_000);
                var input = new BufferedReader(new InputStreamReader(channel.getInputStream(), StandardCharsets.US_ASCII));
                var output = new BufferedWriter(new OutputStreamWriter(channel.getOutputStream(), StandardCharsets.US_ASCII));
                String line;
                while ((line = input.readLine()) != null) {
                    if (line.startsWith("OWNER ")) {
                        answerOwner(run, line.split(" "), output);
                    } else if (line.equals("WARP")) {
                        stage = run.settings.proxy().isEmpty() ? "Настройка маршрутов" : "Проверка прокси";
                        main.post(() -> { if (active == run && !run.stopping) session().nativeStage(this, 1); });
                    } else if (line.startsWith("NOTE ")) {
                        String detail = switch (line) {
                            case "NOTE WG_HANDSHAKE" -> "Движок WireGuard запущен, ожидается хендшейк";
                            case "NOTE MASQUE_DIAL" -> "Устанавливается защищённое соединение MASQUE";
                            case "NOTE MASQUE_DATA" -> "CONNECT-IP открыт, проверяется DNS внутри туннеля";
                            case "NOTE PROXY_CHECK" -> "Проверяется HTTPS через прокси поверх WARP";
                            default -> "";
                        };
                        if (!detail.isEmpty()) postEvent(run, "Движок", detail);
                    } else if (line.equals("PROXY")) {
                        main.post(() -> { if (active == run && !run.stopping) session().nativeStage(this, 2); });
                    } else if (line.startsWith("EXIT ") || line.startsWith("LAN ")) {
                        String reply = line;
                        main.post(() -> toolReply(run, reply));
                    } else if (line.startsWith("SAMPLE ")) {
                        String[] sample = line.split(" ");
                        if (sample.length != 6) continue;
                        int web = Integer.parseInt(sample[1]);
                        int ping = Integer.parseInt(sample[2]);
                        int loss = Integer.parseInt(sample[3]);
                        int jitter = Integer.parseInt(sample[4]);
                        int safe = Integer.parseInt(sample[5]);
                        main.post(() -> {
                            if (active != run || run.stopping || run.scores == null) return;
                            int score = run.scores.record(run.target, true, Math.max(ping, web / 4), loss, jitter, safe);
                            session().diagnostics.record("Adaptive Engine 2.0", "HTTPS " + web + " мс · DNS "
                                    + (loss == 100 ? "без ответа" : ping + " мс · джиттер " + jitter + " мс")
                                    + " · потери " + loss + "%" + (safe > 0 ? " · MTU " + safe : "")
                                    + " · рейтинг " + score, false);
                        });
                    } else if (line.startsWith("HEALTH ")) {
                        String health = line.substring(7);
                        main.post(() -> handleHealth(run, health));
                    } else if (line.startsWith("ERROR ")) {
                        run.pathFailure = switch (line) {
                            case "ERROR WG_HANDSHAKE", "ERROR WARP_DATA", "ERROR MASQUE_TCP",
                                    "ERROR MASQUE_CONNECT", "ERROR MASQUE_DATA" -> true;
                            default -> false;
                        };
                        fail(run, switch (line) {
                            case "ERROR ROUTING" -> "WARP подключён. Не удалось настроить маршрутизацию Multi-Hop";
                            case "ERROR PROXY_DNS" -> "WARP подключён. Не удалось разрешить имя прокси через WARP";
                            case "ERROR PROXY_TCP" -> "WARP подключён. Не удалось открыть TCP-соединение с прокси";
                            case "ERROR PROXY_WEB" -> "Соединение с прокси открыто. HTTPS через прокси не подтвердился";
                            case "ERROR PROXY_PROTOCOL" -> "WARP подключён. Прокси не подтвердил протокол или доступ";
                            case "ERROR PROFILE" -> "Сетевой движок не смог прочитать профиль WARP";
                            case "ERROR WG_SETUP" -> "Сетевой движок не принял настройки WireGuard или AWG";
                            case "ERROR WG_HANDSHAKE" -> "Туннель создан. Удалённый WARP не подтвердил хендшейк";
                            case "ERROR WARP_DATA" -> "Через туннель WARP не прошла HTTPS-проверка";
                            case "ERROR MASQUE_TCP" -> "Не открылось TCP-соединение с эндпоинтом MASQUE HTTP/2";
                            case "ERROR MASQUE_CONNECT" -> "MASQUE не установил защищённое соединение CONNECT-IP";
                            case "ERROR MASQUE_DATA" -> "CONNECT-IP открыт. DNS-проба внутри туннеля не подтвердилась";
                            default -> "Ошибка сетевого движка на этапе «" + stage + "»";
                        });
                        return;
                    } else if (line.equals("READY")) {
                        stage = "";
                        channel.setSoTimeout(run.adaptive ? 15_000 : 0);
                        main.post(() -> {
                            if (active != run || run.stopping) return;
                            if (adaptive != null) adaptive.ready();
                            session().nativeReady(this);
                        });
                    } else if (line.startsWith("STATS ")) {
                        if (run.checkHealth.getAndSet(false)) {
                            output.write("CHECK\n");
                        }
                        for (String command; (command = run.toolCommands.poll()) != null;) {
                            output.write(command);
                            output.newLine();
                        }
                        output.flush();
                        String[] fields = line.split(" ");
                        long down = Long.parseLong(fields[1]), up = Long.parseLong(fields[2]);
                        main.post(() -> { if (active == run) session().nativeStats(this, down, up); });
                    }
                }
                fail(run, stage.isEmpty() ? "Сетевой движок завершился во время сеанса"
                        : "Сетевой движок остановился на этапе «" + stage + "»");
            }
        } catch (Exception failed) {
            String type = failed instanceof java.net.SocketTimeoutException ? "тайм-аут" : failed.getClass().getSimpleName();
            fail(run, stage.isEmpty() ? "Сетевой движок завершился · " + type
                    : "Сбой на этапе «" + stage + "» · " + type);
        } finally {
            if (work != null) {
                try {
                    Files.deleteIfExists(new File(work, "sock").toPath());
                    Files.deleteIfExists(work.toPath());
                } catch (IOException ignored) { }
            }
        }
    }

    private LocalSocket connect(TunnelRun run, File path, Process child) throws IOException {
        long deadline = SystemClock.elapsedRealtime() + 4_000;
        while (!run.stopping && child.isAlive() && SystemClock.elapsedRealtime() < deadline) {
            var socket = new LocalSocket();
            try {
                socket.connect(new LocalSocketAddress(path.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            } catch (IOException unavailable) {
                socket.close();
                SystemClock.sleep(25);
                continue;
            }
            boolean authorized = false;
            try {
                authorized = socket.getPeerCredentials().getUid() == android.os.Process.myUid();
                if (!authorized) throw new IOException("VPN control peer UID mismatch");
                return socket;
            } finally {
                if (!authorized) socket.close();
            }
        }
        throw new IOException("VPN helper unavailable");
    }

    private void handoff(TunnelRun run, LocalSocket control) throws Exception {
        String v4 = run.target.v4();
        var raw = Os.socket(OsConstants.AF_INET, run.http2 ? OsConstants.SOCK_STREAM : OsConstants.SOCK_DGRAM, 0);
        try (var outer = ParcelFileDescriptor.dup(raw)) {
            Os.bind(raw, InetAddress.getByAddress(new byte[4]), 0);
            if (!protect(outer.getFd())) throw new IOException("VPN socket protection failed");
            var builder = new Builder().setSession("Radon").setMtu(run.mtu.tun())
                    .addAddress(v4, 32).addRoute("0.0.0.0", 0);
            if (run.settings.dns().id().equals("default") && run.settings.proxy().isEmpty()) {
                builder.addDnsServer("1.1.1.1").addDnsServer("1.0.0.1");
            } else {
                builder.addDnsServer("198.18.0.53");
            }
            for (String packageName : run.bypass) {
                try { builder.addDisallowedApplication(packageName); }
                catch (android.content.pm.PackageManager.NameNotFoundException removed) { }
            }
            // ::/0 is installed even for an IPv4-only profile. A synthetic address
            // captures packets in the TUN but is never advertised to the Go router.
            builder.addAddress(run.ipv6.tunIPv6(), 128).addRoute("::", 0);
            synchronized (tunLock) {
                if (run.stopping) return;
                var tun = builder.establish();
                if (tun == null) throw new IOException("Android VPN permission unavailable");
                if (run.adaptive) {
                    releaseTunLocked();
                    retainedTun = tun;
                }
                try {
                    control.setFileDescriptorsForSend(new java.io.FileDescriptor[]{tun.getFileDescriptor(), outer.getFileDescriptor()});
                    control.getOutputStream().write(1);
                    control.setFileDescriptorsForSend(null);
                } finally {
                    if (!run.adaptive) tun.close();
                }
            }
        } finally {
            Os.close(raw);
        }
    }

    private void prepareRoutes(TunnelRun run) throws Exception {
        var policies = new HashMap<Integer, RoutingSettings.Route>();
        for (var entry : run.settings.apps().entrySet()) {
            try {
                int uid = getPackageManager().getApplicationInfo(entry.getKey(), 0).uid;
                if (uid == getApplicationInfo().uid) continue;
                var route = entry.getValue();
                var existing = policies.putIfAbsent(uid, route);
                if (existing != null && existing != route) throw new Exception("Conflicting routes for one UID");
                if (route == RoutingSettings.Route.PROXY && !run.settings.proxy().isEmpty()) run.proxyUids.add(uid);
                if (route == RoutingSettings.Route.BYPASS) run.bypass.add(entry.getKey());
            } catch (android.content.pm.PackageManager.NameNotFoundException removed) { }
        }
    }

    private void answerOwner(TunnelRun run, String[] fields, BufferedWriter output) throws IOException {
        char route = 'X';
        if (Build.VERSION.SDK_INT >= 29 && fields.length == 5) {
            try {
                int uid = getSystemService(ConnectivityManager.class).getConnectionOwnerUid(
                        Integer.parseInt(fields[2]), socketAddress(fields[3]), socketAddress(fields[4]));
                if (uid >= 0) route = run.proxyUids.contains(uid) ? 'P' : 'W';
            } catch (RuntimeException unavailable) { }
        }
        output.write("ROUTE " + fields[1] + " " + route + "\n");
        output.flush();
    }

    private static InetSocketAddress socketAddress(String value) throws IOException {
        int separator = value.lastIndexOf(':');
        String host = value.substring(0, separator);
        if (host.startsWith("[")) host = host.substring(1, host.length() - 1);
        return new InetSocketAddress(InetAddress.getByName(host), Integer.parseInt(value.substring(separator + 1)));
    }

    private RadonSession session() {
        return ((RadonApplication) getApplication()).session;
    }

    private void fail(TunnelRun run, String message) {
        main.post(() -> recoverOrStop(run, message));
    }

    private void handleHealth(TunnelRun run, String status) {
        if (active != run || run.stopping || adaptive == null) return;
        switch (status) {
            case "WARP_UP" -> session().diagnostics.record("Adaptive Engine", "HTTPS через WARP подтверждён", false);
            case "WARP_DOWN" -> {
                run.pathFailure = true;
                recoverOrStop(run, "Две HTTPS-проверки через WARP без ответа");
            }
            case "PROXY_UP" -> session().nativeProxyHealth(this, "");
            case "PROXY_DNS" -> session().nativeProxyHealth(this, "Прокси недоступен · DNS не разрешил имя");
            case "PROXY_TCP" -> session().nativeProxyHealth(this, "Прокси недоступен · TCP не подтвердился");
            case "PROXY_WEB" -> session().nativeProxyHealth(this, "Прокси недоступен · HTTPS не подтвердился");
            case "PROXY_PROTOCOL" -> session().nativeProxyHealth(this, "Прокси недоступен · протокол не подтвердился");
            default -> { }
        }
    }

    private void recoverOrStop(TunnelRun run, String reason) {
        if (active != run || run.stopping) return;
        boolean recovery = adaptive != null && !closing && hasRetainedTun() && prepare(this) == null;
        if (run.scores != null && run.pathFailure) run.scores.record(run.target, false, 0, 100, 0, 0);
        if (recovery) {
            session().nativeRecovering(this, reason);
        }
        stopTunnel(run, reason, recovery);
    }

    private void postEvent(TunnelRun run, String stage, String detail) {
        main.post(() -> {
            if (active == run && !run.stopping) session().diagnostics.record(stage, detail, false);
        });
    }

    void disconnect() {
        finishConnection("");
    }

    @Override public void onRevoke() {
        main.post(() -> {
            finishConnection("VPN остановлен системой");
        });
    }

    private void finishConnection(String reason) {
        closing = true;
        closeReason = reason;
        closeAdaptive();
        if (active != null) stopTunnel(active, reason, false);
        else endService(reason);
    }

    private void closeAdaptive() {
        if (adaptive != null) adaptive.close();
        adaptive = null;
    }

    private boolean hasRetainedTun() {
        synchronized (tunLock) { return retainedTun != null; }
    }

    private void releaseTunLocked() {
        if (retainedTun == null) return;
        try { retainedTun.close(); } catch (IOException ignored) { }
        retainedTun = null;
    }

    private void stopTunnel(TunnelRun run, String reason, boolean recovery) {
        if (active != run || run.stopping) return;
        run.stopping = true;
        if (lanSharing != null) {
            lanSharing.close("Прокси остановлен · туннель отключён");
            lanSharing = null;
        }
        var tools = tools();
        run.exitRequest = 0;
        tools.exitChecking = false;
        tools.exits = null;
        tools.exitMessage = "";
        tools.update();
        // Android binds to VpnService while the TUN is open. Release the helper
        // holding that descriptor before asking Android to stop the service.
        new Thread(() -> {
            Process child;
            synchronized (run) {
                child = run.process;
            }
            if (child != null) {
                try {
                    child.destroyForcibly();
                    if (!child.waitFor(2, TimeUnit.SECONDS)) {
                        child.destroyForcibly();
                        if (!child.waitFor(2, TimeUnit.SECONDS)) {
                            main.post(() -> stopFailed(run));
                            return;
                        }
                    }
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    main.post(() -> stopFailed(run));
                    return;
                } catch (RuntimeException failure) {
                    main.post(() -> stopFailed(run));
                    return;
                }
            }
            main.post(() -> finishStop(run, reason, recovery));
        }, "radon-vpn-stop").start();
    }

    private void finishStop(TunnelRun run, String reason, boolean recovery) {
        if (active != run) return;
        active = null;
        if (recovery && !closing && !destroyed && adaptive != null) {
            adaptive.failed(run.target, reason);
            return;
        }
        endService(closing ? closeReason : reason);
    }

    private void endService(String reason) {
        closeAdaptive();
        synchronized (tunLock) { releaseTunLocked(); }
        if (!destroyed) {
            stopForeground(STOP_FOREGROUND_DETACH);
            stopSelf();
        }
        session().nativeStopped(this, reason);
    }

    private void stopFailed(TunnelRun run) {
        if (active != run) return;
        run.stopping = false;
        closing = false;
        session().nativeStopFailed(this);
    }

    @Override public void onDestroy() {
        destroyed = true;
        stopForeground(STOP_FOREGROUND_DETACH);
        if (active != null || adaptive != null) finishConnection("VPN остановлен системой");
        synchronized (tunLock) { releaseTunLocked(); }
        super.onDestroy();
    }
}

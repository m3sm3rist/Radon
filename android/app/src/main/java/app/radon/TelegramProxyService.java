package app.radon;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public final class TelegramProxyService extends Service {
    private static final int NOTIFICATION = 2;
    private static final String CHANNEL = "radon_telegram_proxy";
    private static final String STOP = "app.radon.TELEGRAM_STOP";
    private static final long STARTUP_TIMEOUT = 7_000;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Object processLock = new Object();
    private final Runnable startTimeout = () -> finish("Прокси не запустился вовремя");
    private Process child;
    private boolean started;
    private volatile boolean stopping;
    private String failure = "";

    static void start(Context context, TelegramProxy proxy) {
        if (proxy.state != TelegramProxy.State.OFF) return;
        proxy.set(TelegramProxy.State.STARTING, "");
        try {
            context.startForegroundService(new Intent(context, TelegramProxyService.class));
        } catch (RuntimeException unavailable) {
            proxy.set(TelegramProxy.State.OFF, "Android не разрешил запуск службы прокси");
        }
    }

    static void stop(Context context, TelegramProxy proxy) {
        if (proxy.state != TelegramProxy.State.RUNNING) return;
        proxy.set(TelegramProxy.State.STOPPING, "");
        if (!context.stopService(new Intent(context, TelegramProxyService.class))) {
            proxy.set(TelegramProxy.State.OFF, "");
        }
    }

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction()) && getSystemService(android.app.KeyguardManager.class).isKeyguardLocked()) {
            if (!started) stopSelf();
            return START_NOT_STICKY;
        }
        if (intent == null || STOP.equals(intent.getAction())) {
            if (started) finish("");
            else stopSelf();
            return START_NOT_STICKY;
        }
        if (started) return START_NOT_STICKY;
        started = true;
        var settings = proxy().settings();
        var manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Прокси Telegram", NotificationManager.IMPORTANCE_LOW));
        try {
            startForeground(NOTIFICATION, notification("Запускается", settings.port()));
        } catch (RuntimeException unavailable) {
            finish("Android не разрешил держать прокси в фоне");
            return START_NOT_STICKY;
        }
        main.postDelayed(startTimeout, STARTUP_TIMEOUT);
        new Thread(() -> run(settings), "radon-telegram-proxy").start();
        return START_NOT_STICKY;
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    private void run(TelegramProxy.Settings settings) {
        try {
            var process = new ProcessBuilder(WarpScanner.binary(this), "-telegram-proxy")
                    .redirectError(new File("/dev/null")).start();
            synchronized (processLock) {
                if (stopping) {
                    process.destroyForcibly();
                    return;
                }
                child = process;
            }
            var config = new JSONObject().put("port", settings.port()).put("secret", settings.secret())
                    .put("dc2", settings.dc2()).put("dc4", settings.dc4())
                    .put("cdn", settings.cdn()).put("cdn_tls", settings.cdnTls())
                    .put("cdn_media_first", settings.cdnMediaFirst()).put("cdn_domain", settings.cdnDomain());
            try (var stdin = process.getOutputStream();
                 var stdout = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))) {
                stdin.write((config + "\n").getBytes(StandardCharsets.UTF_8));
                stdin.flush();
                String status;
                while ((status = stdout.readLine()) != null) {
                    switch (status) {
                        case "READY" -> main.post(() -> ready(settings.port()));
                        case "ERROR CONFIG" -> {
                            main.post(() -> finish("Некорректные настройки прокси"));
                            return;
                        }
                        case "ERROR BIND" -> {
                            main.post(() -> finish("Не удалось открыть порт " + settings.port() + ". Выберите другой порт."));
                            return;
                        }
                        default -> {
                            if (status.startsWith("ROUTE ")) {
                                String[] route = status.split(" ", 3);
                                main.post(() -> updateRoute(route));
                            }
                        }
                    }
                }
            }
            main.post(() -> finish("Движок Telegram-прокси завершился"));
        } catch (Exception failed) {
            main.post(() -> finish("Не удалось запустить движок Telegram-прокси"));
        }
    }

    private void ready(int port) {
        if (stopping || proxy().state != TelegramProxy.State.STARTING) return;
        main.removeCallbacks(startTimeout);
        log("Слушает " + TelegramProxy.LOOPBACK + ":" + port, false);
        proxy().set(TelegramProxy.State.RUNNING, "");
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification("Прокси работает", port));
    }

    private void updateRoute(String[] fields) {
        if (stopping || fields.length != 3 || !fields[1].matches("[0-9]{1,3}")) return;
        String transport = switch (fields[2]) {
            case "WSS" -> "прямой WSS";
            case "CDN_WS" -> "Cloudflare CDN · WS";
            case "CDN_WSS" -> "Cloudflare CDN · WSS";
            case "TCP" -> "прямой TCP";
            case "RETRY" -> "маршрут закрылся до ответа · следующая попытка пойдёт по резерву";
            case "UNAVAILABLE" -> "соединение не установлено";
            default -> "";
        };
        if (transport.isEmpty()) return;
        String detail = "DC" + fields[1] + " · " + transport;
        log(detail, fields[2].equals("UNAVAILABLE") || fields[2].equals("RETRY"));
        proxy().updateRoute(detail);
    }

    private void finish(String error) {
        if (stopping) return;
        failure = error;
        stopProcess();
        if (!error.isEmpty()) log(error, true);
        else log("Прокси остановлен", false);
        proxy().set(TelegramProxy.State.STOPPING, error);
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private void stopProcess() {
        main.removeCallbacks(startTimeout);
        synchronized (processLock) {
            stopping = true;
            if (child != null) child.destroyForcibly();
        }
    }

    @Override public void onDestroy() {
        if (!stopping && started) {
            stopProcess();
            log("Прокси остановлен", false);
        }
        if (started) proxy().set(TelegramProxy.State.OFF, failure);
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    private Notification notification(String detail, int port) {
        int immutable = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        var open = PendingIntent.getActivity(this, 2, new Intent(this, MainActivity.class)
                .setAction(MainActivity.OPEN_TELEGRAM_PROXY).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), immutable);
        var stop = PendingIntent.getService(this, 2, new Intent(this, TelegramProxyService.class).setAction(STOP), immutable);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_radon)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_radon).setContentTitle("Radon").build())
                .setContentTitle("Прокси Telegram").setContentText(detail + " · " + TelegramProxy.LOOPBACK + ":" + port)
                .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                .addAction(VpnNotification.protectedAction("Остановить", stop)).build();
    }

    private TelegramProxy proxy() { return ((RadonApplication) getApplication()).telegramProxy; }

    private void log(String detail, boolean failed) {
        ((RadonApplication) getApplication()).session.diagnostics.record("Telegram", detail, failed);
    }
}

package app.radon;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.text.format.Formatter;

public final class VpnNotification extends BroadcastReceiver {
    static final int ID = 1;
    private static final String CONNECT = "app.radon.CONNECT";
    private static final String DISCONNECT = "app.radon.DISCONNECT";
    private static final String CHANNEL = "radon_vpn";
    private static final String ENTRY = ".VpnNotificationEntry";
    private static final int FLAGS = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;

    static Notification.Action protectedAction(String label, PendingIntent command) {
        var button = new Notification.Action.Builder(null, label, command);
        if (Build.VERSION.SDK_INT >= 31) button.setAuthenticationRequired(true);
        return button.build();
    }

    static boolean allowed(Context context) {
        return context.getSystemService(NotificationManager.class).areNotificationsEnabled()
                && (Build.VERSION.SDK_INT < 33 || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED);
    }

    static void update(Context context, RadonSession session) {
        if (allowed(context)) context.getSystemService(NotificationManager.class).notify(ID, build(context, session));
    }

    static Notification build(Context context, RadonSession session) {
        var manager = context.getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Radon VPN", NotificationManager.IMPORTANCE_LOW));
        var activity = new Intent(context, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        var open = PendingIntent.getActivity(context, 0, activity, FLAGS);
        String status = session.phaseLabel();
        var activeProxy = session.routing.proxies.active();
        String connection = session.routing.multiHop() && activeProxy != null
                ? "WARP через " + activeProxy.title() : "WARP · " + session.activeTransport().label;
        boolean connected = session.phase == RadonSession.Phase.CONNECTED;
        boolean idle = session.phase == RadonSession.Phase.IDLE;
        var current = session.samples.peekLast();
        String rates = context.getString(R.string.notification_rates,
                Formatter.formatShortFileSize(context, current == null ? 0 : current.download()),
                Formatter.formatShortFileSize(context, current == null ? 0 : current.upload()));
        String detail = connected && !session.proxyHealth.isEmpty() ? session.proxyHealth : connected ? rates
                : idle ? connection : session.phase == RadonSession.Phase.RECOVERING && !session.message.isEmpty() ? session.message : status;
        var builder = new Notification.Builder(context, CHANNEL).setSmallIcon(R.drawable.ic_radon)
                .setContentTitle(idle || session.phase == RadonSession.Phase.RECOVERING ? status : connection).setContentText(detail)
                .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(new Notification.Builder(context, CHANNEL).setSmallIcon(R.drawable.ic_radon)
                        .setContentTitle("Radon VPN").build());
        if (connected) {
            String total = context.getString(R.string.traffic_total,
                    Formatter.formatShortFileSize(context, session.sessionDownload),
                    Formatter.formatShortFileSize(context, session.sessionUpload));
            builder.setStyle(new Notification.BigTextStyle().bigText((session.proxyHealth.isEmpty() ? "" : session.proxyHealth + "\n")
                    + rates + "\n"
                    + context.getString(R.string.notification_total, total)));
            builder.addAction(protectedAction("Отключить", command(context, DISCONNECT)));
        } else if (session.phase == RadonSession.Phase.RECOVERING) {
            builder.addAction(protectedAction("Отключить", command(context, DISCONNECT)));
        } else if (idle) {
            PendingIntent connect = session.selected != null
                    && VpnService.prepare(context) == null
                    ? command(context, CONNECT) : PendingIntent.getActivity(context, 1,
                            new Intent(CONNECT).setClassName(context, context.getPackageName() + ENTRY)
                                    .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), FLAGS);
            builder.addAction(protectedAction("Подключить", connect));
        }
        return builder.build();
    }

    static boolean isConnectEntry(Context context, Intent intent) {
        var component = intent.getComponent();
        return CONNECT.equals(intent.getAction()) && component != null
                && (context.getPackageName() + ENTRY).equals(component.getClassName());
    }

    private static PendingIntent command(Context context, String action) {
        return PendingIntent.getBroadcast(context, 0, new Intent(context, VpnNotification.class).setAction(action), FLAGS);
    }

    @Override public void onReceive(Context context, Intent intent) {
        var session = ((RadonApplication) context.getApplicationContext()).session;
        if (context.getSystemService(android.app.KeyguardManager.class).isKeyguardLocked()) return;
        if (DISCONNECT.equals(intent.getAction())) session.disconnect();
        if (CONNECT.equals(intent.getAction())) {
            if (VpnService.prepare(context) == null) session.scan(true);
            else session.tell("Для подключения требуется разрешение VPN");
        }
    }
}

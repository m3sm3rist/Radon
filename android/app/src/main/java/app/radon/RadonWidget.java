package app.radon;

import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.widget.RemoteViews;

public final class RadonWidget extends AppWidgetProvider {
    static ComponentName component(Context context) { return new ComponentName(context, RadonWidget.class); }

    @Override public void onUpdate(Context context, AppWidgetManager manager, int[] ids) {
        update(context, ((RadonApplication) context.getApplicationContext()).session);
    }

    static void update(Context context, RadonSession session) {
        var manager = context.getSystemService(AppWidgetManager.class);
        if (manager.getAppWidgetIds(component(context)).length == 0) return;
        boolean connected = session.phase == RadonSession.Phase.CONNECTED;
        var widget = new RemoteViews(context.getPackageName(), R.layout.radon_widget);
        widget.setImageViewResource(R.id.widget_backdrop,
                connected ? R.drawable.widget_background_on : R.drawable.widget_background);
        widget.setImageViewResource(R.id.widget_icon, session.busy() ? R.drawable.ic_vpn_pending : R.drawable.ic_vpn_power);
        widget.setContentDescription(R.id.widget_button, "Radon · " + (session.canDisconnect() ? "Отключить VPN"
                : session.busy() ? session.phaseLabel() : "Подключить VPN"));
        widget.setOnClickPendingIntent(R.id.widget_button, VpnControlActivity.pending(context));
        manager.updateAppWidget(component(context), widget);
    }
}

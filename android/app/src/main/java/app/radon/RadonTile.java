package app.radon;

import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public final class RadonTile extends TileService {
    static ComponentName component(Context context) { return new ComponentName(context, RadonTile.class); }

    static void requestUpdate(Context context) { requestListeningState(context, component(context)); }

    @Override public void onStartListening() {
        var tile = getQsTile();
        if (tile == null) return;
        var session = ((RadonApplication) getApplication()).session;
        tile.setState(session.canDisconnect() ? Tile.STATE_ACTIVE : session.busy() ? Tile.STATE_UNAVAILABLE : Tile.STATE_INACTIVE);
        if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle(session.phaseLabel());
        tile.updateTile();
    }

    @Override public void onClick() {
        if (isLocked()) unlockAndRun(this::toggle);
        else toggle();
    }

    // The PendingIntent overload is only available on Android 14 and later.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @SuppressWarnings("deprecation")
    private void toggle() {
        var session = ((RadonApplication) getApplication()).session;
        if (session.canDisconnect()) {
            session.disconnect();
            onStartListening();
        } else if (!session.busy()) {
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(VpnControlActivity.pending(this));
            else startActivityAndCollapse(VpnControlActivity.intent(this));
        }
    }
}

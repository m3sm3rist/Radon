package app.radon;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Toast;

/** Keeps the user-initiated start in the foreground while profile registration or scanning runs. */
public final class VpnControlActivity extends Activity {
    private static final int VPN_REQUEST = 1;
    private RadonSession session;
    private final Runnable check = this::onSessionChanged;

    static Intent intent(Context context) {
        return new Intent(context, VpnControlActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    static PendingIntent pending(Context context) {
        return PendingIntent.getActivity(context, 0, intent(context), PendingIntent.FLAG_IMMUTABLE);
    }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        session = ((RadonApplication) getApplication()).session;
        waitingForConsent = saved != null && saved.getBoolean("waitingForConsent");
        if (waitingForConsent) return;
        if (saved != null && saved.getBoolean("starting")) {
            session.controlListener = check;
            onSessionChanged();
        } else if (session.canDisconnect()) {
            session.disconnect();
            finish();
        } else if (session.busy()) {
            finish();
        } else {
            var permission = VpnService.prepare(this);
            if (permission == null) connect();
            else {
                waitingForConsent = true;
                startActivityForResult(permission, VPN_REQUEST);
            }
        }
    }

    private boolean waitingForConsent;

    private void connect() {
        session.controlListener = check;
        session.scan(true);
        if (session.phase == RadonSession.Phase.IDLE) onSessionChanged();
    }

    private void onSessionChanged() {
        if (session.phase == RadonSession.Phase.IDLE) {
            if (!session.message.isEmpty()) Toast.makeText(this, session.message, Toast.LENGTH_LONG).show();
            finish();
        } else if (session.canDisconnect()) {
            finish();
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != VPN_REQUEST) return;
        waitingForConsent = false;
        if (result == RESULT_OK && session.phase == RadonSession.Phase.IDLE) connect();
        else {
            if (result != RESULT_OK) session.event("VPN Android", "Разрешение не предоставлено", true);
            finish();
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("waitingForConsent", waitingForConsent);
        state.putBoolean("starting", session.controlListener == check);
        super.onSaveInstanceState(state);
    }

    @Override protected void onDestroy() {
        if (session.controlListener == check) session.controlListener = null;
        super.onDestroy();
    }
}

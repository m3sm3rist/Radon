package app.radon;

import android.app.Application;

public final class RadonApplication extends Application {
    volatile boolean migrationPending;
    RadonSession session;
    TelegramProxy telegramProxy;
    ConnectionTools tools;

    @Override public void onCreate() {
        super.onCreate();
        session = new RadonSession(this);
        telegramProxy = new TelegramProxy(this);
        // Don't wait for a particular transport to be selected before migrating it.
        new Thread(() -> {
            for (var file : new java.io.File[]{WarpAccount.path(this), MasqueProfile.path(this)}) {
                if (!file.isFile()) continue;
                try { SecretStore.account(file); }
                catch (Exception unavailable) { migrationPending = true; }
            }
            try { telegramProxy.migrate(); } catch (RuntimeException unavailable) { migrationPending = true; }
        }, "radon-storage").start();
        tools = new ConnectionTools(this, session);
    }
}

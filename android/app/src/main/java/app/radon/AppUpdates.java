package app.radon;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.widget.Toast;

import androidx.core.content.FileProvider;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

final class AppUpdates {
    private static final String API = "https://api.github.com/repos/m3sm3rist/Radon/releases/latest";
    private static final String ASSET = "Radon-Android-arm64-release.apk";
    private static final long LIMIT = 80L * 1024 * 1024;
    private static final OkHttpClient HTTP = new OkHttpClient.Builder()
            .followSslRedirects(false).callTimeout(3, TimeUnit.MINUTES).build();
    private final Activity activity;
    private final SharedPreferences prefs;
    private final PackageInfo installed;
    private boolean busy;
    private boolean foreground;
    private boolean awaitingPermission;
    private boolean ready;
    private AlertDialog progress;
    private Release pending;

    private record Release(String version, String url, String digest, long size) {}

    AppUpdates(Activity activity) {
        this.activity = activity;
        prefs = activity.getSharedPreferences("updates", Activity.MODE_PRIVATE);
        try {
            installed = activity.getPackageManager().getPackageInfo(activity.getPackageName(), flags());
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int flags() {
        return Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
    }

    String version() { return installed.versionName; }
    boolean automatic() { return prefs.getBoolean("auto", true); }
    void automatic(boolean enabled) { prefs.edit().putBoolean("auto", enabled).apply(); }

    void pause() { foreground = false; }

    void resume() {
        foreground = true;
        if (ready) {
            ready = false;
            install();
        } else if (awaitingPermission) {
            awaitingPermission = false;
            if (activity.getPackageManager().canRequestPackageInstalls()) install();
            else notice("Установка не разрешена. Повторите проверку в настройках.");
        } else if (pending != null) {
            offer(pending);
        } else if (automatic() && System.currentTimeMillis() >= prefs.getLong("next", 0)) {
            check(false);
        }
    }

    private void notice(String message) {
        if (foreground) Toast.makeText(activity, message, Toast.LENGTH_LONG).show();
    }

    private static Response fetch(String url) throws IOException {
        return HTTP.newCall(new Request.Builder().url(url).header("User-Agent", "Radon-Android").build()).execute();
    }

    static boolean newer(String candidate, String current) {
        if (!candidate.matches("[0-9]{1,6}([.][0-9]{1,6}){2}")) return false;
        String[] next = candidate.split("[.]"), old = current.split("[.]");
        for (int i = 0; i < 3; i++) {
            int diff = Integer.parseInt(next[i]) - Integer.parseInt(old[i]);
            if (diff != 0) return diff > 0;
        }
        return false;
    }

    private Release latest() throws Exception {
        try (Response response = fetch(API)) {
            if (!response.isSuccessful()) throw new IOException();
            JSONObject data = new JSONObject(response.body().string());
            String tag = data.getString("tag_name");
            if (data.getBoolean("draft") || data.getBoolean("prerelease") || !tag.startsWith("v")
                    || !newer(tag.substring(1), version())) return null;
            var assets = data.getJSONArray("assets");
            String url = "https://github.com/m3sm3rist/Radon/releases/download/" + tag + "/" + ASSET;
            for (int i = 0; i < assets.length(); i++) {
                var asset = assets.getJSONObject(i);
                if (!url.equals(asset.getString("browser_download_url"))) continue;
                long size = asset.getLong("size");
                String digest = asset.getString("digest");
                if (size > 0 && size <= LIMIT && digest.matches("sha256:[0-9a-f]{64}"))
                    return new Release(tag.substring(1), url, digest.substring(7), size);
            }
            throw new IOException();
        }
    }

    void check(boolean manual) {
        if (busy) { notice("Проверка или загрузка уже выполняется"); return; }
        busy = true;
        if (manual) notice("Проверяем обновления на GitHub…");
        new Thread(() -> {
            try {
                Release release = latest();
                activity.runOnUiThread(() -> {
                    busy = false;
                    schedule(24);
                    if (release != null && (manual || automatic())) {
                        if (foreground) offer(release);
                        else pending = release;
                    } else if (manual) notice("Установлена последняя версия Radon");
                });
            } catch (Exception e) {
                activity.runOnUiThread(() -> {
                    busy = false;
                    schedule(1);
                    if (manual) notice("Не удалось проверить релиз GitHub. Повторите позже.");
                });
            }
        }, "Radon-update-check").start();
    }

    private void schedule(int hours) {
        prefs.edit().putLong("next", System.currentTimeMillis() + TimeUnit.HOURS.toMillis(hours)).apply();
    }

    private void offer(Release release) {
        pending = null;
        new AlertDialog.Builder(activity).setTitle("Доступен Radon " + release.version())
                .setMessage("Установлена версия " + version() + ". Скачать обновление с GitHub и открыть установщик Android?")
                .setNegativeButton("Позже", null)
                .setPositiveButton("Скачать", (dialog, which) -> download(release)).show();
    }

    private File apk() { return new File(activity.getCacheDir(), "updates/radon.apk"); }

    private void download(Release release) {
        if (busy) return;
        busy = true;
        progress = new AlertDialog.Builder(activity).setTitle("Radon " + release.version())
                .setMessage("Загрузка APK…").setPositiveButton("В фон", null).show();
        new Thread(() -> {
            File file = apk();
            try {
                file.getParentFile().mkdirs();
                MessageDigest hash = MessageDigest.getInstance("SHA-256");
                try (Response response = fetch(release.url())) {
                    if (!response.isSuccessful()) throw new IOException();
                    try (var input = response.body().byteStream(); var output = new FileOutputStream(file)) {
                        byte[] buffer = new byte[32768];
                        long total = 0;
                        int last = -1;
                        for (int count; (count = input.read(buffer)) != -1;) {
                            total += count;
                            if (total > release.size()) throw new IOException();
                            output.write(buffer, 0, count);
                            hash.update(buffer, 0, count);
                            int percent = (int) (total * 100 / release.size());
                            if (last != percent) {
                                last = percent;
                                activity.runOnUiThread(() -> {
                                    if (progress != null) progress.setMessage("Загрузка APK · " + percent + "%");
                                });
                            }
                        }
                        if (total != release.size()) throw new IOException();
                    }
                }
                StringBuilder hex = new StringBuilder();
                for (byte b : hash.digest()) hex.append(String.format("%02x", b & 255));
                if (!release.digest().contentEquals(hex) || !valid(file, release)) throw new SecurityException();
                activity.runOnUiThread(() -> {
                    finishDownload();
                    if (foreground) install();
                    else ready = true;
                });
            } catch (Exception e) {
                file.delete();
                activity.runOnUiThread(() -> {
                    finishDownload();
                    notice(e instanceof SecurityException ? "Версия, подпись или SHA-256 APK не совпадает"
                            : "Ошибка загрузки APK. Повторите проверку.");
                });
            }
        }, "Radon-update-download").start();
    }

    private boolean valid(File file, Release release) {
        var next = activity.getPackageManager().getPackageArchiveInfo(file.getPath(), flags());
        if (next == null || !installed.packageName.equals(next.packageName)
                || !release.version().equals(next.versionName)) return false;
        if (Build.VERSION.SDK_INT >= 28) {
            return next.getLongVersionCode() > installed.getLongVersionCode()
                    && next.signingInfo != null && installed.signingInfo != null
                    && Arrays.equals(installed.signingInfo.getApkContentsSigners(), next.signingInfo.getApkContentsSigners());
        }
        return next.versionCode > installed.versionCode && installed.signatures != null
                && Arrays.equals(installed.signatures, next.signatures);
    }

    private void finishDownload() {
        busy = false;
        if (progress != null && progress.isShowing() && !activity.isDestroyed()) progress.dismiss();
        progress = null;
    }

    private void install() {
        try {
            if (!activity.getPackageManager().canRequestPackageInstalls()) {
                awaitingPermission = true;
                activity.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + activity.getPackageName())));
                return;
            }
            Uri uri = FileProvider.getUriForFile(activity, activity.getPackageName() + ".updates", apk());
            activity.startActivity(new Intent(Intent.ACTION_VIEW)
                    .setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
        } catch (RuntimeException e) {
            awaitingPermission = false;
            notice("Не удалось открыть установщик Android");
        }
    }
}

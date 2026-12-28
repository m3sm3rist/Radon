package app.radon;

import android.Manifest;
import android.animation.Animator;
import android.animation.ArgbEvaluator;
import android.animation.ObjectAnimator;
import android.animation.PropertyValuesHolder;
import android.animation.StateListAnimator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.InputType;
import android.text.Editable;
import android.text.TextWatcher;
import android.text.TextUtils;
import android.text.format.Formatter;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import java.util.Locale;
import static app.radon.RadonMotion.EASE;

public final class MainActivity extends Activity {
    static final String OPEN_TELEGRAM_PROXY = "app.radon.OPEN_TELEGRAM_PROXY";
    private static final int VPN_REQUEST = 1;
    private static final int IMPORT_REQUEST = 2;
    private static final int NOTIFICATION_REQUEST = 3;
    private static final int EXPORT_REQUEST = 4;
    private static final int WHITE = 0xfff4f5f4;
    private static final int MUTED = 0xffaeb4b8;
    private static final int GREEN = 0xff87ef9b;
    private static final int BORDER = 0xff393d40;
    private static final int PANEL = 0xff202324;
    private static final ArgbEvaluator COLORS = new ArgbEvaluator();
    private static final int MATCH = -1;
    private static final int WRAP = -2;

    private RadonSession session;
    private TelegramProxy telegramProxy;
    private ConnectionTools tools;
    private String domainInput = "";
    private AlertDialog wifiQrDialog;
    private ConfigExport.Request pendingExport;
    private LinearLayout root;
    private FrameLayout pageHost;
    private NavigationBar navigationBar;
    private RadonMotion.Page pageMotion;
    private RadonMotion.Heading sharedHeading;
    private Tab renderedTab;
    private boolean entrancePending, initialEntrance;
    private ScrollView scroll;
    private LinearLayout pageBody;
    private View backdrop;
    private FrostedHeader frostedHeader;
    private int topInset;
    private Tab tab = Tab.HOME;
    private final Runnable refreshTools = () -> {
        if (wifiQrDialog != null && tools.lanState != ConnectionTools.LanState.READY) wifiQrDialog.dismiss();
        if (tab == Tab.EXIT_IP || tab == Tab.DNS_COMPARE || tab == Tab.WIFI_PROXY) render();
    };
    private final Runnable refreshTelegram = () -> {
        if (tab == Tab.EXTRAS || tab == Tab.TELEGRAM_PROXY) render();
    };
    private boolean awaitingConsent;
    private Transport drawnTransport;
    private boolean transportChanged;
    private final Runnable refresh = this::refreshSessionUi;
    private TextView diagnosticTraffic;
    private final Runnable refreshStatistics = () -> {
        updateStatistics();
        if (diagnosticTraffic != null) diagnosticTraffic.setText(session.diagnostics.traffic(session));
    };
    private final Runnable refreshProxyChecks = this::updateProxyRows;
    private final java.util.Map<String, ProxyRow> proxyRows = new java.util.HashMap<>();
    private record ProxyRow(TextView flag, TextView title, View check, TextView detail, TextView ping) {}
    private View proxyCheckButton;
    private boolean savingProxies;
    private HomePanel homePanel;
    private final java.util.Map<String, TextView> diagnosticQuality = new java.util.HashMap<>();
    private final Runnable refreshQuality = () -> {
        if (tab == Tab.HOME && homePanel != null) homePanel.updateQuality();
        else if (tab == Tab.DIAGNOSTICS) {
            for (var line : ConnectionDiagnostics.qualityRows(session)) {
                var view = diagnosticQuality.get(line.label());
                if (view != null) text(view, line.value());
            }
        }
    };
    private String appSearch = "";
    private StatsViews stats;
    private final java.util.Map<String, DnsRow> dnsRows = new java.util.HashMap<>();
    private record DnsRow(TextView label, View check, String hostname) {}
    private record StatsViews(TextView duration, TextView down, TextView up, TextView total,
                              TextView count, TrafficChart graph) {}
    private record AppRow(View view, View divider, String query) {}
    private record NavCell(Tab destination, View view, Glyph icon, TextView caption) {}
    private final java.util.ArrayList<NavCell> navCells = new java.util.ArrayList<>();
    private final java.util.Map<String, String> dnsChecks = new java.util.HashMap<>();
    private ScrollView logScroll;
    private TextView logText;
    private View copyLog, clearLog;
    private boolean selectingLog, pendingDiagnosticRender;
    private final Runnable refreshJournal = () -> updateJournal(false);

    private enum Tab { HOME, ENDPOINTS, TRANSPORTS, ROUTES, PROXIES, DNS, STATS, DIAGNOSTICS, SETTINGS, EXTRAS, TELEGRAM_PROXY, EXIT_IP, DNS_COMPARE, WIFI_PROXY, ADAPTIVE }
    private enum Symbol { POWER, HOME, SCAN, SETTINGS, LINK, CLOCK, CHEVRON, EDIT, ROUTE, PULSE, SHIELD, STATS,
        SPARK, CHECK, GAUGE, DOWNLOAD, UPLOAD, TOOLS, PLANE }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        updates = new AppUpdates(this);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().postDelayed(() -> {
            if (!isFinishing() && !isDestroyed() && ((RadonApplication)getApplication()).migrationPending)
                android.widget.Toast.makeText(this, "Не все данные перенесены. Проверьте доступ к профилям после разблокировки.", android.widget.Toast.LENGTH_LONG).show();
        }, 3000);
        if (state != null) {
            tab = Tab.valueOf(state.getString("tab", Tab.HOME.name()));
            awaitingConsent = state.getBoolean("vpn-consent");
            appSearch = state.getString("app-search", "");
            domainInput = state.getString("domain-input", "");
            pendingExport = ConfigExport.Request.restore(state.getBundle("export-request"));
        }
        var app = (RadonApplication) getApplication();
        session = app.session;
        telegramProxy = app.telegramProxy;
        tools = app.tools;
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        else getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        getWindow().setStatusBarColor(Color.TRANSPARENT);
        getWindow().setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= 29) getWindow().setNavigationBarContrastEnforced(false);

        var surface = new FrameLayout(this);
        backdrop = new Wave(this, false);
        surface.addView(backdrop, new FrameLayout.LayoutParams(MATCH, MATCH));
        root = column();
        surface.addView(root, new FrameLayout.LayoutParams(MATCH, MATCH));
        pageHost = new FrameLayout(this);
        root.addView(pageHost, new LinearLayout.LayoutParams(MATCH, 0, 1));
        pageMotion = new RadonMotion.Page(pageHost);
        navigationBar = navigation();
        root.addView(navigationBar, new LinearLayout.LayoutParams(MATCH, dp(72)));

        var overlay = new FrameLayout(this);
        surface.addView(overlay, new FrameLayout.LayoutParams(MATCH, dp(80), Gravity.TOP));
        frostedHeader = new FrostedHeader(this);
        overlay.addView(frostedHeader, new FrameLayout.LayoutParams(MATCH, MATCH));
        var headerBar = header();
        overlay.addView(headerBar, new FrameLayout.LayoutParams(MATCH, dp(80), Gravity.BOTTOM));

        surface.setOnApplyWindowInsetsListener((view, insets) -> {
            int left, right, bottom;
            if (Build.VERSION.SDK_INT >= 30) {
                var bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                left = bars.left;
                right = bars.right;
                bottom = bars.bottom;
                topInset = bars.top;
            } else {
                left = insets.getSystemWindowInsetLeft();
                right = insets.getSystemWindowInsetRight();
                bottom = insets.getSystemWindowInsetBottom();
                topInset = insets.getSystemWindowInsetTop();
            }
            if (root.getPaddingLeft() != left || root.getPaddingRight() != right || root.getPaddingBottom() != bottom) {
                root.setPadding(left, 0, right, bottom);
            }
            var height = overlay.getLayoutParams();
            int headerHeight = topInset + dp(80);
            if (height.height != headerHeight) {
                height.height = headerHeight;
                overlay.setLayoutParams(height);
            }
            var margins = (FrameLayout.LayoutParams) headerBar.getLayoutParams();
            if (margins.leftMargin != left || margins.rightMargin != right) {
                margins.leftMargin = left;
                margins.rightMargin = right;
                headerBar.setLayoutParams(margins);
            }
            if (pageBody != null && pageBody.getPaddingTop() != topInset + dp(88)) {
                pageBody.setPadding(dp(16), topInset + dp(88), dp(16), dp(20));
            }
            frostedHeader.refreshBackdrop();
            return insets;
        });
        setContentView(surface);
        render();
        handleCommand(getIntent());
    }

    @Override protected void onStart() {
        super.onStart();
        session.listen(refresh);
        session.statsListener = refreshStatistics;
        session.qualityListener = refreshQuality;
        session.diagnostics.journalListener = refreshJournal;
        session.proxyChecks.listener = refreshProxyChecks;
        telegramProxy.listener = refreshTelegram;
        tools.listener = refreshTools;
        render();
    }

    private AppUpdates updates;

    @Override protected void onPause() {
        updates.pause();
        super.onPause();
    }

    @Override protected void onResume() {
        super.onResume();
        updates.resume();
        session.refreshNotification();
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleCommand(intent);
    }

    private void handleCommand(Intent intent) {
        if (OPEN_TELEGRAM_PROXY.equals(intent.getAction())) {
            intent.setAction(null);
            open(Tab.TELEGRAM_PROXY);
            return;
        }
        if (!VpnNotification.isConnectEntry(this, intent)) return;
        intent.setAction(null);
        if (session.phase == RadonSession.Phase.IDLE) power();
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == NOTIFICATION_REQUEST) {
            session.refreshNotification();
            render();
        }
    }

    private void notificationSettings() {
        var preferences = getSharedPreferences("radon", MODE_PRIVATE);
        if (Build.VERSION.SDK_INT >= 33 && !VpnNotification.allowed(this)
                && (!preferences.getBoolean("notification-requested", false)
                || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))) {
            preferences.edit().putBoolean("notification-requested", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATION_REQUEST);
            return;
        }
        startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName()));
    }

    @Override protected void onStop() {
        pageMotion.stop();
        if (wifiQrDialog != null) wifiQrDialog.dismiss();
        if (session.listener == refresh) session.listen(null);
        if (session.statsListener == refreshStatistics) session.statsListener = null;
        if (session.qualityListener == refreshQuality) session.qualityListener = null;
        if (session.diagnostics.journalListener == refreshJournal) session.diagnostics.journalListener = null;
        if (session.proxyChecks.listener == refreshProxyChecks) session.proxyChecks.listener = null;
        if (telegramProxy.listener == refreshTelegram) telegramProxy.listener = null;
        if (tools.listener == refreshTools) tools.listener = null;
        super.onStop();
    }

    @Override public void onBackPressed() {
        if (tab == Tab.PROXIES) open(Tab.ROUTES);
        else if (tab == Tab.TELEGRAM_PROXY || tab == Tab.EXIT_IP || tab == Tab.DNS_COMPARE || tab == Tab.WIFI_PROXY) open(Tab.EXTRAS);
        else if (tab != Tab.HOME) open(Tab.HOME);
        else super.onBackPressed();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putString("tab", tab.name());
        state.putBoolean("vpn-consent", awaitingConsent);
        state.putString("app-search", appSearch);
        state.putString("domain-input", domainInput);
        if (pendingExport != null) state.putBundle("export-request", pendingExport.metadata());
        super.onSaveInstanceState(state);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN_REQUEST) {
            awaitingConsent = false;
            if (result == RESULT_OK) session.scan(true);
            else {
                session.event("VPN Android", "Разрешение не предоставлено", true);
                session.tell("Android не предоставил разрешение на VPN");
            }
            render();
        } else if (request == IMPORT_REQUEST && result == RESULT_OK && data != null && data.getData() != null) {
            session.importAccount(data.getData());
        } else if (request == EXPORT_REQUEST) {
            var export = pendingExport;
            pendingExport = null;
            if (export != null && result == RESULT_OK && data != null && data.getData() != null) {
                session.exportConfig(data.getData(), export);
            }
        }
    }

    private void power() {
        if (session.canDisconnect()) {
            session.disconnect();
        } else if (!session.busy() && !awaitingConsent) {
            Intent consent = VpnService.prepare(this);
            if (consent == null) session.scan(true);
            else {
                awaitingConsent = true;
                startActivityForResult(consent, VPN_REQUEST);
                render();
            }
        }
    }

    private void openImport() {
        var picker = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*");
        startActivityForResult(picker, IMPORT_REQUEST);
    }

    private void openExport() {
        if (session.busy() || !(session.hasAccount || session.hasMasqueAccount)) return;
        var tunnel = session.wireGuardExport();
        var profile = new ConfigExport.Request(session.activeTransport(), session.activePreset(), "", 0, false);
        String[] formats = tunnel == null ? new String[]{"Профиль WARP (.json)"}
                : new String[]{tunnel.transport().label + " (.conf)", "Профили WARP (.json)"};
        new AlertDialog.Builder(this).setTitle("Экспорт WARP")
                .setItems(formats, (dialog, position) -> saveExport(tunnel != null && position == 0 ? tunnel : profile))
                .setNegativeButton("Отмена", null).show();
    }

    private void saveExport(ConfigExport.Request request) {
        pendingExport = request;
        var picker = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(request.mime()).putExtra(Intent.EXTRA_TITLE, request.title());
        try {
            startActivityForResult(picker, EXPORT_REQUEST);
        } catch (android.content.ActivityNotFoundException unavailable) {
            pendingExport = null;
            toast("Android не нашёл приложение для сохранения файла");
        }
    }

    private void open(Tab next) {
        open(next, null);
    }

    private void open(Tab next, TextView source) {
        if (tab == next) return;
        sharedHeading = RadonMotion.captureHeading(pageHost, source, topInset + dp(80));
        tab = next;
        render();
    }

    private void render() {
        if (root == null) return;
        transportChanged = drawnTransport != null && drawnTransport != session.transport;
        drawnTransport = session.transport;
        if (tab == Tab.HOME && renderedTab == tab && homePanel != null) {
            homePanel.bind();
            return;
        }
        boolean navigation = renderedTab != tab;
        if (navigation) {
            initialEntrance = renderedTab == null;
            entrancePending = true;
        }
        int scrollY = !navigation && scroll != null ? scroll.getScrollY() : 0;
        int logY = !navigation && logScroll != null && logScroll.canScrollVertically(1) ? logScroll.getScrollY() : -1;
        renderedTab = tab;
        pageMotion.stop();
        selectingLog = pendingDiagnosticRender = false;
        logScroll = null;
        logText = null;
        homePanel = null;
        stats = null;
        diagnosticTraffic = null;
        diagnosticQuality.clear();
        dnsRows.clear();
        proxyRows.clear();
        proxyCheckButton = null;
        pageHost.removeAllViews();

        scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setFillViewport(true);
        var content = column();
        pageBody = content;
        content.setPadding(dp(16), topInset + dp(88), dp(16), dp(20));
        scroll.setOnScrollChangeListener((view, x, y, oldX, oldY) -> frostedHeader.refreshBackdrop());
        scroll.addView(content, new ScrollView.LayoutParams(MATCH, WRAP));
        pageHost.addView(scroll, new FrameLayout.LayoutParams(MATCH, MATCH));
        frostedHeader.behind(backdrop, scroll);
        scroll.addOnLayoutChangeListener((view, left, top, right, bottom, oldL, oldT, oldR, oldB) ->
                frostedHeader.refreshBackdrop());

        if (tab == Tab.HOME) homePanel = new HomePanel(content);
        else if (tab == Tab.ENDPOINTS) endpoints(content);
        else if (tab == Tab.TRANSPORTS) transports(content);
        else if (tab == Tab.ROUTES) routes(content);
        else if (tab == Tab.PROXIES) proxies(content);
        else if (tab == Tab.DNS) dnsSettings(content);
        else if (tab == Tab.STATS) statistics(content);
        else if (tab == Tab.DIAGNOSTICS) diagnostics(content, logY);
        else if (tab == Tab.EXTRAS) extras(content);
        else if (tab == Tab.TELEGRAM_PROXY) telegramProxy(content);
        else if (tab == Tab.EXIT_IP) exitTool(content);
        else if (tab == Tab.DNS_COMPARE) dnsCompareTool(content);
        else if (tab == Tab.WIFI_PROXY) wifiProxyTool(content);
        else if (tab == Tab.ADAPTIVE) adaptiveEngine(content);
        else settings(content);
        if (entrancePending || scrollY > 0) {
            ScrollView page = scroll;
            beforeDraw(page, () -> {
                if (scroll != page) return;
                if (scrollY > 0) page.scrollTo(0, scrollY);
                if (entrancePending) {
                    entrancePending = false;
                    TextView heading = content.getChildAt(0) instanceof TextView text ? text : null;
                    pageMotion.enter(page, heading, sharedHeading, topInset + dp(80), dp(12), initialEntrance);
                    sharedHeading = null;
                }
            });
        }
        updateNavigation();
    }

    private static void beforeDraw(View view, Runnable action) {
        var observer = view.getViewTreeObserver();
        observer.addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                (observer.isAlive() ? observer : view.getViewTreeObserver()).removeOnPreDrawListener(this);
                action.run();
                return true;
            }
        });
    }

    private void refreshSessionUi() {
        if (tab == Tab.DIAGNOSTICS && selectingLog) pendingDiagnosticRender = true;
        else render();
    }

    private View header() {
        var row = row();
        row.setPadding(dp(23), 0, dp(22), 0);
        var logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_radon);
        row.addView(logo, new LinearLayout.LayoutParams(dp(31), dp(31)));
        var title = label("Radon", 30, WHITE, true);
        var placement = new LinearLayout.LayoutParams(0, WRAP, 1);
        placement.leftMargin = dp(13);
        row.addView(title, placement);
        return row;
    }

    private record HomeOptions(Transport transport, AwgPreset preset, java.util.List<WarpScanner.PresetResult> results,
                               boolean editable, boolean scanning, boolean testing, boolean adaptiveMtu, int mtu,
                               String dns, boolean adaptiveEngine, boolean recovering) {}

    private final class HomePanel {
        private final Wave wave;
        private final Glyph power;
        private final View online;
        private final TextView state, route, ping, jitter, loss, qualityHint, message;
        private final ProgressPanel progress;
        private final LinearLayout controls = column();
        private HomeOptions lastOptions;

        HomePanel(LinearLayout content) {
            var dashboard = card();
            dashboard.setPadding(0, 0, 0, dp(17));
            var hero = new FrameLayout(MainActivity.this);
            hero.setMinimumHeight(dp(144));
            wave = new Wave(MainActivity.this, true);
            hero.addView(wave, new FrameLayout.LayoutParams(MATCH, MATCH));
            var top = row();
            top.setPadding(dp(17), dp(18), dp(16), dp(15));
            var details = column();
            details.addView(label("WARP", 13, MUTED, true));
            var statusRow = row();
            state = label("", 21, WHITE, true);
            statusRow.addView(state, new LinearLayout.LayoutParams(0, WRAP, 1));
            online = new View(MainActivity.this);
            online.setBackground(box(GREEN, 12, Color.TRANSPARENT));
            online.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            var placement = new LinearLayout.LayoutParams(dp(8), dp(8));
            placement.leftMargin = dp(8);
            statusRow.addView(online, placement);
            add(details, statusRow, 5);
            route = label("", 13, MUTED, false);
            add(details, route, 5);
            top.addView(details, new LinearLayout.LayoutParams(0, WRAP, 1));

            power = new Glyph(Symbol.POWER, WHITE, 28);
            var plate = box(0xff303638, 26, BORDER);
            wave.attachPower(plate, session.phase == RadonSession.Phase.CONNECTED);
            power.setBackground(new RippleDrawable(ColorStateList.valueOf(0x30ffffff),
                    plate, box(Color.WHITE, 26, Color.TRANSPARENT)));
            click(power, MainActivity.this::power);
            var buttonPosition = new LinearLayout.LayoutParams(dp(68), dp(46));
            buttonPosition.leftMargin = dp(8);
            top.addView(power, buttonPosition);
            hero.addView(top, new FrameLayout.LayoutParams(MATCH, WRAP, Gravity.CENTER_VERTICAL));
            dashboard.addView(hero, new LinearLayout.LayoutParams(MATCH, WRAP));
            var measurements = column();
            measurements.setPadding(dp(17), 0, dp(17), 0);
            divider(measurements);
            var metrics = row();
            ping = metric(metrics, Symbol.CLOCK, "Ping");
            jitter = metric(metrics, Symbol.PULSE, "Jitter");
            loss = metric(metrics, Symbol.SCAN, "Packet loss");
            add(measurements, metrics, 14);
            qualityHint = label("", 12, MUTED, false);
            add(measurements, qualityHint, 9);
            dashboard.addView(measurements);
            content.addView(dashboard);
            progress = new ProgressPanel();
            add(content, progress.card, 10);
            message = label("", 14, WHITE, false);
            message.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            add(content, message, 12);
            add(content, controls, 0);
            bind();
        }

        void bind() {
            boolean connected = session.phase == RadonSession.Phase.CONNECTED;
            boolean recovering = session.phase == RadonSession.Phase.RECOVERING;
            wave.connected(connected);
            text(state, status());
            online.setVisibility(connected ? View.VISIBLE : View.GONE);
            var endpoint = session.activeEndpoint();
            String active = session.activeTransport().label;
            if (endpoint != null && (connected || recovering)) active += " · " + endpoint.display();
            text(route, active);
            power.setContentDescription(session.canDisconnect() ? "Отключить VPN" : "Подключить VPN");
            boolean enabled = (session.canDisconnect() || !session.busy()) && !awaitingConsent;
            if (power.isEnabled() != enabled) {
                power.setEnabled(enabled);
                power.setAlpha(enabled ? 1f : .55f);
            }
            updateQuality();
            progress.bind();
            text(message, session.message);
            message.setVisibility(session.message.isEmpty() ? View.GONE : View.VISIBLE);
            var options = new HomeOptions(session.transport, session.awgPreset, session.presetResults, canScan(),
                    session.phase == RadonSession.Phase.SCANNING && !session.testingPresets, session.testingPresets,
                    session.adaptiveMtu, connected && session.adaptiveMtu ? session.effectiveMtu : 0,
                    session.routing.dns().name(), session.adaptiveOptions().enabled(), recovering);
            if (!options.equals(lastOptions)) {
                lastOptions = options;
                controls.removeAllViews();
                homeControls(controls);
            }
            if (scroll != null && scroll.getScrollY() > 0) frostedHeader.refreshBackdrop();
        }

        void updateQuality() {
            var quality = session.quality;
            boolean connected = session.phase == RadonSession.Phase.CONNECTED;
            text(ping, quality == null ? !connected && session.selected != null
                    && !WarpEndpoints.isDefault(session.selected) ? millis(session.selected.rtt()) : "—"
                    : metricMillis(quality.ping()));
            text(jitter, quality == null ? "—" : metricMillis(quality.jitter()));
            text(loss, quality == null ? "—" : String.format(Locale.forLanguageTag("ru"), "%.1f %%", quality.loss()));
            text(qualityHint, quality == null ? "Измеряем качество через VPN…" : "Проверка через VPN · DNS 1.1.1.1");
            qualityHint.setVisibility(connected ? View.VISIBLE : View.GONE);
        }
    }

    private static void text(TextView view, String next) {
        if (!TextUtils.equals(view.getText(), next)) view.setText(next);
    }

    private void homeControls(LinearLayout content) {

        quickSettings(content);

        var scan = card();
        scan.setPadding(dp(17), dp(15), dp(17), dp(15));
        scan.addView(label("Поиск WARP", 19, WHITE, true));
        add(scan, label(session.transport == Transport.MASQUE
                ? "Проверка CONNECT-IP через QUIC или HTTP/2." : "Проверка UDP-хендшейка Cloudflare.", 14, MUTED, false), 6);
        var action = action(session.phase == RadonSession.Phase.SCANNING && !session.testingPresets ? "Идёт поиск…" : "Сканировать эндпоинты",
                true, canScan(), () -> {
                    open(Tab.ENDPOINTS);
                    session.scan(false);
                });
        add(scan, action, 14);
        add(scan, action("Выбрать эндпоинт", false, true, () -> open(Tab.ENDPOINTS)), 8);
        add(content, scan, 15);
        if (session.transport == Transport.AMNEZIA) awgPresets(content);

        var features = card();
        features.addView(linkPage(Symbol.ROUTE, "Маршрутизация", "Раздельные маршруты приложений и Multi-Hop", Tab.ROUTES));
        divider(features);
        features.addView(linkPage(Symbol.SHIELD, "DNS", session.routing.dns().name(), Tab.DNS));
        divider(features);
        features.addView(linkPage(Symbol.STATS, "Статистика", "Трафик и сессии", Tab.STATS));
        divider(features);
        features.addView(linkPage(Symbol.TOOLS, "Дополнительные функции", "Telegram, DNS, выходной IP и Wi-Fi", Tab.EXTRAS));
        divider(features);
        features.addView(linkPage(Symbol.SPARK, "Adaptive Engine 2.0", session.phase == RadonSession.Phase.RECOVERING
                ? "Восстанавливает соединение" : session.adaptiveOptions().enabled() ? "Автовосстановление включено" : "Автовосстановление выключено",
                Tab.ADAPTIVE));
        add(content, features, 15);
    }

    private void extras(LinearLayout content) {
        content.addView(label("Дополнительные функции", 26, WHITE, true));
        var list = card();
        list.addView(linkPage(Symbol.PLANE, "Прокси Telegram", "MTProto · " + telegramProxy.state.title, Tab.TELEGRAM_PROXY));
        divider(list);
        list.addView(linkPage(Symbol.ROUTE, "Проверка выходного IP", "WARP и WARP → прокси", Tab.EXIT_IP));
        divider(list);
        list.addView(linkPage(Symbol.SHIELD, "Сравнение DNS", "Записи A и AAAA для домена", Tab.DNS_COMPARE));
        divider(list);
        list.addView(linkPage(Symbol.LINK, "Раздать WARP по Wi-Fi", "Локальный SOCKS5 с паролем", Tab.WIFI_PROXY));
        add(content, list, 15);
    }

    private void exitTool(LinearLayout content) {
        content.addView(label("Проверка выходного IP", 26, WHITE, true));
        var intro = diagnosticCard();
        boolean available = session.connectedService() != null;
        intro.addView(label(available ? "HTTPS-проверка через каждый активный маршрут"
                : "Подключите WARP, чтобы проверить маршруты", 14, MUTED, false));
        add(intro, action(tools.exitChecking ? "Измеряем…" : "Проверить выходной IP", true,
                available && !tools.exitChecking, tools::checkExit), 10);
        if (!tools.exitMessage.isEmpty()) add(intro, label(tools.exitMessage, 14, MUTED, false), 8);
        add(content, intro, 14);
        if (tools.exits == null) return;
        for (int i = 0; i < tools.exits.length(); i++) {
            var route = tools.exits.optJSONObject(i);
            if (route == null) continue;
            var panel = diagnosticCard();
            String title = route.optString("route").equals("proxy") ? "WARP → прокси" : "WARP";
            panel.addView(label(title, 18, WHITE, true));
            showExitFamily(panel, "IPv4", route.optJSONObject("v4"));
            showExitFamily(panel, "IPv6", route.optJSONObject("v6"));
            add(content, panel, 12);
        }
    }

    private void showExitFamily(LinearLayout panel, String family, org.json.JSONObject value) {
        if (value == null) return;
        String status = value.optString("status");
        if (status.equals("ok")) {
            String country = value.optString("country");
            add(panel, label(family + " · " + value.optString("ip"), 16, GREEN, true), 10);
            add(panel, label(CountryIndex.flag(country) + " " + CountryIndex.countryName(country)
                    + " · HTTPS " + value.optLong("ms") + " мс", 13, MUTED, false), 4);
        } else {
            add(panel, label(family + " · " + switch (status) {
                case "disabled" -> "Multi-Hop выключен";
                case "unavailable" -> "Туннель без IPv6";
                case "timeout" -> "Тайм-аут HTTPS";
                case "family" -> "Семейство выходного IP не подтвердилось";
                default -> "HTTPS-проверка не прошла";
            }, 14, MUTED, false), 9);
        }
    }

    private void dnsCompareTool(LinearLayout content) {
        content.addView(label("Сравнение DNS", 26, WHITE, true));
        var query = diagnosticCard();
        query.addView(label("Выбранный DNS · " + session.routing.dns().name(), 15, WHITE, true));
        add(query, label("Эталон · Cloudflare 1.1.1.1", 13, MUTED, false), 5);
        var field = telegramField(query, "Домен", domainInput, InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setHint("example.com");
        field.setEnabled(!tools.dnsChecking);
        field.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence value, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence value, int start, int before, int count) {
                domainInput = value.toString();
            }
            @Override public void afterTextChanged(Editable value) { }
        });
        add(query, action(tools.dnsChecking ? "Проверяем…" : "Сравнить DNS", true,
                !tools.dnsChecking, () -> {
                    ((android.view.inputmethod.InputMethodManager) getSystemService(INPUT_METHOD_SERVICE))
                            .hideSoftInputFromWindow(field.getWindowToken(), 0);
                    tools.checkDomain(field.getText().toString());
                }), 10);
        if (!tools.dnsMessage.isEmpty()) add(query, label(tools.dnsMessage, 14, MUTED, false), 8);
        add(content, query, 14);
        if (tools.dnsResults == null) return;
        add(content, label(tools.domain, 17, WHITE, true), 12);
        showDnsComparison(content, tools.dnsTitle, tools.dnsResults.optJSONObject("selected"));
        showDnsComparison(content, "Cloudflare · эталон", tools.dnsResults.optJSONObject("reference"));
    }

    private void showDnsComparison(LinearLayout content, String title, org.json.JSONObject answers) {
        if (answers == null) return;
        var panel = diagnosticCard();
        panel.addView(label(title, 17, WHITE, true));
        for (String family : new String[]{"A", "AAAA"}) {
            var value = answers.optJSONObject(family);
            if (value == null) continue;
            var entries = value.optJSONArray("records");
            String status = switch (value.optString("status")) {
                case "RCodeSuccess" -> entries == null || entries.length() == 0 ? "Нет записей" : "Получен ответ";
                case "RCodeNameError" -> "Домен не существует · NXDOMAIN";
                case "RCodeServerFailure" -> "Ошибка резолвера · SERVFAIL";
                case "RCodeRefused" -> "Резолвер отказал · REFUSED";
                case "timeout" -> "Тайм-аут";
                case "resolver" -> "Не найден IP резолвера";
                default -> "Нет ответа";
            };
            add(panel, label(family + " · " + status + " · " + value.optLong("ms") + " мс", 14, MUTED, false), 9);
            if (entries != null) {
                for (int i = 0; i < entries.length(); i++) {
                    var record = label(entries.optString(i), 14, WHITE, false);
                    record.setTextIsSelectable(true);
                    add(panel, record, 4);
                }
            }
        }
        add(content, panel, 12);
    }

    private void wifiProxyTool(LinearLayout content) {
        content.addView(label("Раздать WARP по Wi-Fi", 26, WHITE, true));
        var panel = diagnosticCard();
        boolean vpnReady = session.connectedService() != null;
        boolean running = tools.lanState == ConnectionTools.LanState.READY;
        panel.addView(label(switch (tools.lanState) {
            case OFF -> vpnReady ? "SOCKS5 выключен" : "Сначала подключите WARP";
            case STARTING -> "Запускаем SOCKS5…";
            case READY -> "SOCKS5 включён";
            case STOPPING -> "Останавливаем SOCKS5…";
        }, 17, running ? GREEN : WHITE, true));
        add(panel, label("TCP через WARP для устройств в этой сети Wi-Fi. Укажите прокси в приложении на другом устройстве.",
                14, MUTED, false), 7);
        if (!tools.lanMessage.isEmpty()) add(panel, label(tools.lanMessage, 14, MUTED, false), 8);
        add(panel, action(switch (tools.lanState) {
            case OFF -> "Запустить SOCKS5";
            case STARTING -> "Отменить запуск";
            case READY -> "Остановить SOCKS5";
            case STOPPING -> "Останавливаем…";
        }, !running, vpnReady && tools.lanState != ConnectionTools.LanState.STOPPING, tools::toggleSharing), 12);
        add(content, panel, 14);
        var details = tools.lanSettings;
        if (details == null) return;
        var settings = diagnosticCard();
        settings.addView(label("Адрес и пароль", 17, WHITE, true));
        var credentials = label(details.address() + ":" + details.port()
                + "\nПользователь · radon\nПароль · " + details.password(), 15, WHITE, false);
        credentials.setTextIsSelectable(true);
        add(settings, credentials, 8);
        add(settings, action("Скопировать ссылку SOCKS5", false, true,
                () -> copyText("SOCKS5 Radon", details.uri(), "Ссылка скопирована")), 10);
        add(settings, action("Показать QR-код", false, true, () -> showWifiQr(details)), 6);
        add(content, settings, 12);
    }

    private void showWifiQr(ConnectionTools.LanSettings settings) {
        if (tools.lanSettings != settings) return;
        try {
            var matrix = new com.google.zxing.qrcode.QRCodeWriter().encode(settings.uri(),
                    com.google.zxing.BarcodeFormat.QR_CODE, 260, 260);
            int width = matrix.getWidth(), height = matrix.getHeight();
            int[] pixels = new int[width * height];
            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) pixels[y * width + x] = matrix.get(x, y) ? Color.BLACK : Color.WHITE;
            }
            var image = new ImageView(this);
            image.setImageBitmap(android.graphics.Bitmap.createBitmap(pixels, width, height,
                    android.graphics.Bitmap.Config.ARGB_8888));
            image.setContentDescription("QR-код для настройки SOCKS5");
            var wrapper = row();
            wrapper.setGravity(Gravity.CENTER);
            wrapper.setPadding(0, dp(12), 0, dp(12));
            wrapper.addView(image, new LinearLayout.LayoutParams(dp(220), dp(220)));
            var dialog = new AlertDialog.Builder(this).setTitle("QR-код SOCKS5")
                    .setView(wrapper).setPositiveButton("Закрыть", null).create();
            wifiQrDialog = dialog;
            dialog.setOnDismissListener(ignored -> wifiQrDialog = null);
            dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
            dialog.show();
        } catch (com.google.zxing.WriterException error) {
            toast("Не удалось создать QR-код");
        }
    }

    private void adaptiveEngine(LinearLayout content) {
        content.addView(label("Adaptive Engine 2.0", 26, WHITE, true));
        var options = session.adaptiveOptions();
        var rules = diagnosticCard();
        engineSwitch(rules, "Автовосстановление", "Проверяет WARP при смене сети и после обрывов.",
                options.enabled(), canScan(),
                enabled -> session.setAdaptiveOptions(new AdaptiveEngine.Options(enabled, options.switchPreset(), options.switchTransport())));
        divider(rules);
        engineSwitch(rules, "Менять пресет AWG", "При сбое может попробовать другой пресет AmneziaWG.",
                options.switchPreset(), canScan() && options.enabled(),
                enabled -> session.setAdaptiveOptions(new AdaptiveEngine.Options(options.enabled(), enabled, options.switchTransport())));
        divider(rules);
        engineSwitch(rules, "Менять транспорт", "Разрешает переключение между транспортами с сохранёнными профилями.",
                options.switchTransport(), canScan() && options.enabled(),
                enabled -> session.setAdaptiveOptions(new AdaptiveEngine.Options(options.enabled(), options.switchPreset(), enabled)));
        add(rules, label("Рейтинг учитывает HTTPS, потери, задержку, джиттер и обрывы за последние 7 дней. MTU уточняется при следующем подключении с Adaptive MTU.", 13, MUTED, false), 10);
        add(content, rules, 15);
        if (!canScan()) add(content, label("Отключите VPN, чтобы изменить правила восстановления.", 13, MUTED, false), 8);
        var status = diagnosticCard();
        status.addView(label("Состояние", 17, WHITE, true));
        add(status, label(session.phaseLabel(), 15, WHITE, false), 8);
        if (!session.message.isEmpty()) add(status, label(session.message, 14, MUTED, false), 5);
        add(status, action("Открыть диагностику", false, true, () -> open(Tab.DIAGNOSTICS)), 12);
        add(content, status, 12);
    }

    private void engineSwitch(LinearLayout group, String title, String description, boolean checked,
                              boolean enabled, java.util.function.Consumer<Boolean> listener) {
        var toggle = new Switch(this);
        toggle.setText(title);
        toggle.setTextColor(WHITE);
        toggle.setChecked(checked);
        toggle.setEnabled(enabled);
        toggle.setOnCheckedChangeListener((button, value) -> listener.accept(value));
        add(group, toggle, 8);
        var explanation = label(description, 13, MUTED, false);
        explanation.setPadding(0, 0, 0, dp(6));
        add(group, explanation, 4);
    }

    private void telegramProxy(LinearLayout content) {
        content.addView(label("Прокси Telegram", 26, WHITE, true));
        var settings = telegramProxy.settings();
        var state = telegramProxy.state;
        boolean running = state == TelegramProxy.State.RUNNING;
        boolean off = state == TelegramProxy.State.OFF;

        var service = diagnosticCard();
        var status = row();
        var badge = new Glyph(Symbol.PLANE, running ? GREEN : MUTED, 22);
        badge.setBackground(box(running ? 0xff2c4536 : 0xff32383b, 13, Color.TRANSPARENT));
        status.addView(badge, dp(39), dp(39));
        var details = column();
        details.addView(label(state.title, 18, running ? GREEN : WHITE, true));
        add(details, label(TelegramProxy.LOOPBACK + ":" + settings.port(), 14, MUTED, false), 2);
        var placement = new LinearLayout.LayoutParams(0, WRAP, 1);
        placement.leftMargin = dp(11);
        status.addView(details, placement);
        service.addView(status);
        if (!telegramProxy.route.isEmpty()) {
            add(service, label(telegramProxy.route, 13, MUTED, false), 10);
        }
        if (!telegramProxy.failure.isEmpty()) {
            add(service, label(telegramProxy.failure, 14, 0xfff6aba2, false), 10);
        }
        add(service, action(switch (state) {
            case OFF -> "Запустить прокси";
            case RUNNING -> "Остановить прокси";
            default -> state.title;
        }, !running, off || running, () -> {
            if (running) TelegramProxyService.stop(this, telegramProxy);
            else TelegramProxyService.start(this, telegramProxy);
        }), 13);
        add(content, service, 15);

        var actions = diagnosticCard();
        actions.addView(label("Подключение в Telegram", 17, WHITE, true));
        add(actions, action("Добавить в Telegram", true, running, () -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, settings.link(true)));
            } catch (android.content.ActivityNotFoundException unavailable) {
                toast("Telegram не найден. Ссылку можно скопировать.");
            }
        }), 12);
        add(actions, action("Скопировать ссылку", false, true, () ->
                copyText("Прокси Telegram", settings.link(false).toString(), "Ссылка скопирована")), 8);
        add(content, actions, 12);

        var direct = diagnosticCard();
        direct.addView(label("Прямые адреса Telegram", 17, WHITE, true));
        add(direct, label("DC2  ·  " + (settings.dc2().isEmpty() ? "Автомаршрут" : settings.dc2()), 14, MUTED, false), 9);
        add(direct, label("DC4  ·  " + (settings.dc4().isEmpty() ? "Автомаршрут" : settings.dc4()), 14, MUTED, false), 5);
        String cdn = settings.cdn() ? "WSS с TLS" : "выключен";
        add(direct, label("Cloudflare CDN · " + cdn, 14, MUTED, false), 5);
        add(direct, action("Настройки прокси", false, off, this::editTelegramProxy), 12);
        add(content, direct, 12);
    }

    private void editTelegramProxy() {
        if (telegramProxy.state != TelegramProxy.State.OFF) return;
        var settings = telegramProxy.settings();
        var fields = column();
        fields.setPadding(dp(22), dp(10), dp(22), dp(10));
        var port = telegramField(fields, "Локальный порт", Integer.toString(settings.port()), InputType.TYPE_CLASS_NUMBER);
        int ipInput = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        var dc2 = telegramField(fields, "IPv4 для WSS · DC2", settings.dc2(), ipInput);
        var dc4 = telegramField(fields, "IPv4 для WSS · DC4", settings.dc4(), ipInput);
        add(fields, label("Пустой адрес пропускает прямой WSS для этого центра данных.", 13, MUTED, false), 5);
        var cdn = new Switch(this);
        cdn.setText("Cloudflare CDN");
        cdn.setChecked(settings.cdn());
        add(fields, cdn, 11);
        var tls = new Switch(this);
        tls.setText("TLS для Cloudflare CDN");
        tls.setChecked(settings.cdnTls());
        add(fields, tls, 4);
        add(fields, label("Для CDN нужен собственный домен и защищённое соединение WSS.",
                13, MUTED, false), 4);
        var media = new Switch(this);
        media.setText("Сначала CDN для медиа");
        media.setChecked(settings.cdnMediaFirst());
        add(fields, media, 4);
        var domain = telegramField(fields, "Свой домен CDN", settings.cdnDomain(), ipInput);
        domain.setHint("Домен вашего сервера");
        Runnable syncCdn = () -> {
            tls.setEnabled(false);
            media.setEnabled(cdn.isChecked());
            domain.setEnabled(cdn.isChecked());
        };
        cdn.setOnCheckedChangeListener((button, checked) -> syncCdn.run());
        syncCdn.run();
        var form = new ScrollView(this);
        form.addView(fields, new ScrollView.LayoutParams(MATCH, WRAP));
        var dialog = new AlertDialog.Builder(this).setTitle("Настройки прокси Telegram")
                .setView(form).setNegativeButton("Отмена", null)
                .setNeutralButton("По умолчанию", null).setPositiveButton("Сохранить", null).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(view -> {
            port.setText(String.format(Locale.ROOT, "%d", TelegramProxy.DEFAULT_PORT));
            dc2.setText(TelegramProxy.DEFAULT_DC);
            dc4.setText(TelegramProxy.DEFAULT_DC);
            cdn.setChecked(false);
            tls.setChecked(true);
            media.setChecked(false);
            domain.setText("");
            domain.setError(null);
            port.setError(null);
            dc2.setError(null);
            dc4.setError(null);
        });
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            int value;
            try {
                value = Integer.parseInt(port.getText().toString().trim());
            } catch (NumberFormatException invalid) {
                value = -1;
            }
            if (value < 1024 || value > 65535) {
                port.setError("Допустимый порт от 1024 до 65535");
                return;
            }
            String ip2 = dc2.getText().toString().trim(), ip4 = dc4.getText().toString().trim();
            if (!ip2.isEmpty() && !TelegramProxy.validDC(ip2)) {
                dc2.setError("Введите публичный IPv4-адрес");
                return;
            }
            if (!ip4.isEmpty() && !TelegramProxy.validDC(ip4)) {
                dc4.setError("Введите публичный IPv4-адрес");
                return;
            }
            String base = domain.getText().toString().trim().toLowerCase(Locale.ROOT);
            if (base.endsWith(".")) base = base.substring(0, base.length() - 1);
            if ((cdn.isChecked() && base.isEmpty()) || !TelegramProxy.validCdnDomain(base)) {
                domain.setError("Введите домен без https:// и пути");
                return;
            }
            if (telegramProxy.state != TelegramProxy.State.OFF) return;
            telegramProxy.save(value, ip2, ip4, cdn.isChecked(), tls.isChecked(), media.isChecked(), base);
            dialog.dismiss();
        });
    }

    private EditText telegramField(LinearLayout fields, String name, String value, int inputType) {
        add(fields, label(name, 13, MUTED, false), 5);
        var edit = new EditText(this);
        edit.setSingleLine();
        edit.setInputType(inputType);
        edit.setText(value);
        edit.setContentDescription(name);
        add(fields, edit, 2);
        return edit;
    }

    private static String metricMillis(double value) {
        return Double.isNaN(value) ? "—" : millis(value);
    }

    private void quickSettings(LinearLayout content) {
        var quick = card();
        quick.setPadding(dp(14), dp(14), dp(14), dp(9));
        var heading = row();
        heading.addView(label("Быстрые настройки", 17, WHITE, true), new LinearLayout.LayoutParams(0, WRAP, 1));
        var options = label("Обфускация", 12, GREEN, true);
        options.setGravity(Gravity.CENTER);
        options.setMinHeight(dp(44));
        options.setPadding(dp(5), 0, dp(5), 0);
        options.setBackground(touchFill(Color.TRANSPARENT, 12, Color.TRANSPARENT));
        click(options, () -> open(Tab.TRANSPORTS, options));
        heading.addView(options);
        quick.addView(heading);
        var tiles = row();
        for (var protocol : Transport.values()) {
            boolean selected = session.transport == protocol;
            var tile = column();
            tile.setGravity(Gravity.CENTER);
            tile.setPadding(dp(2), dp(10), dp(2), dp(10));
            var icons = row();
            var icon = new Glyph(transportIcon(protocol), selected ? GREEN : WHITE, 23);
            icons.addView(icon, dp(28), dp(24));
            if (selected) icons.addView(new Glyph(Symbol.CHECK, GREEN, 14), dp(18), dp(18));
            tile.addView(icons);
            var name = label(protocol.label, 12, WHITE, true);
            name.setGravity(Gravity.CENTER);
            add(tile, name, 6);
            tile.setBackground(touchFill(selected ? 0xff304237 : 0xff262a2b, 14, selected ? GREEN : BORDER));
            tile.setSelected(selected);
            tile.setContentDescription(protocol.label);
            click(tile, () -> session.choose(protocol));
            tile.setEnabled(canScan());
            var place = new LinearLayout.LayoutParams(0, WRAP, 1);
            if (tiles.getChildCount() > 0) place.leftMargin = dp(6);
            tiles.addView(tile, place);
            if (selected && transportChanged) animateSelection(tile);
        }
        add(quick, tiles, 4);
        var adaptive = row();
        adaptive.setPadding(dp(3), 0, dp(5), 0);
        adaptive.addView(new Glyph(Symbol.GAUGE, MUTED, 19), dp(26), dp(22));
        var mtuText = column();
        mtuText.addView(label("Adaptive MTU", 14, WHITE, false));
        if (session.adaptiveMtu) {
            String detail = session.phase == RadonSession.Phase.CONNECTED
                    ? session.effectiveMtu + " Б · TCP MSS"
                    : session.transport == Transport.MASQUE ? "1280 Б · TCP MSS" : "Расчёт при подключении · TCP MSS";
            mtuText.addView(label(detail, 12, MUTED, false));
        }
        adaptive.addView(mtuText, new LinearLayout.LayoutParams(0, WRAP, 1));
        var toggle = new Switch(this);
        toggle.setChecked(session.adaptiveMtu);
        toggle.setEnabled(canScan());
        toggle.setOnCheckedChangeListener((button, enabled) -> session.setAdaptiveMtu(enabled));
        toggle.setContentDescription("Adaptive MTU");
        adaptive.addView(toggle, dp(44), dp(44));
        add(quick, adaptive, 7);
        add(content, quick, 15);
    }

    private static Symbol transportIcon(Transport transport) {
        return switch (transport) {
            case WIREGUARD -> Symbol.LINK;
            case AMNEZIA -> Symbol.SHIELD;
            case MASQUE -> Symbol.SCAN;
        };
    }

    private void transports(LinearLayout content) {
        content.addView(label("Обфускация", 26, WHITE, true));
        add(content, label("Транспорт для поиска эндпоинтов и подключения WARP", 14, MUTED, false), 6);
        if (!canScan()) {
            String hint = session.phase == RadonSession.Phase.CONNECTED
                    ? "Отключите VPN для смены транспорта" : "Дождитесь завершения текущей операции";
            add(content, label(hint, 14, MUTED, false), 10);
        }
        var list = card();
        for (var protocol : Transport.values()) {
            if (list.getChildCount() > 0) divider(list);
            boolean selected = protocol == session.transport;
            var entry = item(transportIcon(protocol), protocol.label,
                    selected ? "Выбран  •  " + protocol.detail : protocol.detail,
                    () -> session.choose(protocol));
            entry.setSelected(selected);
            entry.setEnabled(canScan());
            if (selected) markSelection(entry);
            list.addView(entry);
            if (selected && transportChanged) animateSelection(entry);
        }
        add(content, list, 16);
    }

    private void endpoints(LinearLayout content) {
        content.addView(label("Эндпоинты", 26, WHITE, true));
        add(content, label("Cloudflare WARP  •  " + session.transport.label, 14, MUTED, false), 5);
        add(content, action(session.phase == RadonSession.Phase.SCANNING && !session.testingPresets ? "Идёт поиск…" : "Сканировать",
                true, canScan(), () -> session.scan(false)), 15);
        add(content, action("Расширенный поиск", false, canScan(), () -> session.scan(false, true)), 8);
        if (session.transport != Transport.MASQUE) defaultEndpoints(content, canScan());
        boolean locked = session.phase == RadonSession.Phase.CONNECTED;
        if (session.busy() || locked || session.endpoints.isEmpty() && session.message.isEmpty()) {
            String info = session.busy() ? status() : locked ? "Отключите VPN, чтобы выбрать другой адрес"
                    : session.transport == Transport.MASQUE ? "Здесь появятся адреса, пропускающие трафик CONNECT-IP"
                    : "Здесь появятся адреса с подтверждённым UDP-хендшейком";
            add(content, label(info, 14, MUTED, false), 13);
        }
        showMessage(content);
        if (session.scanMillis > 0) {
            add(content, label(String.format(Locale.forLanguageTag("ru"), "Найдено %d  •  %.1f с",
                    session.endpoints.size(), session.scanMillis / 1000d), 14, MUTED, false), 12);
        }
        var list = card();
        for (int i = 0; i < session.endpoints.size(); i++) {
            var endpoint = session.endpoints.get(i);
            if (i > 0) divider(list);
            boolean selected = endpoint.equals(session.selected);
            var entry = item(Symbol.LINK, endpoint.display(),
                    (selected ? "Выбран  •  " : "") + millis(endpoint.rtt())
                            + (endpoint.transportLabel().isEmpty() ? "" : "  •  " + endpoint.transportLabel()),
                    () -> session.select(endpoint));
            entry.setSelected(selected);
            entry.setEnabled(canScan());
            if (selected) markSelection(entry);
            list.addView(entry);
        }
        if (list.getChildCount() != 0) {
            if (session.transport == Transport.AMNEZIA && session.endpointScanPreset != null
                    && session.endpointScanPreset != session.awgPreset) {
                add(content, label("Задержки измерены с пресетом «" + session.endpointScanPreset.title + "»",
                        13, MUTED, false), 8);
            }
            add(content, list, 16);
        }
    }

    private void defaultEndpoints(LinearLayout content, boolean enabled) {
        add(content, label("Стандартные адреса", 17, WHITE, true), 16);
        add(content, label("Engage Cloudflare · основной и резервные UDP-порты", 13, MUTED, false), 5);
        var list = card();
        for (int i = 0; i < WarpEndpoints.DEFAULTS.size(); i++) {
            var endpoint = WarpEndpoints.DEFAULTS.get(i);
            if (i > 0) divider(list);
            boolean selected = endpoint.equals(session.selected);
            var entry = item(Symbol.LINK, endpoint.display(),
                    (selected ? "Выбран  •  " : "") + WarpEndpoints.detail(endpoint),
                    () -> session.select(endpoint));
            entry.setSelected(selected);
            entry.setEnabled(enabled);
            if (selected) markSelection(entry);
            list.addView(entry);
        }
        add(content, list, 10);
    }

    private void awgPresets(LinearLayout content) {
        var group = card();
        group.setPadding(dp(17), dp(15), dp(17), dp(15));
        group.addView(label("Пресеты AmneziaWG", 19, WHITE, true));
        add(group, action(session.testingPresets ? "Сравниваем пресеты…" : "Сравнить пресеты",
                false, canScan(), session::testPresets), 12);
        var list = column();
        AwgPreset best = null;
        if (!session.presetResults.isEmpty() && session.presetResults.get(0).success() > 0) {
            best = session.presetResults.get(0).preset();
        }
        for (var preset : AwgPreset.values()) {
            if (list.getChildCount() > 0) divider(list);
            boolean selected = preset == session.awgPreset;
            String detail = (selected ? "Выбран · " : "") + preset.detail;
            for (var result : session.presetResults) {
                if (result.preset() != preset) continue;
                detail += "\n" + result.success() + "/" + result.attempts() + " хендшейков";
                if (result.success() > 0) detail += " · " + millis(result.medianMs());
                break;
            }
            var entry = item(Symbol.SHIELD, preset.title + (preset == best ? " · Лучший в тесте" : ""),
                    detail, () -> session.choosePreset(preset));
            entry.setSelected(selected);
            entry.setEnabled(canScan());
            if (selected) markSelection(entry);
            list.addView(entry);
        }
        add(group, list, 8);
        add(content, group, 15);
    }

    private boolean showConnectionProgress() {
        return session.connectRequested
                && session.phase != RadonSession.Phase.IDLE && session.phase != RadonSession.Phase.DISCONNECTING;
    }

    private final class ProgressPanel {
        private final LinearLayout card = card();
        private final TextView title = label("", 15, WHITE, true);
        private final ConnectionTrack track = new ConnectionTrack();
        private final Glyph arrow = new Glyph(Symbol.CHEVRON, MUTED, 15);
        private final StageBadge warp = new StageBadge(Symbol.SHIELD, "WARP");
        private final StageBadge proxy = new StageBadge(Symbol.ROUTE, "Прокси");

        ProgressPanel() {
            card.setPadding(dp(16), dp(14), dp(16), dp(14));
            card.addView(title);
            var trackSize = new LinearLayout.LayoutParams(MATCH, dp(8));
            trackSize.topMargin = dp(12);
            card.addView(track, trackSize);
            var stages = row();
            stages.addView(warp.row, new LinearLayout.LayoutParams(0, WRAP, 1));
            stages.addView(arrow, dp(23), dp(26));
            stages.addView(proxy.row, new LinearLayout.LayoutParams(0, WRAP, 1));
            add(card, stages, 12);
        }

        void bind() {
            boolean visible = showConnectionProgress();
            card.setVisibility(visible ? View.VISIBLE : View.GONE);
            if (!visible) {
                track.reset();
                return;
            }
            boolean connected = session.phase == RadonSession.Phase.CONNECTED;
            boolean multiHop = session.routing.multiHop();
            boolean warpReady = connected || session.connectionStage > 0;
            boolean proxyReady = session.connectionStage >= 2;
            text(title, multiHop ? "Multi-Hop" : "Подключение");
            float value = connected && (session.proxyHealth.isEmpty() || !multiHop) ? 1f
                    : warpReady ? (proxyReady || !multiHop ? .9f : .65f)
                    : switch (session.phase) {
                        case REGISTERING -> .12f;
                        case SCANNING -> .28f;
                        default -> .45f;
                    };
            track.animateTo(value, !connected);
            warp.bind(warpReady ? "Готово" : session.phaseLabel(), warpReady, true);
            arrow.setVisibility(multiHop ? View.VISIBLE : View.GONE);
            proxy.row.setVisibility(multiHop ? View.VISIBLE : View.GONE);
            if (multiHop) {
                arrow.setInk(warpReady ? GREEN : MUTED);
                proxy.bind(proxyReady ? "Готово" : !session.proxyHealth.isEmpty() ? "Недоступен"
                        : warpReady ? "Проверяется" : "Ожидает", proxyReady, warpReady);
            }
        }
    }

    private final class StageBadge {
        private final LinearLayout row = row();
        private final Symbol symbol;
        private final Glyph icon;
        private final TextView status = label("", 12, MUTED, false);
        private final GradientDrawable plate = box(0xff303535, 11, Color.TRANSPARENT);

        StageBadge(Symbol symbol, String title) {
            this.symbol = symbol;
            icon = new Glyph(symbol, MUTED, 16);
            icon.setBackground(plate);
            row.addView(icon, dp(30), dp(30));
            var words = column();
            words.addView(label(title, 14, WHITE, true));
            add(words, status, 2);
            var size = new LinearLayout.LayoutParams(0, WRAP, 1);
            size.leftMargin = dp(8);
            row.addView(words, size);
        }

        void bind(String name, boolean done, boolean active) {
            icon.setSymbol(done ? Symbol.CHECK : symbol);
            boolean highlighted = done || active;
            icon.setInk(highlighted ? GREEN : MUTED);
            if (icon.isSelected() != highlighted) {
                icon.setSelected(highlighted);
                plate.setColor(highlighted ? 0xff2c4536 : 0xff303535);
                status.setTextColor(highlighted ? GREEN : MUTED);
            }
            text(status, name);
        }
    }

    private void routes(LinearLayout content) {
        content.addView(label("Маршрутизация", 26, WHITE, true));
        var chain = card();
        chain.setPadding(dp(16), dp(15), dp(16), dp(15));
        var toggle = new Switch(this);
        toggle.setText(R.string.multi_hop);
        toggle.setTextColor(WHITE);
        toggle.setChecked(session.routing.multiHop());
        var activeProxy = session.routing.proxies.active();
        toggle.setEnabled(canScan() && activeProxy != null && Build.VERSION.SDK_INT >= 29);
        toggle.setOnCheckedChangeListener((button, enabled) -> {
            session.routing.setMultiHop(enabled);
            session.diagnostics.record("Multi-Hop", enabled ? "Включён" : "Выключен", false);
            render();
        });
        chain.addView(toggle, new LinearLayout.LayoutParams(MATCH, WRAP));
        String detail = Build.VERSION.SDK_INT < 29 ? "Мультихоп доступен на Android 10 и новее"
                : activeProxy == null ? "Добавьте ссылку ss:// или vless:// с TLS"
                : "Выбран прокси · " + activeProxy.title();
        add(chain, label(detail, 14, MUTED, false), 6);
        add(chain, action("Список прокси", false, Build.VERSION.SDK_INT >= 29,
                () -> open(Tab.PROXIES)), 12);
        add(content, chain, 14);
        add(content, label("Приложения", 19, WHITE, true), 20);
        add(content, label(canScan() ? "По умолчанию приложения используют WARP."
                : "Отключите VPN, чтобы изменить маршруты.", 14, MUTED, false), 6);
        var search = new EditText(this);
        search.setSingleLine();
        search.setTextColor(WHITE);
        search.setHintTextColor(MUTED);
        search.setHint(R.string.app_search);
        search.setText(appSearch);
        search.setPadding(dp(16), dp(12), dp(16), dp(12));
        search.setBackground(box(PANEL, 15, BORDER));
        add(content, search, 12);
        content.setFocusableInTouchMode(true);
        content.requestFocus();

        var list = card();
        var rows = new java.util.ArrayList<AppRow>();
        var empty = label("Загружаем приложения…", 14, MUTED, false);
        add(content, list, 10);
        add(content, empty, 10);
        int request = ++appRequest;
        Runnable display = () -> appendApps(request, rows, list, empty);
        if (cachedApps == null || SystemClock.elapsedRealtime() - appsLoaded > 120_000) {
            var context = getApplicationContext();
            new Thread(() -> {
                var apps = RoutingSettings.apps(context);
                runOnUiThread(() -> {
                    if (request != appRequest || isDestroyed()) return;
                    cachedApps = apps;
                    appsLoaded = SystemClock.elapsedRealtime();
                    display.run();
                });
            }, "Radon-apps").start();
        } else list.post(display);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence text, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence text, int start, int before, int count) {
                appSearch = text.toString();
                filterApps(rows, list, empty);
            }
            @Override public void afterTextChanged(Editable text) { }
        });
    }

    private void filterApps(java.util.List<AppRow> rows, View list, View empty) {
        String query = appSearch.trim().toLowerCase(Locale.ROOT);
        boolean found = false;
        for (var row : rows) {
            boolean show = row.query().contains(query);
            row.view().setVisibility(show ? View.VISIBLE : View.GONE);
            row.divider().setVisibility(show && found ? View.VISIBLE : View.GONE);
            found |= show;
        }
        list.setVisibility(found ? View.VISIBLE : View.GONE);
        empty.setVisibility(found ? View.GONE : View.VISIBLE);
    }

    private java.util.List<RoutingSettings.App> cachedApps;
    private long appsLoaded;
    private int appRequest;

    private String routeLabel(RoutingSettings.App app) {
        var route = session.routing.route(app.packageName());
        return route == RoutingSettings.Route.PROXY && !session.routing.multiHop()
                ? "WARP · прокси выключен" : route.label;
    }

    private void appendApps(int request, java.util.List<AppRow> rows, LinearLayout list, TextView empty) {
        if (request != appRequest || !list.isAttachedToWindow()) return;
        int end = Math.min(rows.size() + 8, cachedApps.size());
        for (int i = rows.size(); i < end; i++) {
            var app = cachedApps.get(i);
            var separator = new View(this);
            separator.setBackgroundColor(BORDER);
            list.addView(separator, MATCH, dp(1));
            var icon = new ImageView(this);
            icon.setImageDrawable(app.icon());
            icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            var subtitle = label(routeLabel(app), 13, MUTED, false);
            var entry = item(icon, label(app.name(), 15, WHITE, true), subtitle,
                    canScan() ? () -> chooseAppRoute(app, subtitle) : null);
            list.addView(entry);
            rows.add(new AppRow(entry, separator, (app.name() + " " + app.packageName()).toLowerCase(Locale.ROOT)));
        }
        if (end == cachedApps.size()) empty.setText("Приложения не найдены");
        else list.postOnAnimation(() -> appendApps(request, rows, list, empty));
        filterApps(rows, list, empty);
    }

    private void chooseAppRoute(RoutingSettings.App app, TextView subtitle) {
        var choices = Build.VERSION.SDK_INT >= 29 ? RoutingSettings.Route.values()
                : new RoutingSettings.Route[]{RoutingSettings.Route.WARP, RoutingSettings.Route.BYPASS};
        var labels = new String[choices.length];
        int current = 0;
        for (int i = 0; i < choices.length; i++) {
            labels[i] = choices[i].label;
            if (session.routing.route(app.packageName()) == choices[i]) current = i;
        }
        new AlertDialog.Builder(this).setTitle(app.name())
                .setSingleChoiceItems(labels, current, (dialog, which) -> {
                    if (canScan()) {
                        session.routing.setRoute(app.packageName(), choices[which]);
                        session.diagnostics.record("Маршруты", "Изменено правило приложения · " + choices[which].label, false);
                    }
                    subtitle.setText(routeLabel(app));
                    dialog.dismiss();
                }).setNegativeButton("Отмена", null).show();
    }

    private void proxies(LinearLayout content) {
        content.addView(label("Прокси", 26, WHITE, true));
        add(content, label("Проверка только вручную через активный VPN", 14, MUTED, false), 6);
        var buttons = row();
        boolean editable = canScan() && Build.VERSION.SDK_INT >= 29;
        buttons.addView(action(savingProxies ? "Сохраняем…" : "Добавить", true, editable && !savingProxies, () -> editProxy(null)),
                new LinearLayout.LayoutParams(0, WRAP, 1));
        proxyCheckButton = action("Пинг через VPN", false, true, () -> {
            if (session.connectedService() == null) { session.tell("Сначала подключите VPN"); return; }
            session.proxyChecks.test(true);
        });
        var second = new LinearLayout.LayoutParams(0, WRAP, 1);
        second.leftMargin = dp(8);
        buttons.addView(proxyCheckButton, second);
        add(content, buttons, 15);

        var entries = session.routing.proxies.list();
        if (entries.isEmpty()) {
            add(content, label("Добавьте одну или несколько ссылок ss:// или vless:// с TLS.",
                    14, MUTED, false), 14);
        } else {
            if (!editable) add(content, label(Build.VERSION.SDK_INT < 29
                    ? "Multi-Hop доступен на Android 10 и новее."
                    : "Отключите VPN, чтобы выбрать или изменить прокси.", 14, MUTED, false), 12);
            var current = session.routing.proxies.active();
            var list = card();
            for (var profile : entries) {
                if (list.getChildCount() > 0) divider(list);
                boolean selected = current != null && current.id().equals(profile.id());
                addProxyRow(list, profile, selected, editable);
            }
            add(content, list, 15);
        }
        var attribution = label("Геолокация IP · DB-IP.com", 12, MUTED, false);
        attribution.setPadding(dp(4), dp(7), dp(4), dp(7));
        attribution.setOnClickListener(view -> {
            try { startActivity(new Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://db-ip.com/db/download/ip-to-country-lite"))); }
            catch (android.content.ActivityNotFoundException absent) { session.tell("Нет браузера для открытия ссылки"); }
        });
        add(content, attribution, 12);
        updateProxyRows();
    }

    private void addProxyRow(LinearLayout list, ProxyProfiles.Profile profile, boolean selected, boolean editable) {
        var entry = row();
        entry.setPadding(dp(12), dp(10), dp(9), dp(10));
        entry.setMinimumHeight(dp(66));
        if (selected) entry.setBackground(box(0xff294235, 13, Color.TRANSPARENT));
        var choice = row();
        choice.setBackground(touchFill(Color.TRANSPARENT, 12, Color.TRANSPARENT));
        var flag = label("🌐", 21, WHITE, false);
        flag.setGravity(Gravity.CENTER);
        choice.addView(flag, dp(39), dp(37));
        var info = column();
        var title = label("", 15, selected ? GREEN : WHITE, true);
        title.setSingleLine();
        title.setEllipsize(TextUtils.TruncateAt.END);
        info.addView(title);
        var detail = label("", 12, MUTED, false);
        detail.setSingleLine();
        detail.setEllipsize(TextUtils.TruncateAt.END);
        add(info, detail, 4);
        var infoSize = new LinearLayout.LayoutParams(0, WRAP, 1);
        infoSize.leftMargin = dp(5);
        choice.addView(info, infoSize);
        var selectedIcon = new Glyph(Symbol.CHECK, GREEN, 15);
        choice.addView(selectedIcon, dp(23), dp(24));
        selectedIcon.setVisibility(selected ? View.VISIBLE : View.GONE);
        choice.setSelected(selected);
        var ping = label("", 13, MUTED, true);
        ping.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        choice.addView(ping, new LinearLayout.LayoutParams(dp(64), WRAP));
        ping.setPadding(dp(3), 0, dp(4), 0);
        entry.addView(choice, new LinearLayout.LayoutParams(0, WRAP, 1));
        if (editable) {
            click(choice, () -> {
                if (!canScan()) return;
                session.routing.proxies.select(profile.id());
                session.diagnostics.record("Прокси", "Выбран профиль " + profile.protocol(), false);
                session.refreshNotification();
                render();
            });
            var edit = new Glyph(Symbol.EDIT, WHITE, 17);
            edit.setContentDescription("Изменить " + profile.title());
            edit.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
            edit.setBackground(touchFill(Color.TRANSPARENT, 13, Color.TRANSPARENT));
            click(edit, () -> editProxy(profile));
            entry.addView(edit, dp(44), dp(44));
        }
        list.addView(entry);
        proxyRows.put(profile.id(), new ProxyRow(flag, title, selectedIcon, detail, ping));
    }

    private void updateProxyRows() {
        if (tab != Tab.PROXIES || proxyCheckButton == null) return;
        boolean running = session.proxyChecks.running();
        proxyCheckButton.setEnabled(!running && !session.routing.proxies.list().isEmpty());
        proxyCheckButton.setAlpha(proxyCheckButton.isEnabled() ? 1f : .55f);
        var selected = session.routing.proxies.active();
        for (var profile : session.routing.proxies.list()) {
            var row = proxyRows.get(profile.id());
            if (row == null) continue;
            var result = session.proxyChecks.result(profile.id());
            String country = result == null ? "" : result.country();
            row.flag().setText(CountryIndex.flag(country));
            row.flag().setContentDescription(CountryIndex.countryName(country));
            boolean active = selected != null && selected.id().equals(profile.id());
            row.title().setText(profile.title());
            row.check().setVisibility(active ? View.VISIBLE : View.GONE);
            String detail = profile.protocol();
            if (!profile.address().isEmpty()) detail += " · " + profile.address();
            if (result != null && result.vpn()) detail += " · через VPN";
            row.detail().setText(detail);
            if (session.proxyChecks.testing(profile.id())) row.ping().setText("…");
            else if (result == null) row.ping().setText("—");
            else row.ping().setText(result.rtt() >= 0 ? millis(result.rtt()) : "Нет связи");
            row.ping().setTextColor(result != null && result.rtt() >= 0 ? GREEN : MUTED);
        }
    }

    private void editProxy(ProxyProfiles.Profile profile) {
        if (!canScan() || savingProxies) return;
        var input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setHorizontallyScrolling(false);
        input.setMinLines(3);
        input.setMaxLines(7);
        input.setHint(profile == null ? "Одна ссылка прокси на строку" : "ss://, vless:// с TLS");
        if (profile != null) input.setText(profile.uri());
        var wrapper = column();
        wrapper.setPadding(dp(22), 0, dp(22), 0);
        wrapper.addView(input, MATCH, WRAP);
        var dialog = new AlertDialog.Builder(this).setTitle(profile == null ? "Добавить прокси" : "Изменить прокси")
                .setView(wrapper).setNegativeButton("Отмена", null)
                .setPositiveButton("Сохранить", (window, which) -> saveProxies(profile, input.getText().toString()));
        if (profile != null) {
            dialog.setNeutralButton("Удалить", (window, which) -> {
                if (!canScan()) return;
                session.routing.proxies.remove(profile.id());
                session.proxyChecks.invalidate(profile.id());
                session.refreshNotification();
                render();
            });
        }
        var secure = dialog.create();
        secure.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        secure.show();
    }

    private void saveProxies(ProxyProfiles.Profile profile, String input) {
        if (input.length() > 131072) { showProxyError("Пакет ссылок слишком большой"); return; }
        var links = new java.util.ArrayList<String>();
        for (String line : input.split("\\r?\\n")) {
            String uri = line.trim();
            if (uri.isEmpty()) continue;
            if (uri.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 8192) {
                showProxyError("Длина ссылки не должна превышать 8192 байта");
                return;
            }
            links.add(uri);
        }
        if (links.size() > 32 || profile == null && session.routing.proxies.list().size()+links.size() > 128) {
            showProxyError("До 32 ссылок за раз, максимум 128 прокси"); return;
        }
        if (links.isEmpty() || profile != null && links.size() != 1) {
            showProxyError("Введите " + (profile == null ? "хотя бы одну ссылку" : "одну ссылку"));
            return;
        }
        savingProxies = true;
        render();
        new Thread(() -> {
            var verified = new java.util.ArrayList<ProxyProfiles.Validated>();
            for (String uri : links) {
                try {
                    var endpoint = RoutingSettings.validateProxy(getApplicationContext(), uri);
                    verified.add(new ProxyProfiles.Validated(uri, endpoint));
                } catch (Exception error) {
                    String message = "Строка " + (verified.size() + 1) + " · " + error.getMessage();
                    runOnUiThread(() -> {
                        savingProxies = false;
                        if (isDestroyed()) return;
                        if (tab == Tab.PROXIES) render();
                        showProxyError(message);
                    });
                    return;
                }
            }
            runOnUiThread(() -> {
                savingProxies = false;
                if (isDestroyed()) return;
                if (!canScan()) {
                    if (tab == Tab.PROXIES) render();
                    showProxyError("Отключите VPN, чтобы сохранить список прокси");
                    return;
                }
                boolean first = session.routing.proxies.active() == null;
                var saved = session.routing.proxies.save(profile == null ? null : profile.id(), verified);
                for (var item : saved) session.proxyChecks.invalidate(item.id());
                if (first && !saved.isEmpty() && Build.VERSION.SDK_INT >= 29) session.routing.setMultiHop(true);
                session.refreshNotification();
                render();
            });
        }, "radon-validate-proxy").start();
    }

    private void showProxyError(String text) {
        if (isDestroyed() || isFinishing()) return;
        new AlertDialog.Builder(this).setTitle("Проверьте ссылку прокси")
                .setMessage(text == null ? "Ссылку не удалось проверить" : text)
                .setPositiveButton("OK", null).show();
    }

    private void dnsSettings(LinearLayout content) {
        content.addView(label("DNS", 26, WHITE, true));
        if (Build.VERSION.SDK_INT >= 28) {
            var manager = getSystemService(android.net.ConnectivityManager.class);
            var network = manager.getActiveNetwork();
            var properties = network == null ? null : manager.getLinkProperties(network);
            if (properties != null && properties.getPrivateDnsServerName() != null) {
                add(content, label("Android использует частный DNS " + properties.getPrivateDnsServerName(),
                        13, MUTED, false), 8);
            }
        }
        dnsGroup(content, "Стандартные", false);
        dnsGroup(content, "Для доступа к ИИ-сервисам", true);
    }

    private void dnsGroup(LinearLayout content, String title, boolean ai) {
        add(content, label(title, 19, WHITE, true), 16);
        var group = card();
        for (var dns : RoutingSettings.DNS) {
            if (dns.ai() != ai) continue;
            if (group.getChildCount() > 0) divider(group);
            boolean selected = dns.id().equals(session.routing.dns().id());
            String status = dnsChecks.get(dns.id());
            var row = row();
            row.setPadding(dp(12), dp(5), dp(12), dp(5));
            var name = column();
            var heading = row();
            if (selected) heading.addView(new Glyph(Symbol.CHECK, GREEN, 14), dp(21), dp(19));
            heading.addView(label(dns.name(), 15, selected ? GREEN : WHITE, true));
            name.addView(heading);
            var probeStatus = label(status == null ? dns.host() : status, 13,
                    status != null && status.startsWith("Доступен") ? GREEN : MUTED, false);
            probeStatus.setSingleLine();
            probeStatus.setEllipsize(TextUtils.TruncateAt.END);
            add(name, probeStatus, 3);
            name.setPadding(dp(4), dp(10), dp(5), dp(10));
            name.setEnabled(canScan());
            if (canScan()) name.setOnClickListener(view -> {
                session.routing.setDns(dns);
                session.diagnostics.record("DNS", "Выбран " + dns.host(), false);
                render();
            });
            row.addView(name, new LinearLayout.LayoutParams(0, WRAP, 1));
            if (!dns.id().equals("default")) {
                var check = action("Проверить", false, !"Проверяем…".equals(status), () -> checkDns(dns));
                row.addView(check, new LinearLayout.LayoutParams(dp(106), WRAP));
                dnsRows.put(dns.id(), new DnsRow(probeStatus, check, dns.host()));
            }
            group.addView(row);
        }
        add(content, group, 9);
    }

    private void checkDns(RoutingSettings.Dns dns) {
        dnsChecks.put(dns.id(), "Проверяем…");
        session.diagnostics.record("DNS", "Запущена проверка " + dns.host(), false);
        updateDnsRow(dns.id());
        new Thread(() -> {
            RoutingSettings.DnsProbe outcome;
            try { outcome = RoutingSettings.checkDns(getApplicationContext(), dns); }
            catch (Exception unavailable) {
                outcome = new RoutingSettings.DnsProbe("Ошибка проверки", unavailable.getClass().getSimpleName(), false);
            }
            var result = outcome;
            runOnUiThread(() -> {
                String detail = result.detail().isEmpty() ? "" : " · " + result.detail();
                session.diagnostics.record("DNS", dns.host() + " · " + result.status() + detail, !result.available());
                if (isDestroyed()) return;
                dnsChecks.put(dns.id(), result.status());
                updateDnsRow(dns.id());
            });
        }, "radon-test-dns").start();
    }

    private void updateDnsRow(String id) {
        var row = dnsRows.get(id);
        if (row == null) return;
        String status = dnsChecks.getOrDefault(id, row.hostname());
        row.label().setText(status);
        row.label().setTextColor(status.startsWith("Доступен") ? GREEN : MUTED);
        boolean idle = !"Проверяем…".equals(status);
        row.check().setEnabled(idle);
        row.check().setAlpha(idle ? 1f : .55f);
    }

    private void statistics(LinearLayout content) {
        content.addView(label("Статистика", 26, WHITE, true));
        var current = card();
        current.setPadding(dp(16), dp(15), dp(16), dp(15));
        current.addView(label(session.phase == RadonSession.Phase.CONNECTED ? "Текущая сессия"
                : "Последняя сессия", 18, WHITE, true));
        var duration = label("", 13, MUTED, false);
        add(current, duration, 5);
        var graph = new TrafficChart(this);
        add(current, label("Скорость на VPN-интерфейсе", 14, WHITE, true), 17);
        var plot = new LinearLayout.LayoutParams(MATCH, dp(154));
        plot.topMargin = dp(11);
        current.addView(graph, plot);
        var scale = row();
        var scaleStart = label("60 с назад", 11, MUTED, false);
        scale.addView(scaleStart, new LinearLayout.LayoutParams(0, WRAP, 1));
        scale.addView(label("Сейчас", 11, MUTED, false));
        add(current, scale, 5);

        var down = label("", 18, GREEN, true);
        var up = label("", 18, TrafficChart.UPLOAD, true);
        var totals = row();
        statsMetric(totals, Symbol.DOWNLOAD, "Получено", down, GREEN);
        statsMetric(totals, Symbol.UPLOAD, "Отправлено", up, TrafficChart.UPLOAD);
        add(current, totals, 15);
        add(content, current, 15);

        var summary = card();
        summary.setPadding(dp(16), dp(14), dp(16), dp(14));
        summary.addView(label("Всего", 18, WHITE, true));
        var total = label("", 15, WHITE, true);
        var count = label("", 13, MUTED, false);
        add(summary, total, 8);
        add(summary, count, 6);
        add(content, summary, 12);
        stats = new StatsViews(duration, down, up, total, count, graph);
        updateStatistics();
    }

    private void statsMetric(LinearLayout row, Symbol symbol, String title, TextView number, int ink) {
        var cell = column();
        cell.setBackground(box(0xff292d2e, 14, BORDER));
        cell.setPadding(dp(10), dp(10), dp(10), dp(10));
        var heading = row();
        heading.addView(new Glyph(symbol, ink, 14), dp(20), dp(17));
        heading.addView(label(title, 12, ink, false));
        cell.addView(heading);
        add(cell, number, 5);
        var size = new LinearLayout.LayoutParams(0, WRAP, 1);
        if (row.getChildCount() > 0) size.leftMargin = dp(8);
        row.addView(cell, size);
    }

    private void updateStatistics() {
        if (tab != Tab.STATS || stats == null) return;
        boolean connected = session.phase == RadonSession.Phase.CONNECTED && session.connectedSince > 0;
        if (connected) {
            long elapsed = (SystemClock.elapsedRealtime() - session.connectedSince) / 1000;
            stats.duration().setText(String.format(Locale.getDefault(), "%d:%02d:%02d",
                    elapsed / 3600, elapsed / 60 % 60, elapsed % 60));
        } else stats.duration().setText(R.string.vpn_disconnected);
        stats.down().setText(Formatter.formatFileSize(this, session.sessionDownload));
        stats.up().setText(Formatter.formatFileSize(this, session.sessionUpload));
        stats.total().setText(getString(R.string.traffic_total,
                Formatter.formatFileSize(this, session.traffic.getLong("down", 0)),
                Formatter.formatFileSize(this, session.traffic.getLong("up", 0))));
        stats.count().setText(getString(R.string.connection_count, session.traffic.getLong("sessions", 0)));
        stats.graph().update(session.samples);
    }

    private void diagnostics(LinearLayout content, int logY) {
        content.addView(label("Диагностика", 26, WHITE, true));
        add(content, journalCard(logY), 14);
        var actions = row();
        actions.addView(action(session.checkingConnection ? "Проверяем…" : "Проверить сеть", true,
                !session.busy() && !session.checkingConnection, session::checkConnection),
                new LinearLayout.LayoutParams(0, WRAP, 1));
        var copy = new LinearLayout.LayoutParams(0, WRAP, 1);
        copy.leftMargin = dp(8);
        actions.addView(action("Копировать отчёт", false, true, this::copyDiagnostics), copy);
        add(content, actions, 14);
        add(content, label("Сетевая проверка идёт по маршруту Radon. При Multi-Hop статус прокси показан отдельно.",
                13, MUTED, false), 8);
        for (var section : session.diagnostics.snapshot(session, status())) {
            var block = diagnosticCard();
            block.addView(label(section.title(), 17, WHITE, true));
            for (var line : section.lines()) {
                var field = column();
                field.addView(label(line.label(), 12, MUTED, false));
                var value = label(line.value(), 14, WHITE, false);
                if (line.label().equals("Трафик последней сессии")) diagnosticTraffic = value;
                switch (line.label()) {
                    case ConnectionDiagnostics.PING, ConnectionDiagnostics.JITTER, ConnectionDiagnostics.LOSS ->
                            diagnosticQuality.put(line.label(), value);
                    default -> { }
                }
                add(field, value, 3);
                add(block, field, 9);
            }
            add(content, block, 12);
        }
    }

    private View journalCard(int logY) {
        var journal = diagnosticCard();
        journal.addView(label("Журнал подключения", 17, WHITE, true));
        var actions = row();
        copyLog = action("Копировать логи", false, true,
                () -> copyText("Radon · Журнал", session.diagnostics.logText(), "Логи скопированы"));
        actions.addView(copyLog, new LinearLayout.LayoutParams(0, WRAP, 1));
        var gap = new LinearLayout.LayoutParams(0, WRAP, 1);
        gap.leftMargin = dp(8);
        clearLog = action("Очистить", false, true, session.diagnostics::clear);
        actions.addView(clearLog, gap);
        add(journal, actions, 10);

        logScroll = new ScrollView(this);
        logScroll.setNestedScrollingEnabled(true);
        logScroll.setBackground(box(0xff151a19, 13, 0xff353e3a));
        logScroll.setClipToOutline(true);
        logText = label("", 12, 0xffd4e1d9, false);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextIsSelectable(true);
        logText.setPadding(dp(11), dp(10), dp(11), dp(12));
        logText.setHint("Здесь появятся события подключения и результаты проверок.");
        logText.setHintTextColor(MUTED);
        var text = logText;
        logText.setCustomSelectionActionModeCallback(new android.view.ActionMode.Callback() {
            @Override public boolean onCreateActionMode(android.view.ActionMode mode, android.view.Menu menu) {
                selectingLog = true;
                return true;
            }
            @Override public boolean onPrepareActionMode(android.view.ActionMode mode, android.view.Menu menu) { return false; }
            @Override public boolean onActionItemClicked(android.view.ActionMode mode, android.view.MenuItem item) { return false; }
            @Override public void onDestroyActionMode(android.view.ActionMode mode) {
                if (logText != text) return;
                selectingLog = false;
                text.post(() -> {
                    if (logText != text || selectingLog) return;
                    if (pendingDiagnosticRender) render();
                    else updateJournal(false);
                });
            }
        });
        logScroll.addView(logText, new ScrollView.LayoutParams(MATCH, WRAP));
        var viewport = new LinearLayout.LayoutParams(MATCH, dp(245));
        viewport.topMargin = dp(10);
        journal.addView(logScroll, viewport);
        updateJournal(logY < 0);
        if (logY >= 0) {
            positionJournal(logScroll, logY);
        }
        return journal;
    }

    private void updateJournal(boolean followTail) {
        if (logText == null || selectingLog) return;
        boolean enabled = session.diagnostics.hasEvents();
        copyLog.setEnabled(enabled);
        copyLog.setAlpha(enabled ? 1f : .55f);
        clearLog.setEnabled(enabled);
        clearLog.setAlpha(enabled ? 1f : .55f);
        String current = session.diagnostics.logText();
        if (TextUtils.equals(logText.getText(), current)) return;
        var panel = logScroll;
        boolean atEnd = followTail || !panel.canScrollVertically(1);
        int previous = panel.getScrollY();
        logText.setText(current);
        positionJournal(panel, atEnd ? -1 : previous);
    }

    private void positionJournal(ScrollView panel, int position) {
        beforeDraw(panel, () -> {
            if (logScroll == panel && !selectingLog) {
                int last = logText.getHeight() - panel.getHeight();
                panel.scrollTo(0, position < 0 ? Math.max(0, last) : position);
            }
        });
    }

    private LinearLayout diagnosticCard() {
        var block = card();
        block.setPadding(dp(16), dp(14), dp(16), dp(14));
        return block;
    }

    private void copyDiagnostics() {
        var sections = session.diagnostics.snapshot(session, status());
        copyText("Radon · Диагностика", session.diagnostics.report(sections), "Отчёт скопирован");
    }

    private void copyText(String title, String text, String confirmation) {
        var clip = android.content.ClipData.newPlainText(title, text);
        var sensitive = new android.os.PersistableBundle();
        sensitive.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(sensitive);
        getSystemService(android.content.ClipboardManager.class).setPrimaryClip(clip);
        toast(confirmation);
    }

    private void toast(String message) {
        android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_SHORT).show();
    }

    private void pinWidget() {
        var manager = getSystemService(android.appwidget.AppWidgetManager.class);
        if (!manager.isRequestPinAppWidgetSupported() || !manager.requestPinAppWidget(RadonWidget.component(this), null, null)) {
            toast("Добавьте Radon VPN из списка виджетов рабочего стола");
        }
    }

    private void addQuickTile() {
        if (Build.VERSION.SDK_INT >= 33) {
            getSystemService(android.app.StatusBarManager.class).requestAddTileService(RadonTile.component(this),
                    getString(R.string.radon_widget), android.graphics.drawable.Icon.createWithResource(this, R.drawable.ic_vpn_power),
                    getMainExecutor(), result -> {
                        if (result >= android.app.StatusBarManager.TILE_ADD_REQUEST_ERROR_MISMATCHED_PACKAGE) {
                            toast("Добавьте Radon VPN в редакторе плиток Android");
                        }
                    });
        } else {
            toast("Добавьте Radon VPN в редакторе плиток Android");
        }
    }

    private void settings(LinearLayout content) {
        content.addView(label("Настройки", 26, WHITE, true));
        var profile = card();
        profile.setPadding(dp(17), dp(15), dp(17), dp(15));
        profile.addView(label("Профиль WARP", 18, WHITE, true));
        boolean hasProfile = session.transport == Transport.MASQUE ? session.hasMasqueAccount : session.hasAccount;
        add(profile, label(hasProfile ? "Профиль " + session.transport.label + " сохранён"
                : "Radon зарегистрирует профиль при первом сканировании. Также можно импортировать профиль Warpscout.",
                14, MUTED, false), 6);
        var files = row();
        files.addView(action("Импорт JSON", false, canScan(), this::openImport), new LinearLayout.LayoutParams(0, WRAP, 1));
        var exportPlacement = new LinearLayout.LayoutParams(0, WRAP, 1);
        exportPlacement.leftMargin = dp(8);
        files.addView(action("Экспорт", true, !session.busy() && (session.hasAccount || session.hasMasqueAccount),
                this::openExport), exportPlacement);
        add(profile, files, 14);
        if (session.hasAccount || session.hasMasqueAccount) {
            add(profile, label("Экспорт включает приватные ключи WARP. Формат .conf доступен для выбранного эндпоинта WireGuard или AWG.",
                    12, MUTED, false), 8);
        }
        add(content, profile, 14);
        showMessage(content);

        var network = card();
        network.setPadding(dp(17), dp(15), dp(17), dp(15));
        network.addView(label("Туннель", 18, WHITE, true));
        add(network, label(session.transport.label + "  •  MTU 1280", 14, MUTED, false), 6);
        add(network, action("Обфускация", false, true, () -> open(Tab.TRANSPORTS)), 12);
        add(network, action("DNS · " + session.routing.dns().name(), false, true, () -> open(Tab.DNS)), 12);
        add(network, action(VpnNotification.allowed(this) ? "Настройки уведомлений VPN"
                : "Разрешить уведомления VPN", false, true, this::notificationSettings), 12);
        add(content, network, 14);

        var sound = diagnosticCard();
        sound.addView(label("Звуки Radon", 17, WHITE, true));
        engineSwitch(sound, "Звук соединения и ошибки", "Тихие щелчки при подключении и мягкий SOS при сбое. "
                        + "Звуки не играют в беззвучном режиме и режиме «Не беспокоить».",
                session.connectionSoundsEnabled(), true, session::setConnectionSounds);
        add(content, sound, 14);

        var controls = diagnosticCard();
        controls.addView(label("Быстрое подключение", 17, WHITE, true));
        add(controls, action("Добавить виджет", false, true, this::pinWidget), 12);
        add(controls, action("Добавить плитку Android", false, true, this::addQuickTile), 8);
        add(content, controls, 14);

        var updateCard = diagnosticCard();
        updateCard.addView(label("Radon " + updates.version(), 17, WHITE, true));
        engineSwitch(updateCard, "Автопроверка обновлений", "Раз в сутки при открытии приложения через GitHub.",
                updates.automatic(), true, updates::automatic);
        add(updateCard, action("Проверить обновления", false, true, () -> updates.check(true)), 12);
        add(content, updateCard, 14);
    }

    private boolean canScan() {
        return session.phase == RadonSession.Phase.IDLE && !awaitingConsent;
    }

    private void showMessage(LinearLayout content) {
        if (!session.message.isEmpty()) {
            var message = label(session.message, 14, WHITE, false);
            message.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            add(content, message, 12);
        }
    }

    private String status() {
        if (awaitingConsent) return "Разрешение VPN";
        return switch (session.phase) {
            case IDLE -> "Отключено";
            case REGISTERING -> "Регистрация WARP";
            case IMPORTING -> "Импорт профиля";
            case SCANNING -> session.testingPresets ? "Сравнение пресетов AWG" : "Поиск адресов";
            case CONNECTING -> session.routing.multiHop() && session.connectionStage >= 1
                    ? "Подключаем прокси…" : "Подключаем WARP…";
            case CONNECTED -> "Подключено";
            case RECOVERING -> "Восстановление VPN";
            case DISCONNECTING -> "Отключение…";
        };
    }

    private NavigationBar navigation() {
        var bar = new NavigationBar();
        var nav = row();
        nav.setPadding(dp(8), dp(7), dp(8), dp(5));
        navTab(nav, Tab.HOME, "Главная", Symbol.HOME);
        navTab(nav, Tab.ROUTES, "Маршруты", Symbol.SCAN);
        navTab(nav, Tab.DIAGNOSTICS, "Диагностика", Symbol.PULSE);
        navTab(nav, Tab.SETTINGS, "Настройки", Symbol.SETTINGS);
        bar.addView(nav, new FrameLayout.LayoutParams(MATCH, MATCH));
        return bar;
    }

    private void navTab(LinearLayout nav, Tab destination, String title, Symbol symbol) {
        var item = column();
        item.setGravity(Gravity.CENTER);
        item.setBackground(touchFill(Color.TRANSPARENT, 18, Color.TRANSPARENT));
        var icon = new Glyph(symbol, MUTED, 22);
        item.addView(icon, dp(25), dp(24));
        var caption = label(title, 12, MUTED, false);
        add(item, caption, 4, WRAP);
        item.setContentDescription(title);
        click(item, () -> open(destination));
        var placement = new LinearLayout.LayoutParams(0, MATCH, 1);
        placement.setMargins(dp(3), 0, dp(3), 0);
        nav.addView(item, placement);
        navCells.add(new NavCell(destination, item, icon, caption));
    }

    private void updateNavigation() {
        Tab selectedTab = switch (tab) {
            case PROXIES -> Tab.ROUTES;
            case DNS -> Tab.SETTINGS;
            case ENDPOINTS, TRANSPORTS, STATS, EXTRAS, TELEGRAM_PROXY, EXIT_IP, DNS_COMPARE, WIFI_PROXY, ADAPTIVE -> Tab.HOME;
            default -> tab;
        };
        for (int i = 0; i < navCells.size(); i++) {
            var cell = navCells.get(i);
            boolean selected = cell.destination() == selectedTab;
            if (selected) navigationBar.select(i);
            if (cell.view().isSelected() == selected) continue;
            cell.view().setSelected(selected);
            cell.icon().setInk(selected ? GREEN : MUTED);
            cell.caption().setTextColor(selected ? WHITE : MUTED);
        }
    }

    private final class NavigationBar extends FrameLayout {
        private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RadonMotion.Scalar position = new RadonMotion.Scalar(0, this::invalidate);

        NavigationBar() {
            super(MainActivity.this);
            setWillNotDraw(false);
            setBackground(box(0xff1d2423, 24, BORDER));
            fill.setColor(0xff314238);
        }

        void select(int index) {
            if (!isLaidOut()) position.snapTo(index);
            else position.moveTo(index, 320);
        }

        @Override protected void onDraw(Canvas canvas) {
            float value = position.value();
            int previous = (int) value;
            View from = navCells.get(previous).view();
            View to = navCells.get(Math.min(previous + 1, navCells.size() - 1)).view();
            float fraction = value - previous;
            float radius = dp(18);
            canvas.drawRoundRect(RadonMotion.lerp(from.getLeft(), to.getLeft(), fraction), from.getTop(),
                    RadonMotion.lerp(from.getRight(), to.getRight(), fraction), from.getBottom(), radius, radius, fill);
        }

        @Override protected void onDetachedFromWindow() {
            position.finish();
            super.onDetachedFromWindow();
        }
    }

    private TextView metric(LinearLayout row, Symbol icon, String title) {
        var metric = column();
        metric.setGravity(Gravity.CENTER_HORIZONTAL);
        var heading = row();
        heading.addView(new Glyph(icon, MUTED, 15), dp(18), dp(18));
        heading.addView(label(title, 12, MUTED, false));
        metric.addView(heading);
        var value = label("—", 19, WHITE, true);
        add(metric, value, 5, WRAP);
        if (row.getChildCount() > 0) {
            var line = new View(this);
            line.setBackgroundColor(BORDER);
            row.addView(line, dp(1), dp(35));
        }
        row.addView(metric, new LinearLayout.LayoutParams(0, WRAP, 1));
        return value;
    }

    private View item(Symbol symbol, String title, String subtitle, Runnable callback) {
        return item(new Glyph(symbol, MUTED, 24), title, subtitle, callback);
    }

    private View item(View icon, String title, String subtitle, Runnable callback) {
        return item(icon, label(title, 15, WHITE, true), subtitle, callback);
    }

    private View linkPage(Symbol symbol, String title, String subtitle, Tab next) {
        var shared = label(title, 15, WHITE, true);
        return item(new Glyph(symbol, MUTED, 24), shared, subtitle, () -> open(next, shared));
    }

    private View item(View icon, TextView title, String subtitle, Runnable callback) {
        return item(icon, title, label(subtitle, 13, MUTED, false), callback);
    }

    private View item(View icon, TextView title, TextView subtitle, Runnable callback) {
        var item = row();
        item.setMinimumHeight(dp(65));
        item.setPadding(dp(15), dp(10), dp(14), dp(10));
        item.addView(icon, dp(32), dp(32));
        var details = column();
        details.addView(title);
        add(details, subtitle, 3);
        var weight = new LinearLayout.LayoutParams(0, WRAP, 1);
        weight.leftMargin = dp(12);
        item.addView(details, weight);
        item.addView(new Glyph(Symbol.CHEVRON, MUTED, 20), dp(21), dp(23));
        item.setBackground(touchFill(Color.TRANSPARENT, 17, Color.TRANSPARENT));
        if (callback != null) click(item, callback);
        else {
            item.setEnabled(false);
            item.setAlpha(.58f);
        }
        return item;
    }

    private void markSelection(View view) {
        var entry = (LinearLayout) view;
        entry.setBackground(touchFill(0xff304237, 15, Color.TRANSPARENT));
        entry.removeViewAt(entry.getChildCount() - 1);
        entry.addView(new Glyph(Symbol.CHECK, GREEN, 19), dp(23), dp(25));
    }

    private View action(String title, boolean primary, boolean enabled, Runnable callback) {
        var button = label(title, 15, primary ? GREEN : WHITE, true);
        button.setGravity(Gravity.CENTER);
        button.setMinimumHeight(dp(46));
        button.setPadding(dp(12), dp(9), dp(12), dp(9));
        button.setBackground(touchFill(primary ? 0xff263c2b : 0xff303437, 13,
                primary ? 0xff45684c : BORDER));
        click(button, callback);
        button.setEnabled(enabled);
        button.setAlpha(enabled ? 1f : .55f);
        return button;
    }

    private LinearLayout card() {
        var card = column();
        card.setBackground(box(PANEL, 22, BORDER));
        card.setClipToOutline(true);
        return card;
    }

    private void divider(LinearLayout layout) {
        var line = new View(this);
        line.setBackgroundColor(BORDER);
        layout.addView(line, MATCH, dp(1));
    }

    private void add(LinearLayout parent, View child, int margin) { add(parent, child, margin, MATCH); }
    private void add(LinearLayout parent, View child, int margin, int width) {
        var placement = new LinearLayout.LayoutParams(width, WRAP);
        placement.topMargin = dp(margin);
        parent.addView(child, placement);
    }

    private TextView label(String value, float size, int ink, boolean strong) {
        var label = new TextView(this);
        label.setText(value);
        label.setTextColor(ink);
        label.setTextSize(size);
        label.setIncludeFontPadding(false);
        label.setTypeface(Typeface.create(strong ? "sans-serif-medium" : "sans-serif", Typeface.NORMAL));
        return label;
    }

    private LinearLayout row() {
        var row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        return row;
    }

    private LinearLayout column() {
        var column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        return column;
    }

    private GradientDrawable box(int color, int radius, int stroke) {
        var drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radius));
        if (stroke != Color.TRANSPARENT) drawable.setStroke(dp(1), stroke);
        return drawable;
    }

    private RippleDrawable touchFill(int fill, int radius, int stroke) {
        return new RippleDrawable(ColorStateList.valueOf(0x30ffffff),
                box(fill, radius, stroke), box(Color.WHITE, radius, Color.TRANSPARENT));
    }

    private int dp(float value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private static String millis(double value) { return Math.round(value) + " мс"; }

    private void click(View view, Runnable callback) {
        var motion = new StateListAnimator();
        motion.addState(new int[]{android.R.attr.state_pressed, android.R.attr.state_enabled}, scale(view, .975f, 100));
        motion.addState(new int[0], scale(view, 1f, 185));
        view.setStateListAnimator(motion);
        view.setOnClickListener(target -> callback.run());
    }

    private static Animator scale(View view, float value, long duration) {
        var animator = ObjectAnimator.ofPropertyValuesHolder(view,
                PropertyValuesHolder.ofFloat(View.SCALE_X, value), PropertyValuesHolder.ofFloat(View.SCALE_Y, value));
        animator.setDuration(duration);
        animator.setInterpolator(EASE);
        return animator;
    }

    private void animateSelection(View view) {
        if (!ValueAnimator.areAnimatorsEnabled()) return;
        view.setAlpha(.72f);
        view.setScaleX(.965f);
        view.setScaleY(.965f);
        view.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(220).setInterpolator(EASE).start();
    }

    private static final class Wave extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final boolean hero;
        private final Path path = new Path();
        private final RadonMotion.Scalar pulse;
        private Shader backdrop;
        private Shader neutral;
        private Shader active;
        private float tone;
        private float bend;
        private float drawnBend;
        private float startTone, startBend, targetTone;
        private GradientDrawable power;

        Wave(android.content.Context context, boolean hero) {
            super(context);
            this.hero = hero;
            pulse = hero ? new RadonMotion.Scalar(1f, this::updatePulse) : null;
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        }

        void attachPower(GradientDrawable plate, boolean connected) {
            power = plate;
            startTone = targetTone = connected ? 1f : 0f;
            pulse.snapTo(1f);
        }

        void connected(boolean connected) {
            float next = connected ? 1f : 0f;
            if (next == targetTone) return;
            startTone = tone;
            startBend = bend;
            targetTone = next;
            pulse.snapTo(0f);
            pulse.moveTo(1f, 820);
        }

        private void updatePulse() {
            float t = pulse.value();
            tone = RadonMotion.lerp(startTone, targetTone, t);
            bend = t == 1f ? 0f : startBend * (1f - t) + (float) (Math.sin(t * Math.PI * 2) * Math.sin(t * Math.PI));
            if (power != null) power.setColor((int) COLORS.evaluate(tone, 0xff303638, 0xff35773f));
            invalidate();
        }

        private void makeHeroPath() {
            float w = getWidth(), h = getHeight(), y = bend * h * .17f, x = bend * w * .045f;
            path.reset();
            path.moveTo(w * .22f, h);
            path.cubicTo(w * .53f + x, h * .98f, w * .5f + x, h * .66f - y, w * .69f, h * .71f - y);
            path.cubicTo(w * .82f + x, h * .76f - y, w * .9f, h * .73f + y, w, h * .47f);
            path.cubicTo(w * .84f, h * .97f, w * .69f + x, h, w * .22f, h);
            path.close();
            drawnBend = bend;
        }

        @Override protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
            float w = width, h = height;
            if (w == 0 || h == 0) return;
            if (hero) {
                neutral = new LinearGradient(0, h * .55f, 0, h, 0x90788283, 0x00202324, Shader.TileMode.CLAMP);
                active = new LinearGradient(0, h * .55f, 0, h, 0xb076ef8e, 0x00202324, Shader.TileMode.CLAMP);
                makeHeroPath();
            } else {
                backdrop = new LinearGradient(0, 0, w, h, 0xff181b1b, 0xff101213, Shader.TileMode.CLAMP);
                neutral = new LinearGradient(w * .38f, h * .14f, w, h * .22f,
                        0xff255138, 0x00171819, Shader.TileMode.CLAMP);
                path.reset();
                path.moveTo(w * .25f, h * .28f);
                path.cubicTo(w * .62f, h * .07f, w * .86f, h * .035f, w, 0);
                path.lineTo(w, h * .26f);
                path.close();
            }
        }

        @Override protected void onDraw(Canvas canvas) {
            if (neutral == null) return;
            if (hero && drawnBend != bend) makeHeroPath();
            if (backdrop != null) {
                paint.setShader(backdrop);
                canvas.drawRect(0, 0, getWidth(), getHeight(), paint);
            }
            paint.setShader(neutral);
            paint.setAlpha(Math.round(255 * (1f - tone)));
            canvas.drawPath(path, paint);
            if (active != null && tone > 0f) {
                paint.setShader(active);
                paint.setAlpha(Math.round(255 * tone));
                canvas.drawPath(path, paint);
            }
            paint.setAlpha(255);
        }

        @Override protected void onDetachedFromWindow() {
            if (pulse != null) pulse.finish();
            super.onDetachedFromWindow();
        }
    }

    private final class ConnectionTrack extends View {
        private final Path shineClip = new Path();
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RadonMotion.Scalar progress = new RadonMotion.Scalar(0, this::invalidate);
        private long began;
        private boolean moving;
        private Shader fill;
        private Shader shimmer;

        ConnectionTrack() {
            super(MainActivity.this);
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        }

        void animateTo(float next, boolean connecting) {
            boolean shimmer = connecting && ValueAnimator.areAnimatorsEnabled();
            if (moving != shimmer) {
                moving = shimmer;
                began = SystemClock.uptimeMillis();
                invalidate();
            }
            progress.moveTo(next, 510);
        }

        void reset() {
            if (!moving && progress.value() == 0f) return;
            moving = false;
            progress.snapTo(0f);
        }

        @Override protected void onDetachedFromWindow() {
            moving = false;
            progress.finish();
            super.onDetachedFromWindow();
        }

        @Override protected void onSizeChanged(int w, int h, int oldW, int oldH) {
            if (w == 0) return;
            fill = new LinearGradient(0, 0, w, 0, 0xff337d58, GREEN, Shader.TileMode.CLAMP);
            shimmer = new LinearGradient(0, 0, Math.max(1, w / 4f), 0,
                    new int[]{0x00ffffff, 0x66e7ffe9, 0x00ffffff}, null, Shader.TileMode.CLAMP);
        }

        @Override protected void onDraw(Canvas canvas) {
            float radius = getHeight() / 2f;
            float width = getWidth();
            float filled = width * progress.value();
            paint.setShader(null);
            paint.setColor(0xff343b3a);
            canvas.drawRoundRect(0, 0, width, getHeight(), radius, radius, paint);
            paint.setShader(fill);
            canvas.drawRoundRect(0, 0, filled, getHeight(), radius, radius, paint);
            if (moving && isShown()) {
                float travel = (SystemClock.uptimeMillis() - began) % 1500L / 1500f;
                canvas.save();
                shineClip.rewind();
                shineClip.addRoundRect(0, 0, filled, getHeight(), radius, radius, Path.Direction.CW);
                canvas.clipPath(shineClip);
                canvas.translate((filled + width / 4f) * travel - width / 4f, 0);
                paint.setShader(shimmer);
                canvas.drawRect(0, 0, width / 4f, getHeight(), paint);
                canvas.restore();
                postInvalidateOnAnimation();
            }
        }
    }

    private final class Glyph extends View {
        private Symbol symbol;
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int size;
        private final Path outline = new Path();

        Glyph(Symbol symbol, int ink, int size) {
            super(MainActivity.this);
            this.symbol = symbol;
            this.size = dp(size);
            paint.setColor(ink);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(1.7f);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
            if (symbol != Symbol.POWER) setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        }

        void setInk(int ink) {
            if (paint.getColor() == ink) return;
            paint.setColor(ink);
            invalidate();
        }

        void setSymbol(Symbol next) {
            if (symbol == next) return;
            symbol = next;
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            canvas.save();
            canvas.translate((getWidth() - size) / 2f, (getHeight() - size) / 2f);
            canvas.scale(size / 24f, size / 24f);
            switch (symbol) {
                case POWER -> {
                    canvas.drawArc(4, 4, 20, 20, -45, 270, false, paint);
                    canvas.drawLine(12, 2, 12, 11, paint);
                }
                case HOME -> line(canvas, 2, 11, 12, 2, 22, 11, 19, 11, 19, 21, 14, 21,
                        14, 15, 10, 15, 10, 21, 5, 21, 5, 11, 2, 11);
                case SCAN -> {
                    line(canvas, 2, 7, 12, 2, 22, 7, 12, 12, 2, 7);
                    line(canvas, 2, 12, 12, 17, 22, 12);
                    line(canvas, 2, 17, 12, 22, 22, 17);
                }
                case SETTINGS -> {
                    canvas.drawCircle(12, 12, 8, paint);
                    canvas.drawCircle(12, 12, 3, paint);
                    for (int i = 0; i < 8; i++) {
                        canvas.drawLine(12, 2, 12, 4, paint);
                        canvas.rotate(45, 12, 12);
                    }
                }
                case CLOCK -> {
                    canvas.drawCircle(12, 12, 9, paint);
                    line(canvas, 12, 6, 12, 12, 16, 14);
                }
                case LINK -> {
                    canvas.rotate(-45, 12, 12);
                    canvas.drawRoundRect(2, 8, 13, 16, 4, 4, paint);
                    canvas.drawRoundRect(11, 8, 22, 16, 4, 4, paint);
                }
                case EDIT -> {
                    line(canvas, 4, 20, 5, 15, 17, 3, 21, 7, 9, 19, 4, 20);
                    line(canvas, 14, 6, 18, 10);
                }
                case ROUTE -> {
                    canvas.drawCircle(12, 5, 2.5f, paint);
                    canvas.drawCircle(5, 19, 2.5f, paint);
                    canvas.drawCircle(19, 19, 2.5f, paint);
                    line(canvas, 10, 7, 6, 16);
                    line(canvas, 14, 7, 18, 16);
                }
                case PULSE -> line(canvas, 1, 12, 6, 12, 9, 4, 14, 20, 17, 12, 23, 12);
                case SHIELD -> {
                    line(canvas, 12, 2, 20, 6, 20, 12, 18, 17, 12, 22, 6, 17, 4, 12, 4, 6, 12, 2);
                    line(canvas, 9, 12, 11, 14, 15, 9);
                }
                case STATS -> {
                    line(canvas, 5, 21, 5, 13);
                    line(canvas, 12, 21, 12, 8);
                    line(canvas, 19, 21, 19, 3);
                }
                case SPARK -> line(canvas, 12, 2, 15, 9, 22, 12, 15, 15, 12, 22, 9, 15, 2, 12, 9, 9, 12, 2);
                case TOOLS -> {
                    canvas.drawRoundRect(3, 6, 21, 20, 3, 3, paint);
                    line(canvas, 8, 6, 8, 3, 16, 3, 16, 6);
                    line(canvas, 3, 12, 21, 12);
                    line(canvas, 10, 12, 10, 15, 14, 15, 14, 12);
                }
                case PLANE -> {
                    line(canvas, 3, 10, 21, 3, 17, 21, 11, 15, 7, 19, 8, 13, 3, 10);
                    line(canvas, 8, 13, 17, 7);
                }
                case CHECK -> {
                    canvas.drawCircle(12, 12, 9.5f, paint);
                    line(canvas, 7.6f, 12, 10.7f, 15.1f, 16.4f, 9.1f);
                }
                case DOWNLOAD -> {
                    line(canvas, 12, 3, 12, 15, 7, 10);
                    line(canvas, 12, 15, 17, 10);
                    line(canvas, 4, 16, 4, 20, 20, 20, 20, 16);
                }
                case UPLOAD -> {
                    line(canvas, 12, 15, 12, 3, 7, 8);
                    line(canvas, 12, 3, 17, 8);
                    line(canvas, 4, 16, 4, 20, 20, 20, 20, 16);
                }
                case GAUGE -> {
                    canvas.drawArc(3, 4, 21, 22, 165, 210, false, paint);
                    line(canvas, 12, 13, 17, 8);
                }
                case CHEVRON -> line(canvas, 9, 5, 16, 12, 9, 19);
            }
            canvas.restore();
        }

        private void line(Canvas canvas, float... points) {
            outline.reset();
            outline.moveTo(points[0], points[1]);
            for (int i = 2; i < points.length; i += 2) outline.lineTo(points[i], points[i + 1]);
            canvas.drawPath(outline, paint);
        }
    }
}

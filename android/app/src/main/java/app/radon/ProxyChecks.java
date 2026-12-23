package app.radon;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.HashSet;
import java.util.concurrent.Executors;

final class ProxyChecks {
    record Result(long rtt, String country, boolean vpn, long network, long timestamp) {}

    private final Context context;
    private final ProxyProfiles profiles;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final java.util.concurrent.ExecutorService workers = Executors.newFixedThreadPool(3);
    private final HashMap<String, Result> results = new HashMap<>();
    private final HashSet<String> pending = new HashSet<>();
    private CountryIndex countries;
    Runnable listener;

    ProxyChecks(Context context, ProxyProfiles profiles) {
        this.context = context;
        this.profiles = profiles;
    }

    Result result(String id) { return results.get(id); }
    boolean testing(String id) { return pending.contains(id); }
    void invalidate(String id) { results.remove(id); }

    boolean running() { return !pending.isEmpty(); }

    void test(boolean force) {
        var manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        if (network == null) return;
        var capabilities = manager.getNetworkCapabilities(network);
        boolean vpn = capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        if (!vpn || !force) return;
        long handle = network.getNetworkHandle();
        for (var profile : profiles.list()) {
            if (!pending.add(profile.id())) continue;
            workers.execute(() -> {
                String host = profile.host();
                int port = profile.port();
                String country = "";
                long rtt = -1;
                ProxyProfiles.Endpoint discovered = null;
                try {
                    if (host.isEmpty() || port <= 0) {
                        discovered = RoutingSettings.validateProxy(context, profile.uri());
                        host = discovered.host();
                        port = discovered.port();
                    }
                    InetAddress[] addresses = network.getAllByName(host);
                    for (var resolved : addresses) if (!AddressPolicy.external(resolved)) throw new java.io.IOException();
                    if (addresses.length > 0) {
                        country = lookup(addresses[0]);
                        long deadline = SystemClock.elapsedRealtime() + 4_500;
                        for (var address : addresses) {
                            long remaining = deadline - SystemClock.elapsedRealtime();
                            if (remaining <= 0) break;
                            try (var socket = network.getSocketFactory().createSocket()) {
                                long start = SystemClock.elapsedRealtimeNanos();
                                socket.connect(new InetSocketAddress(address, port), (int) Math.min(remaining, 1_500));
                                rtt = Math.max(1, (SystemClock.elapsedRealtimeNanos() - start + 500_000L) / 1_000_000L);
                                country = lookup(address);
                                break;
                            } catch (java.io.IOException unreachable) { }
                        }
                    }
                } catch (Exception unavailable) { }
                var sample = new Result(rtt, country, vpn, handle, SystemClock.elapsedRealtime());
                var metadata = discovered;
                main.post(() -> {
                    pending.remove(profile.id());
                    boolean current = profiles.list().stream().anyMatch(item -> item.equals(profile));
                    if (current) {
                        if (metadata != null) profiles.identify(profile, metadata);
                        results.put(profile.id(), sample);
                    }
                    if (listener != null) {
                        if (current) listener.run();
                        else test(false);
                    }
                });
            });
        }
        if (listener != null) listener.run();
    }

    private synchronized String lookup(InetAddress address) {
        if (countries == null) {
            try { countries = CountryIndex.load(context); }
            catch (java.io.IOException unavailable) { return ""; }
        }
        return countries.lookup(address);
    }
}

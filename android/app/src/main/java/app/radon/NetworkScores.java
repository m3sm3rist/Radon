package app.radon;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

final class NetworkScores {
    private static final long WEEK = 604800000L;
    private final SharedPreferences data;
    private final String network;

    NetworkScores(Context context, LinkProperties link) {
        data = context.getSharedPreferences("adaptive_scores", Context.MODE_PRIVATE);
        var manager = context.getSystemService(ConnectivityManager.class);
        if (link == null) link = manager.getLinkProperties(manager.getActiveNetwork());
        StringBuilder id = new StringBuilder();
        if (link != null) {
            id.append(link.getInterfaceName());
            for (var route : link.getRoutes()) {
                if (route.isDefaultRoute()) id.append(route.getGateway());
            }
            for (var dns : link.getDnsServers()) id.append(dns);
        }
        network = Integer.toHexString(id.toString().hashCode()) + "/";
    }

    private String mode(Transport transport, AwgPreset preset) {
        return network + transport.tag + "/" + (transport == Transport.AMNEZIA ? preset.id : "-");
    }

    private String key(NativeVpnService.Target target) {
        return mode(target.transport(), target.preset()) + "/" + target.endpoint().address() + target.endpoint().variant();
    }

    private boolean fresh(String key) {
        long age = System.currentTimeMillis() - data.getLong(key + ".time", 0);
        return age >= 0 && age < WEEK;
    }

    private int score(String key) {
        return fresh(key) ? data.getInt(key + ".score", 50) : 50;
    }

    int keepalive(NativeVpnService.Target target) {
        String key = key(target);
        return fresh(key) ? data.getInt(key + ".ka", 25) : 25;
    }

    TunnelMtu tune(NativeVpnService.Target target, TunnelMtu mtu) {
        String key = key(target);
        if (!fresh(key + ".mtu") || mtu.mssBudget() == 0 || target.transport() == Transport.MASQUE) return mtu;
        int safe = Math.min(mtu.tun(), data.getInt(key + ".mtu", mtu.tun()));
        return new TunnelMtu(safe, Math.min(safe, mtu.mssBudget()));
    }

    int record(NativeVpnService.Target target, boolean ok, int latency, int loss, int jitter, int mtu) {
        String key = key(target);
        String mode = mode(target.transport(), target.preset());
        int health = ok ? 25 + (100 - loss) * 40 / 100 + Math.max(0, 20 - latency / 15)
                + (loss >= 83 ? 0 : Math.max(0, 15 - jitter / 4)) : 0;
        long now = System.currentTimeMillis();
        int updated = fresh(key) ? (2 * score(key) + health) / 3 : health;
        var edit = data.edit().putInt(key + ".score", updated).putLong(key + ".time", now)
                .putInt(mode + ".score", (score(mode) + health) / 2).putLong(mode + ".time", now);
        int ka = keepalive(target);
        int streak = fresh(key) ? data.getInt(key + ".stable", 0) : 0;
        if (!ok) {
            ka = Math.max(15, ka - 5);
            streak = 0;
        } else if (++streak >= 12) {
            ka = Math.min(25, ka + 5);
            streak = 0;
        }
        if (mtu >= 1280 && (mtu != data.getInt(key + ".mtu", 0) || !fresh(key + ".mtu"))) {
            edit.putInt(key + ".mtu", mtu).putLong(key + ".mtu.time", now);
        }
        edit.putInt(key + ".ka", ka).putInt(key + ".stable", streak).apply();
        return updated;
    }

    List<WarpScanner.Endpoint> rank(List<WarpScanner.Endpoint> source, Transport transport, AwgPreset preset) {
        var ranked = new ArrayList<>(source);
        String prefix = mode(transport, preset) + "/";
        ranked.sort(Comparator.comparingDouble(e -> e.rtt() - 3 * (score(prefix + e.address() + e.variant()) - 50)));
        return ranked;
    }

    int modeScore(AdaptiveEngine.Mode candidate) {
        return score(mode(candidate.transport(), candidate.preset()));
    }

    double presetScore(WarpScanner.PresetResult sample) {
        if (sample.success() == 0) return 0;
        return 70.0 * sample.success() / sample.attempts() + 0.3 * score(mode(Transport.AMNEZIA, sample.preset()));
    }
}

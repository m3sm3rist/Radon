package app.radon;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Build;

import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.net.SocketException;

record TunnelMtu(int tun, int mssBudget) {
    static final int DEFAULT = 1280;

    static TunnelMtu resolve(Context context, boolean adaptive, Transport transport, boolean ipv6,
                             android.net.LinkProperties underlying) {
        if (!adaptive) return new TunnelMtu(DEFAULT, 0);
        // CONNECT-IP has its own packet limit. Keep the existing tunnel MTU
        // for both QUIC datagrams and HTTP/2 capsules.
        if (transport == Transport.MASQUE) return new TunnelMtu(DEFAULT, DEFAULT);

        var manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        var link = underlying;
        if (link == null && network != null) {
            var capabilities = manager.getNetworkCapabilities(network);
            if (capabilities != null && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                link = manager.getLinkProperties(network);
            }
        }
        if (link == null) return new TunnelMtu(DEFAULT, DEFAULT);
        int mtu = Build.VERSION.SDK_INT >= 29 ? link.getMtu() : 0;
        if (mtu <= 0 && link.getInterfaceName() != null) {
            try {
                var iface = NetworkInterface.getByName(link.getInterfaceName());
                if (iface != null) mtu = iface.getMTU();
            } catch (SocketException ignored) {
                // A network handover can remove the interface.
            }
        }
        boolean nativeV4 = link.getLinkAddresses().stream().anyMatch(address -> address.getAddress() instanceof Inet4Address);
        return calculate(mtu, nativeV4, ipv6);
    }

    static TunnelMtu calculate(int linkMtu, boolean nativeV4, boolean ipv6) {
        // WARP-compatible AWG presets only send cover packets before the
        // handshake. Data uses the WireGuard framing, with no S4 padding.
        int outerIp = nativeV4 ? 20 : 40;
        int budget = Math.min(linkMtu, 1500) - outerIp - 8 - 32;
        if (budget < 576) return new TunnelMtu(DEFAULT, DEFAULT);
        return new TunnelMtu(ipv6 ? Math.max(DEFAULT, budget) : budget, budget);
    }
}

package app.radon;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.regex.Pattern;

/** Built-in Cloudflare WARP endpoints that can be used without running a scan. */
final class WarpEndpoints {
    static final String HOST = "engage.cloudflareclient.com";
    static final int STANDARD_PORT = 2408;
    static final int[] RESERVE_PORTS = {500, 1701, 4500};

    static final List<WarpScanner.Endpoint> DEFAULTS = List.of(
            endpoint(STANDARD_PORT),
            endpoint(RESERVE_PORTS[0]),
            endpoint(RESERVE_PORTS[1]),
            endpoint(RESERVE_PORTS[2]));

    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(?:\\.\\d{1,3}){3}");

    private WarpEndpoints() {}

    private static WarpScanner.Endpoint endpoint(int port) {
        String address = HOST + ":" + port;
        return new WarpScanner.Endpoint(address, 0, "", address);
    }

    static boolean isDefault(WarpScanner.Endpoint endpoint) {
        if (endpoint == null) return false;
        for (var candidate : DEFAULTS) {
            if (candidate.address().equals(endpoint.address())) return true;
        }
        return false;
    }

    static String detail(WarpScanner.Endpoint endpoint) {
        if (endpoint == null || !endpoint.address().startsWith(HOST + ":")) return "";
        int port;
        try {
            port = Integer.parseInt(endpoint.address().substring(HOST.length() + 1));
        } catch (NumberFormatException invalid) {
            return "";
        }
        return port == STANDARD_PORT ? "Стандартный порт · UDP " + port : "Резервный порт · UDP " + port;
    }

    /** The Android tunnel consumes literal IPv4:port, so hostnames are resolved before launch. */
    static WarpScanner.Endpoint resolved(WarpScanner.Endpoint endpoint) throws IOException {
        String address = resolve(endpoint.address());
        return address.equals(endpoint.address()) ? endpoint
                : new WarpScanner.Endpoint(address, endpoint.rtt(), endpoint.variant(), endpoint.display());
    }

    static String resolve(String address) throws IOException {
        int separator = address.lastIndexOf(':');
        if (separator <= 0 || separator == address.length() - 1) throw new UnknownHostException(address);
        String host = address.substring(0, separator);
        String port = address.substring(separator + 1);
        if (!port.matches("[1-9][0-9]{0,4}") || Integer.parseInt(port)>65535) throw new UnknownHostException(address);
        if (IPV4.matcher(host).matches() && TelegramProxy.validDC(host)) return address;
        if (!HOST.equalsIgnoreCase(host)) throw new UnknownHostException(host);
        InetAddress[] all = InetAddress.getAllByName(host);
        for (var candidate : all) {
            if (candidate instanceof Inet4Address && AddressPolicy.external(candidate)) return candidate.getHostAddress() + ":" + port;
        }
        throw new UnknownHostException(host);
    }
}

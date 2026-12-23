package app.radon;

import android.content.Context;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Locale;

final class CountryIndex {
    private static final int HEADER = 8;
    private final ByteBuffer data;
    private final int ipv4, ipv6;

    static CountryIndex load(Context context) throws IOException {
        try (var input = new DataInputStream(context.getAssets().open("ip-countries.bin"))) {
            byte[] header = new byte[HEADER];
            input.readFully(header);
            var counts = ByteBuffer.wrap(header);
            int ipv4 = counts.getInt(), ipv6 = counts.getInt();
            long size = HEADER + ipv4 * 6L + ipv6 * 18L;
            if (ipv4 < 0 || ipv6 < 0 || size > Integer.MAX_VALUE) throw new IOException("Invalid country index");
            byte[] contents = new byte[(int) size];
            System.arraycopy(header, 0, contents, 0, HEADER);
            input.readFully(contents, HEADER, contents.length - HEADER);
            return new CountryIndex(contents);
        }
    }

    private CountryIndex(byte[] bytes) throws IOException {
        data = ByteBuffer.wrap(bytes).asReadOnlyBuffer();
        if (bytes.length < HEADER) throw new IOException("Invalid country index");
        ipv4 = data.getInt(0);
        ipv6 = data.getInt(4);
        if (ipv4 < 0 || ipv6 < 0 || HEADER + ipv4 * 6L + ipv6 * 18L != bytes.length) {
            throw new IOException("Invalid country index size");
        }
    }

    String lookup(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) return "";
        byte[] ip = address.getAddress();
        if (ip.length == 16 && (ip[0] & 0xfe) == 0xfc) return "";
        int length = ip.length;
        int base = length == 4 ? HEADER : HEADER + ipv4 * 6;
        int lo = 0, hi = length == 4 ? ipv4 : ipv6;
        while (lo < hi) {
            int mid = lo + (hi - lo) / 2;
            int offset = base + mid * (length + 2);
            if (compare(ip, offset) >= 0) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return "";
        int value = data.getChar(base + (lo - 1) * (length + 2) + length);
        if (value == 0) return "";
        value--;
        return new String(new char[]{(char) ('A' + value / 26), (char) ('A' + value % 26)});
    }

    private int compare(byte[] ip, int offset) {
        for (int i = 0; i < ip.length; i++) {
            int order = Integer.compare(ip[i] & 255, data.get(offset + i) & 255);
            if (order != 0) return order;
        }
        return 0;
    }

    static String flag(String code) {
        if (code.length() != 2 || code.equals("ZZ")) return "🌐";
        return new String(Character.toChars(0x1f1e6 + code.charAt(0) - 'A'))
                + new String(Character.toChars(0x1f1e6 + code.charAt(1) - 'A'));
    }

    static String countryName(String code) {
        if (code.length() != 2 || code.equals("ZZ")) return "Страна неизвестна";
        return new Locale("", code).getDisplayCountry(Locale.getDefault());
    }
}

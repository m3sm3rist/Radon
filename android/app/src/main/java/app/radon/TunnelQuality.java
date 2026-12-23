package app.radon;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.PortUnreachableException;
import java.net.SocketTimeoutException;
import java.util.concurrent.ThreadLocalRandom;

final class TunnelQuality {
    private static final int SAMPLES = 8;
    private static final int TIMEOUT_MS = 750;
    // A standard DNS A query for one.one.one.one.
    private static final byte[] QUERY = {
            0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e', 3, 'o', 'n', 'e',
            0, 0, 1, 0, 1
    };

    record Result(double ping, double jitter, double loss) {}

    static Result measure(Context context) throws IOException, InterruptedException {
        var manager = context.getSystemService(ConnectivityManager.class);
        var network = manager.getActiveNetwork();
        if (network == null) return null;
        var capabilities = manager.getNetworkCapabilities(network);
        if (capabilities == null || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return null;
        }

        var resolver = InetAddress.getByAddress(new byte[]{1, 1, 1, 1});
        int replies = 0, variations = 0;
        double totalRtt = 0, totalVariation = 0, previous = Double.NaN;
        try (var socket = new DatagramSocket()) {
            network.bindSocket(socket);
            socket.connect(resolver, 53);
            byte[] query = QUERY.clone();
            byte[] response = new byte[512];
            var send = new DatagramPacket(query, query.length, resolver, 53);
            var receive = new DatagramPacket(response, response.length);
            for (int i = 0; i < SAMPLES; i++) {
                if (Thread.interrupted()) throw new InterruptedException();
                int id = ThreadLocalRandom.current().nextInt(65536);
                query[0] = (byte) (id >> 8);
                query[1] = (byte) id;
                double rtt = query(socket, send, receive, id);
                if (!Double.isNaN(rtt)) {
                    replies++;
                    totalRtt += rtt;
                    if (!Double.isNaN(previous)) {
                        totalVariation += Math.abs(rtt - previous);
                        variations++;
                    }
                }
                previous = rtt;
                if (i + 1 < SAMPLES) Thread.sleep(140);
            }
        }
        if (!network.equals(manager.getActiveNetwork())) return null;
        return new Result(replies == 0 ? Double.NaN : totalRtt / replies,
                variations == 0 ? Double.NaN : totalVariation / variations,
                (SAMPLES - replies) * 100d / SAMPLES);
    }

    private static double query(DatagramSocket socket, DatagramPacket query, DatagramPacket reply, int id)
            throws IOException {
        try {
            long start = System.nanoTime();
            socket.send(query);
            while (true) {
                long left = TIMEOUT_MS - (System.nanoTime() - start) / 1_000_000;
                if (left <= 0) return Double.NaN;
                socket.setSoTimeout((int) left);
                reply.setLength(reply.getData().length);
                socket.receive(reply);
                byte[] data = reply.getData();
                if (reply.getLength() >= 12 && ((data[0] & 255) << 8 | (data[1] & 255)) == id
                        && (data[2] & 0x80) != 0) {
                    return (System.nanoTime() - start) / 1_000_000d;
                }
            }
        } catch (SocketTimeoutException | PortUnreachableException noReply) {
            return Double.NaN;
        }
    }
}

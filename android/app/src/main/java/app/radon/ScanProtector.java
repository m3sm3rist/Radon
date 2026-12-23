package app.radon;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.system.Os;

import java.io.Closeable;
import java.io.IOException;
import java.util.UUID;

final class ScanProtector implements Closeable {
    final String name;
    private final LocalServerSocket server;

    ScanProtector(VpnService vpn) throws IOException {
        this(vpn, "radon-scan-", null);
    }

    ScanProtector(VpnService vpn, String prefix, Network network) throws IOException {
        name = prefix + UUID.randomUUID();
        server = new LocalServerSocket(name);
        new Thread(() -> serve(vpn, network), "radon-socket-protection").start();
    }

    private void serve(VpnService vpn, Network network) {
        while (true) {
            LocalSocket accepted;
            try { accepted = server.accept(); }
            catch (IOException closed) { return; }
            try (var client = accepted) {
                client.setSoTimeout(350);
                if (client.getPeerCredentials().getUid() != android.os.Process.myUid()) continue;
                int request = client.getInputStream().read();
                var descriptors = client.getAncillaryFileDescriptors();
                if (descriptors == null) continue;
                boolean protectedSocket = false;
                try {
                    if (request == 1 && descriptors.length == 1) {
                        try (var fd = ParcelFileDescriptor.dup(descriptors[0])) {
                            protectedSocket = vpn.protect(fd.getFd());
                            if (protectedSocket && network != null) network.bindSocket(fd.getFileDescriptor());
                        }
                    }
                } finally {
                    for (var fd : descriptors) {
                        try { Os.close(fd); } catch (android.system.ErrnoException ignored) { }
                    }
                }
                client.getOutputStream().write(protectedSocket ? 1 : 0);
            } catch (IOException ignored) { }
        }
    }

    @Override public void close() throws IOException { server.close(); }
}

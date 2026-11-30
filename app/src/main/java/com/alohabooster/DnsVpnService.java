package com.alohabooster;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * VPN theo tung ung dung (per-app). Chi cac app duoc chon (Aloha...) moi vao VPN nay.
 * Trong tunnel chi co 1 route /32 toi DNS gia 10.111.222.1, nen chi truy van DNS
 * cua app duoc chon bi bat va gui qua DNS-over-HTTPS (Cloudflare 1.1.1.1 / Google 8.8.8.8).
 * Du lieu trang web/video van di thang qua mang that => khong giam toc do.
 * App khac (Zalo, ngan hang, game) khong nam trong VPN nen khong bi anh huong.
 */
public class DnsVpnService extends VpnService {
    public static final String ACTION_START = "com.alohabooster.START";
    public static final String ACTION_STOP = "com.alohabooster.STOP";
    public static final String EXTRA_PKGS = "pkgs";

    public static volatile boolean running = false;
    public static volatile Set<String> allowed = new HashSet<>();
    public static final AtomicInteger queries = new AtomicInteger();

    private ParcelFileDescriptor tun;
    private Thread reader;
    private ExecutorService pool;
    private FileOutputStream out;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || ACTION_STOP.equals(intent.getAction())) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        ArrayList<String> pkgs = intent.getStringArrayListExtra(EXTRA_PKGS);
        shutdown();
        startTunnel(pkgs);
        return START_NOT_STICKY;
    }

    private void startTunnel(ArrayList<String> pkgs) {
        Builder b = new Builder()
                .setSession("Aloha Booster")
                .addAddress("10.111.222.2", 32)
                .addRoute("10.111.222.1", 32)
                .addDnsServer("10.111.222.1")
                .setMtu(1400)
                .setBlocking(true);

        Set<String> ok = new HashSet<>();
        if (pkgs != null) {
            for (String p : pkgs) {
                try {
                    b.addAllowedApplication(p);
                    ok.add(p);
                } catch (Exception ignored) {
                }
            }
        }
        // Khong co app nao hop le => KHONG bat VPN (tranh keo ca may vao VPN)
        if (ok.isEmpty()) {
            stopSelf();
            return;
        }
        ParcelFileDescriptor t = null;
        try {
            t = b.establish();
        } catch (Exception ignored) {
        }
        if (t == null) {
            stopSelf();
            return;
        }
        tun = t;
        allowed = ok;
        queries.set(0);
        running = true;
        pool = Executors.newFixedThreadPool(6);
        final FileInputStream in = new FileInputStream(t.getFileDescriptor());
        out = new FileOutputStream(t.getFileDescriptor());
        final ParcelFileDescriptor mine = t;
        reader = new Thread(() -> loop(in, mine), "dns-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void loop(FileInputStream in, ParcelFileDescriptor mine) {
        byte[] buf = new byte[32767];
        try {
            while (mine == tun) {
                int n = in.read(buf);
                if (n < 0) break;
                if (n < 28) continue;
                if (((buf[0] >> 4) & 0xf) != 4) continue;
                int ihl = (buf[0] & 0xf) * 4;
                if (buf[9] != 17 || ihl + 8 > n) continue;
                if (buf[16] != 10 || buf[17] != 111 || buf[18] != (byte) 222 || buf[19] != 1) continue;
                int dport = ((buf[ihl + 2] & 0xff) << 8) | (buf[ihl + 3] & 0xff);
                if (dport != 53) continue;
                int total = ((buf[2] & 0xff) << 8) | (buf[3] & 0xff);
                if (total > n || total < ihl + 8) total = n;
                final byte[] pkt = Arrays.copyOf(buf, total);
                final int fihl = ihl;
                pool.execute(() -> handle(pkt, fihl));
            }
        } catch (Exception ignored) {
        }
    }

    private void handle(byte[] pkt, int ihl) {
        try {
            byte[] q = Arrays.copyOfRange(pkt, ihl + 8, pkt.length);
            byte[] r = doh(q, "https://1.1.1.1/dns-query");
            if (r == null) r = doh(q, "https://8.8.8.8/dns-query");
            if (r == null) r = udp(q, "1.1.1.1");
            if (r == null) r = udp(q, "8.8.8.8");
            if (r == null || r.length > 1300) return;
            queries.incrementAndGet();
            byte[] reply = build(pkt, ihl, r);
            synchronized (this) {
                if (out != null) out.write(reply);
            }
        } catch (Exception ignored) {
        }
    }

    private byte[] doh(byte[] q, String url) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setConnectTimeout(3000);
            c.setReadTimeout(4000);
            c.setRequestProperty("Content-Type", "application/dns-message");
            c.setRequestProperty("Accept", "application/dns-message");
            c.getOutputStream().write(q);
            if (c.getResponseCode() != 200) return null;
            InputStream is = c.getInputStream();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] tmp = new byte[2048];
            int n;
            while ((n = is.read(tmp)) > 0) bo.write(tmp, 0, n);
            return bo.toByteArray();
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private byte[] udp(byte[] q, String server) {
        DatagramSocket s = null;
        try {
            s = new DatagramSocket();
            protect(s);
            s.setSoTimeout(3000);
            s.send(new DatagramPacket(q, q.length, InetAddress.getByName(server), 53));
            byte[] rb = new byte[4096];
            DatagramPacket rp = new DatagramPacket(rb, rb.length);
            s.receive(rp);
            return Arrays.copyOf(rb, rp.getLength());
        } catch (Exception e) {
            return null;
        } finally {
            if (s != null) s.close();
        }
    }

    private byte[] build(byte[] orig, int ihl, byte[] dns) {
        int len = 20 + 8 + dns.length;
        byte[] p = new byte[len];
        p[0] = 0x45;
        p[2] = (byte) (len >> 8);
        p[3] = (byte) len;
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        System.arraycopy(orig, 16, p, 12, 4); // src = DNS gia
        System.arraycopy(orig, 12, p, 16, 4); // dst = app
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        sum = ~sum & 0xffff;
        p[10] = (byte) (sum >> 8);
        p[11] = (byte) sum;
        int ul = 8 + dns.length;
        p[20] = 0;
        p[21] = 53;
        p[22] = orig[ihl];
        p[23] = orig[ihl + 1];
        p[24] = (byte) (ul >> 8);
        p[25] = (byte) ul;
        System.arraycopy(dns, 0, p, 28, dns.length);
        return p;
    }

    private void shutdown() {
        running = false;
        allowed = new HashSet<>();
        ParcelFileDescriptor t = tun;
        tun = null;
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
        if (reader != null) {
            reader.interrupt();
            reader = null;
        }
        if (t != null) {
            try {
                t.close();
            } catch (IOException ignored) {
            }
        }
        out = null;
    }

    @Override
    public void onRevoke() {
        shutdown();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }
}

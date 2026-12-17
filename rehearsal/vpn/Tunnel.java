package test.hwrc;
import android.net.*;
import android.content.Intent;
import android.util.Log;
import java.net.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.*;
import org.json.*;

public class Tunnel extends VpnService {
    static {
        System.loadLibrary("headwire");
        System.loadLibrary("fixture");
    }
    native String prepareText(String conf);
    native void startEngine(int fd, String name, String state);
    native void stopEngine();
    native String status();
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent.getBooleanExtra("stop",false)) {
            disconnect();
            stopSelf();
            return START_NOT_STICKY;
        }
        new Thread(() -> {
            try {
                Path path = getFilesDir().toPath().resolve("profile");
                String config = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
                Files.delete(path);
                ConnectivityManager cm = getSystemService(ConnectivityManager.class);
                LinkProperties lp = cm.getLinkProperties(cm.getActiveNetwork());
                String name = lp.getInterfaceName();
                JSONArray addrs = new JSONArray();
                for (LinkAddress a: lp.getLinkAddresses()) addrs.put(a.getAddress().getHostAddress()+"/"+a.getPrefixLength());
                JSONArray state = new JSONArray().put(new JSONObject().put("name",name)
                    .put("up",true).put("index",NetworkInterface.getByName(name).getIndex())
                    .put("mtu",lp.getMtu()).put("addresses",addrs));
                JSONObject settings = new JSONObject(prepareText(config));
                Builder b = new Builder().addAllowedApplication(getPackageName()).setSession("RC fixture").setMtu(settings.getInt("mtu"));
                for (String field: new String[]{"ipv4Addresses","ipv6Addresses","ipv4Routes","ipv6Routes","dnsServers","dnsSearch"}) {
                    JSONArray list = settings.optJSONArray(field);
                    if (list == null) continue;
                    for (int i=0;i<list.length();i++) {
                        if ("dnsServers".equals(field)) b.addDnsServer(list.getString(i));
                        else if ("dnsSearch".equals(field)) b.addSearchDomain(list.getString(i));
                        else {
                            JSONObject p = list.getJSONObject(i);
                            if (field.endsWith("Addresses")) b.addAddress(p.getString("address"),p.getInt("bits"));
                            else b.addRoute(p.getString("address"),p.getInt("bits"));
                        }
                    }
                }
                startEngine(b.establish().detachFd(),name,state.toString());
                Log.i("rcprobe","established "+name);
                long waitEnd=System.nanoTime()+20000000000L;
                while (true) {
                    LinkProperties net=cm.getLinkProperties(cm.getActiveNetwork());
                    if (net!=null && "tun0".equals(net.getInterfaceName())) break;
                    if (System.nanoTime()>waitEnd) throw new AssertionError("default network is "+net);
                    Thread.sleep(80);
                }
                String[] hosts=config.contains("0.0.0.0/0") ? new String[]{"10.77.0.1","fd77::1","198.18.154.1"} : new String[]{"10.77.0.1","fd77::1"};
                for (String host: hosts) {
                    long end = System.nanoTime()+60000000000L;
                    while (true) {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress(host,17444),4000);
                            s.setSoTimeout(6000);
                            byte[] data=java.util.UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8);
                            s.getOutputStream().write(data);
                            byte[] reply=new byte[data.length];
                            new DataInputStream(s.getInputStream()).readFully(reply);
                            if (!java.util.Arrays.equals(data,reply)) throw new AssertionError("reply");
                            break;
                        } catch (IOException e) {
                            if (System.nanoTime()>end) throw e;
                            Thread.sleep(350);
                        }
                    }
                    Log.i("rcprobe","PASS TCP "+host);
                }
                String q="probe-"+System.nanoTime()+".hwrc.test";
                if (!InetAddress.getByName(q).getHostAddress().equals("10.77.0.99")) throw new AssertionError("DNS answer");
                if (!status().contains("10.77.0.2")) throw new AssertionError("status");
                if (!hasTunnel(cm)) throw new AssertionError("missing VPN");
                Log.i("rcprobe","PASS active VPN tun0");
                Log.i("rcprobe","PASS tunnel DNS and status");
            } catch (Throwable e) { Log.e("rcprobe","FAIL "+e,e); }
        }).start();
        return START_NOT_STICKY;
    }
    private static boolean hasTunnel(ConnectivityManager cm) {
        for (Network n : cm.getAllNetworks()) {
            LinkProperties lp=cm.getLinkProperties(n);
            if (lp!=null && "tun0".equals(lp.getInterfaceName())) return true;
        }
        return false;
    }
    private void disconnect() {
        stopEngine();
        Log.i("rcprobe","PASS stopped");
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        new Thread(() -> {
            long end=System.nanoTime()+15000000000L;
            while (hasTunnel(cm)) {
                if (System.nanoTime()>end) { Log.e("rcprobe","FAIL stale tun0"); return; }
                android.os.SystemClock.sleep(100);
            }
            Log.i("rcprobe","PASS no tun0 after stop");
        }).start();
    }
}

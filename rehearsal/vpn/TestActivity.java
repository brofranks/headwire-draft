package test.hwrc;
import android.app.Activity;
import android.content.Intent;
public class TestActivity extends Activity {
    @Override public void onCreate(android.os.Bundle b) {
        super.onCreate(b);
        Intent service = new Intent(this, Tunnel.class);
        if (getIntent().getBooleanExtra("stop", false)) {
            stopService(service);
        } else {
            if (android.net.VpnService.prepare(this) != null) throw new IllegalStateException("VPN consent missing");
            startService(service);
        }
    }
}

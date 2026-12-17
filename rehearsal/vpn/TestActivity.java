package test.hwrc;
import android.app.Activity;
import android.content.Intent;
import android.util.Log;

public class TestActivity extends Activity {
    @Override public void onCreate(android.os.Bundle b) {
        super.onCreate(b);
        if (getIntent().getBooleanExtra("stop", false)) {
            startService(new Intent(this, Tunnel.class).putExtra("stop",true));
            return;
        }
        Intent approval = android.net.VpnService.prepare(this);
        if (approval != null) {
            Log.i("rcprobe", "request VPN consent");
            startActivityForResult(approval, 1);
        } else {
            startService(new Intent(this, Tunnel.class));
        }
    }
    @Override public void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK) throw new IllegalStateException("VPN consent missing");
        startService(new Intent(this, Tunnel.class));
    }
}

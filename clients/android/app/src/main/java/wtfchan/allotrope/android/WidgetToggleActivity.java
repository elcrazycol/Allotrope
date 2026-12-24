package wtfchan.allotrope.android;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Bundle;

/**
 * Invisible trampoline behind the 1x1 widget.
 * Toggles the VPN without opening the app UI; the first run may show the
 * system VPN consent dialog once. When no subscription key is configured it
 * opens MainActivity instead.
 */
public class WidgetToggleActivity extends Activity {
    static final String ACTION_WIDGET_TOGGLE = "wtfchan.allotrope.action.WIDGET_TOGGLE";
    private static final int REQ_VPN = 2001;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        if (VpnState.isActive()) {
            Intent stop = new Intent(this, AtpVpnService.class);
            stop.setAction(AtpVpnService.ACTION_STOP);
            startService(stop);
            finish();
            return;
        }

        SharedPreferences prefs = getSharedPreferences("atp", MODE_PRIVATE);
        String key = prefs.getString("key", "");
        if (key == null || key.trim().isEmpty()) {
            startActivity(new Intent(this, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            finish();
            return;
        }

        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            startVpn();
        }
    }

    private void startVpn() {
        // Reflect "connecting" on the widget immediately; the service updates
        // it again as soon as the native session reports state.
        VpnState.set("connecting", -1, -1, "");
        AtpWidgetProvider.refreshWidgets(this);
        try {
            Intent start = new Intent(this, AtpVpnService.class);
            start.setAction(AtpVpnService.ACTION_START);
            startForegroundService(start);
        } catch (Exception e) {
            VpnState.set("error", -1, -1, "Не удалось запустить VPN: " + e.getMessage());
            AtpWidgetProvider.refreshWidgets(this);
        }
        finish();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                startVpn();
            } else {
                VpnState.set("disconnected", -1, -1, "");
                AtpWidgetProvider.refreshWidgets(this);
                finish();
            }
        }
    }
}

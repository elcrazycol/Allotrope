package wtfchan.allotrope.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.SystemClock;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONObject;

public class AtpVpnService extends VpnService {
    public static final String ACTION_START = "wtfchan.allotrope.action.START";
    public static final String ACTION_STOP = "wtfchan.allotrope.action.STOP";
    public static final String ACTION_TOGGLE = "wtfchan.allotrope.action.TOGGLE";

    private static final String TAG = "AtpVpnService";
    private static final String CHANNEL_ID = "allotrope";
    private static final int NOTIF_ID = 1;

    private ParcelFileDescriptor tunFd;
    private volatile boolean running = false;
    private volatile boolean starting = false;
    private volatile int startGen = 0;
    private volatile String forcedCarrier = null;
    private Handler handler;
    private String lastNotificationText = "";
    private String lastWidgetState = "";
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private boolean networkCallbackRegistered = false;
    private BroadcastReceiver wakeReceiver;
    private boolean wakeReceiverRegistered = false;
    private volatile long networkArmedAt = 0;
    private long lastPollElapsed = 0;
    private final Runnable networkReconnectRunnable = new Runnable() {
        @Override
        public void run() {
            if ("connected".equals(VpnState.state)) {
                Log.i(TAG, "network/wake change: reconnecting carrier");
                AtpNative.requestReconnect();
            }
        }
    };

    private final Runnable poller = new Runnable() {
        @Override
        public void run() {
            if (!running) {
                return;
            }
            long nowElapsed = SystemClock.elapsedRealtime();
            if (lastPollElapsed > 0
                    && nowElapsed - lastPollElapsed > 3000
                    && "connected".equals(VpnState.state)) {
                // The device slept (deep sleep pauses uptime timers, but
                // elapsedRealtime includes it). The carrier may be half-open
                // after wake even though the UI still says connected.
                Log.i(TAG, "device resumed after sleep: reconnecting carrier");
                AtpNative.requestReconnect();
            }
            lastPollElapsed = nowElapsed;
            pollStatus();
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        handler = new Handler(Looper.getMainLooper());
        registerNetworkMonitor();
        registerWakeReceiver();
    }

    private void registerWakeReceiver() {
        try {
            wakeReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null) {
                        return;
                    }
                    String action = intent.getAction();
                    if (Intent.ACTION_USER_PRESENT.equals(action)
                            || Intent.ACTION_SCREEN_ON.equals(action)) {
                        // After Doze/deep sleep the carrier may be half-open
                        // (NAT mapping gone) while the UI still says connected.
                        // Reconnect proactively as soon as the phone wakes up.
                        considerNetworkChange(null);
                    }
                }
            };
            IntentFilter filter = new IntentFilter();
            filter.addAction(Intent.ACTION_USER_PRESENT);
            filter.addAction(Intent.ACTION_SCREEN_ON);
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(wakeReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(wakeReceiver, filter);
            }
            wakeReceiverRegistered = true;
        } catch (Exception ignored) {
        }
    }

    private void registerNetworkMonitor() {
        try {
            connectivityManager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (connectivityManager == null) {
                return;
            }
            networkArmedAt = SystemClock.elapsedRealtime() + 2000;
            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    considerNetworkChange(network);
                }

                @Override
                public void onLost(Network network) {
                    considerNetworkChange(network);
                }
            };
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            connectivityManager.registerNetworkCallback(request, networkCallback);
            networkCallbackRegistered = true;
        } catch (Exception ignored) {
        }
    }

    private void considerNetworkChange(Network network) {
        if (handler == null) {
            return;
        }
        if (SystemClock.elapsedRealtime() < networkArmedAt) {
            return;
        }
        if (!"connected".equals(VpnState.state)) {
            return;
        }
        handler.removeCallbacks(networkReconnectRunnable);
        handler.postDelayed(networkReconnectRunnable, 350);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            stopVpnInternal(true);
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(action)) {
            startVpn();
            return START_NOT_STICKY;
        }
        if (ACTION_TOGGLE.equals(action)) {
            if (running || starting || VpnState.isActive()) {
                stopVpnInternal(true);
            } else {
                startVpn();
            }
            return START_NOT_STICKY;
        }
        if (!running) {
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void startVpn() {
        forcedCarrier = null;
        startVpnInternal(false);
    }

    private void startVpnInternal(boolean restart) {
        if (running || starting) {
            return;
        }
        starting = true;
        final int gen = ++startGen;
        networkArmedAt = SystemClock.elapsedRealtime() + 2500;
        ensureChannel();
        if (restart) {
            updateNotification("Подключение…");
        } else {
            // Enter foreground immediately: the service may have been started via
            // PendingIntent.getForegroundService() from the home-screen widget.
            showForeground("Подключение…");
        }
        SharedPreferences prefs = getSharedPreferences("atp", MODE_PRIVATE);
        final String key = prefs.getString("key", "");
        final String carrierPref = prefs.getString("carrier", "");
        final String server = prefs.getString("server", "__auto__");
        if (key == null || key.trim().isEmpty()) {
            starting = false;
            fail("Введите ключ подписки");
            return;
        }
        final String forced = forcedCarrier;
        Thread worker = new Thread(() -> {
            ParcelFileDescriptor pendingFd = null;
            try {
                String effectiveCarrier;
                JSONObject desc;
                if (forced != null) {
                    desc = new JSONObject(AtpNative.chooseCarrier(key, forced, server));
                } else {
                    desc = new JSONObject(AtpNative.chooseCarrier(key, carrierPref, server));
                }
                if (!desc.optBoolean("ok", false)) {
                    failFromWorker(gen, desc.optString("error", "Некорректный ключ подписки"));
                    return;
                }
                effectiveCarrier = desc.optString("carrier", carrierPref);
                boolean autoProtocol = isAutoCarrier(carrierPref);
                String address = desc.optString("address");
                int mtu = desc.optInt("mtu", 1280);
                if (gen != startGen) {
                    return;
                }

                Builder builder = new Builder();
                builder.setSession("Allotrope");
                builder.setMtu(mtu);
                builder.addAddress(address, 24);
                // Capture IPv6 too so it cannot leak around the IPv4 tunnel;
                // the native side drops non-IPv4 packets and apps fall back to v4.
                try {
                    builder.addAddress("fd00:1::1", 64);
                    builder.addRoute("::", 0);
                } catch (Exception ignored) {
                }
                builder.addRoute("0.0.0.0", 0);
                builder.addDnsServer("1.1.1.1");
                // Keep the carrier sockets (same app process) outside the VPN.
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (Exception ignored) {
                }

                pendingFd = builder.establish();
                if (pendingFd == null) {
                    failFromWorker(gen, "Система не разрешила VPN");
                    return;
                }
                JSONObject result = new JSONObject(AtpNative.startSession(
                        pendingFd.getFd(), key, effectiveCarrier, server, autoProtocol));
                if (!result.optBoolean("ok", false)) {
                    failFromWorker(gen, result.optString("error", "Не удалось запустить туннель"));
                    return;
                }
                final ParcelFileDescriptor established = pendingFd;
                pendingFd = null;
                if (handler == null) {
                    closeQuietly(established);
                    return;
                }
                handler.post(() -> {
                    if (gen != startGen) {
                        AtpNative.stopSession();
                        closeQuietly(established);
                        return;
                    }
                    closeTun();
                    tunFd = established;
                    running = true;
                    starting = false;
                    VpnState.set("connecting", -1, -1, "");
                    notifyWidgetState();
                    lastPollElapsed = SystemClock.elapsedRealtime();
                    handler.removeCallbacks(poller);
                    handler.postDelayed(poller, 250);
                });
            } catch (Exception e) {
                Log.e(TAG, "startVpn failed", e);
                failFromWorker(gen, "Ошибка запуска: " + e.getMessage());
            } finally {
                if (pendingFd != null) {
                    closeQuietly(pendingFd);
                }
            }
        }, "atp-vpn-start");
        worker.start();
    }

    private static boolean isAutoCarrier(String carrier) {
        if (carrier == null) {
            return true;
        }
        String c = carrier.trim();
        return c.isEmpty() || c.equalsIgnoreCase("auto") || c.equals("__auto__");
    }

    private static void closeQuietly(ParcelFileDescriptor fd) {
        if (fd != null) {
            try {
                fd.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void failFromWorker(int gen, String message) {
        if (handler == null) {
            return;
        }
        handler.post(() -> {
            if (gen != startGen) {
                return;
            }
            starting = false;
            fail(message);
        });
    }

    private void switchCarrier(String next) {
        if (!running && !starting) {
            return;
        }
        Log.i(TAG, "switching carrier to " + next);
        running = false;
        starting = false;
        startGen++;
        if (handler != null) {
            handler.removeCallbacks(poller);
        }
        AtpNative.stopSession();
        closeTun();
        forcedCarrier = next;
        VpnState.set("connecting", -1, -1, "reconnecting");
        notifyWidgetState();
        if (handler != null) {
            handler.post(() -> startVpnInternal(true));
        }
    }

    private void pollStatus() {
        try {
            JSONObject o = new JSONObject(AtpNative.statusJson());
            String state = o.optString("state", "disconnected");
            String serverName = o.optString("server", "");
            double rtt = o.isNull("rtt_ms") ? -1 : o.optDouble("rtt_ms", -1);
            double handshake = o.isNull("handshake_ms") ? -1 : o.optDouble("handshake_ms", -1);
            String message = o.optString("message", "");
            String switchTo = o.optString("switch_to", "");
            if (switchTo != null && !switchTo.isEmpty()) {
                switchCarrier(switchTo);
                return;
            }

            if ("error".equals(state)) {
                String error = message.isEmpty() ? "Ошибка подключения" : message;
                running = false;
                handler.removeCallbacks(poller);
                AtpNative.stopSession();
                closeTun();
                stopForegroundSafe();
                VpnState.set("error", -1, -1, error);
                notifyWidgetState();
                stopSelf();
                return;
            }
            if ("disconnected".equals(state)) {
                stopVpnInternal(true);
                return;
            }
            VpnState.set(state, rtt, handshake, message);
            VpnState.server = serverName;
            if ("connected".equals(state)) {
                VpnState.pingPending = o.optBoolean("ping_pending", false);
                updateNotification("Подключено");
            } else {
                updateNotification("Подключение…");
            }
            notifyWidgetState();
            if (running) {
                handler.removeCallbacks(poller);
                handler.postDelayed(poller, 250);
            }
        } catch (Exception e) {
            Log.e(TAG, "status poll failed", e);
            fail("Внутренняя ошибка статуса");
        }
    }

    private void fail(String message) {
        running = false;
        starting = false;
        startGen++;
        forcedCarrier = null;
        if (handler != null) {
            handler.removeCallbacks(poller);
        }
        AtpNative.stopSession();
        closeTun();
        stopForegroundSafe();
        VpnState.set("error", -1, -1, message);
        notifyWidgetState();
        stopSelf();
    }

    private void stopVpnInternal(boolean markDisconnected) {
        running = false;
        starting = false;
        startGen++;
        forcedCarrier = null;
        if (handler != null) {
            handler.removeCallbacks(poller);
        }
        AtpNative.stopSession();
        closeTun();
        if (markDisconnected) {
            VpnState.set("disconnected", -1, -1, "");
            notifyWidgetState();
        }
        stopForegroundSafe();
        stopSelf();
    }

    private void notifyWidgetState() {
        String state = VpnState.state;
        if (!state.equals(lastWidgetState)) {
            lastWidgetState = state;
            AtpWidgetProvider.refreshWidgets(this);
        }
    }

    private void closeTun() {
        if (tunFd != null) {
            try {
                tunFd.close();
            } catch (Exception ignored) {
            }
            tunFd = null;
        }
    }

    private void stopForegroundSafe() {
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
        } catch (Exception ignored) {
        }
    }

    private void ensureChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm == null) {
                return;
            }
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "Allotrope", NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);
            nm.createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Allotrope")
                .setContentText(text)
                .setContentIntent(pi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE);
        return builder.build();
    }

    private void showForeground(String text) {
        lastNotificationText = text;
        Notification notification = buildNotification(text);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notification);
        }
    }

    private void updateNotification(String text) {
        if (text.equals(lastNotificationText)) {
            return;
        }
        lastNotificationText = text;
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.notify(NOTIF_ID, buildNotification(text));
        }
    }

    @Override
    public void onRevoke() {
        stopVpnInternal(true);
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (handler != null) {
            handler.removeCallbacks(networkReconnectRunnable);
        }
        if (networkCallbackRegistered && connectivityManager != null && networkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(networkCallback);
            } catch (Exception ignored) {
            }
            networkCallbackRegistered = false;
        }
        if (wakeReceiverRegistered && wakeReceiver != null) {
            try {
                unregisterReceiver(wakeReceiver);
            } catch (Exception ignored) {
            }
            wakeReceiverRegistered = false;
        }
        if (running || starting || tunFd != null) {
            running = false;
            starting = false;
            startGen++;
            forcedCarrier = null;
            if (handler != null) {
                handler.removeCallbacks(poller);
            }
            AtpNative.stopSession();
            closeTun();
            if (VpnState.isActive()) {
                VpnState.set("disconnected", -1, -1, "");
                notifyWidgetState();
            }
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return super.onBind(intent);
    }
}

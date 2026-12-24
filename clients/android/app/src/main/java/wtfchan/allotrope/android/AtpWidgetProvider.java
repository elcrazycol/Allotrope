package wtfchan.allotrope.android;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.widget.RemoteViews;

/** 1x1 home-screen widget: gray logo when off, colored when connected. */
public class AtpWidgetProvider extends AppWidgetProvider {
    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        if (appWidgetIds == null) {
            return;
        }
        for (int appWidgetId : appWidgetIds) {
            updateWidget(context, appWidgetManager, appWidgetId);
        }
    }

    /** Push the current VPN state into every placed Allotrope widget. */
    static void refreshWidgets(Context context) {
        Context appContext = context.getApplicationContext();
        AppWidgetManager manager = AppWidgetManager.getInstance(appContext);
        if (manager == null) {
            return;
        }
        ComponentName provider = new ComponentName(appContext, AtpWidgetProvider.class);
        int[] ids = manager.getAppWidgetIds(provider);
        if (ids == null || ids.length == 0) {
            return;
        }
        for (int id : ids) {
            updateWidget(appContext, manager, id);
        }
    }

    private static void updateWidget(Context context, AppWidgetManager manager, int widgetId) {
        String state = VpnState.state;
        boolean connected = "connected".equals(state);
        String description;
        if (connected) {
            description = "Allotrope: подключено";
        } else if ("connecting".equals(state)) {
            description = "Allotrope: подключение";
        } else if ("error".equals(state)) {
            description = "Allotrope: ошибка";
        } else {
            description = "Allotrope: отключено";
        }

        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_atp);
        views.setImageViewResource(R.id.widget_bg, R.drawable.widget_bg);
        views.setImageViewResource(
                R.id.widget_logo,
                connected ? R.drawable.widget_logo : R.drawable.widget_logo_off);
        views.setContentDescription(R.id.widget_root, description);
        views.setOnClickPendingIntent(R.id.widget_root, buildToggleIntent(context));
        manager.updateAppWidget(widgetId, views);
    }

    private static PendingIntent buildToggleIntent(Context context) {
        SharedPreferences prefs = context.getSharedPreferences("atp", Context.MODE_PRIVATE);
        String key = prefs.getString("key", "");
        boolean hasKey = key != null && !key.trim().isEmpty();
        boolean active = VpnState.isActive();
        // Once a key is saved and VPN consent is granted, the tap goes straight
        // to the service (PendingIntent.getForegroundService): no Activity is
        // opened, no task/splash/launcher animation. MainActivity is only the
        // first-run fallback (no key or system VPN consent not granted yet).
        boolean ready = active || (hasKey && VpnService.prepare(context) == null);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        if (ready) {
            Intent toggle = new Intent(context, AtpVpnService.class);
            toggle.setAction(AtpVpnService.ACTION_TOGGLE);
            return PendingIntent.getForegroundService(context, 0, toggle, flags);
        }
        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(context, 0, open, flags);
    }
}

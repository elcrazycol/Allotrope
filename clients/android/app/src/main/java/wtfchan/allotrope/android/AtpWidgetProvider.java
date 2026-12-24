package wtfchan.allotrope.android;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

/** 1x1 home-screen widget: shows tunnel state and toggles it on tap. */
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
        int background;
        int badge;
        String description;
        if ("connected".equals(state)) {
            background = R.drawable.widget_bg_connected;
            badge = R.drawable.widget_badge_connected;
            description = "Allotrope: подключено";
        } else if ("connecting".equals(state)) {
            background = R.drawable.widget_bg_connecting;
            badge = R.drawable.widget_badge_connecting;
            description = "Allotrope: подключение";
        } else if ("error".equals(state)) {
            background = R.drawable.widget_bg_error;
            badge = R.drawable.widget_badge_error;
            description = "Allotrope: ошибка";
        } else {
            background = R.drawable.widget_bg_off;
            badge = R.drawable.widget_badge_off;
            description = "Allotrope: отключено";
        }

        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_atp);
        views.setImageViewResource(R.id.widget_bg, background);
        views.setImageViewResource(R.id.widget_badge, badge);
        views.setContentDescription(R.id.widget_root, description);

        Intent toggle = new Intent(context, WidgetToggleActivity.class);
        toggle.setAction(WidgetToggleActivity.ACTION_WIDGET_TOGGLE);
        PendingIntent pending = PendingIntent.getActivity(
                context,
                0,
                toggle,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        views.setOnClickPendingIntent(R.id.widget_root, pending);
        manager.updateAppWidget(widgetId, views);
    }
}

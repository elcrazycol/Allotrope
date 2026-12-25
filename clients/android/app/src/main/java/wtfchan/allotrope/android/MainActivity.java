package wtfchan.allotrope.android;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;
    private static final int REQ_QR = 1002;

    private static final String SELECTION_AUTO = "__auto__";
    private static final String PREF_SERVER = "server";
    private static final String PREF_SHOW_USER = "show_user";
    private static final String PREF_SHOW_QUOTA = "show_quota";
    private static final String PREF_SHOW_EXPIRES = "show_expires";
    private static final String PREF_SUB_URL = "sub_url";
    private static final String PREF_SUB_USER = "sub_user";
    private static final String PREF_SUB_QUOTA = "sub_quota";
    private static final String PREF_SUB_USED = "sub_used";
    private static final String PREF_SUB_EXPIRES = "sub_expires";
    private static final String PREF_SUB_ACTIVE = "sub_active_leases";
    private static final String PREF_SUB_MAX_DEVICES = "sub_max_devices";
    private static final String PREF_SUB_STATUS = "sub_status";
    private static final String PREF_SUB_ERROR = "sub_error";
    private static final String PREF_SUB_LAST = "sub_last_refresh";
    private static final String PREF_SUB_INTERVAL = "sub_interval_minutes";
    private static final String PREF_DEVICE_ID = "device_id";

    private static final int COLOR_BG = 0xFF0B0F14;
    private static final int COLOR_TEXT = 0xFFF2F5F9;
    private static final int COLOR_TEXT_SOFT = 0xFFC3CDDC;
    private static final int COLOR_SECONDARY = 0xFF8A94A6;
    private static final int COLOR_ACCENT = 0xFF4F8CFF;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_FIELD_BG = 0xFF111823;
    private static final int COLOR_FIELD_STROKE = 0xFF1E293B;
    private static final int COLOR_SEGMENT_SELECTED = 0xFF1F2A3A;
    private static final int COLOR_ROW_SELECTED = 0xFF1A2433;
    private static final int COLOR_PANEL = 0xFF111823;

    private static final String[] PROTOCOL_LABELS = {"Авто", "TLS", "Media"};
    private static final String[] PROTOCOL_VALUES = {"", "tls", "media"};
    private static final String[] SUB_INTERVAL_LABELS = {"15 мин", "1 ч", "3 ч"};
    private static final int[] SUB_INTERVAL_VALUES = {15, 60, 180};

    private SharedPreferences prefs;
    private Handler handler;

    private LinearLayout mainScreen;
    private LinearLayout setupScreen;
    private TextView serverView;
    private ToggleView toggle;
    private TextView statusView;
    private TextView pingView;
    private TextView errorView;
    private TextView infoView;
    private TextView settingsButton;
    private LinearLayout customizationSection;
    private MiniSwitch showUserSwitch;
    private MiniSwitch showQuotaSwitch;
    private MiniSwitch showExpiresSwitch;

    private EditText keyInput;
    private final TextView[] protocolViews = new TextView[3];
    private final TextView[] subIntervalViews = new TextView[3];
    private TextView setupError;
    private TextView cancelButton;
    private TextView saveButtonView;
    private TextView subStatusView;
    private int subIntervalMinutes = 15;

    private String carrierChoice = "";
    private boolean editingSetup = false;

    // Server catalog + picker state.
    private String[] serverNames = new String[0];
    private String subscriptionName = "";
    private String metaUser = "";
    private long metaQuotaBytes = -1;
    private long metaUsedBytes = -1;
    private long metaExpiresAt = -1;
    private int metaMaxDevices = 0;
    private String subscriptionUrl = "";
    private boolean subRefreshing = false;
    private long lastSubAttemptMs = 0;
    private Dialog serverDialog;
    private TextView refreshSubButton;
    private TextView pingAllButton;
    private final List<ServerRow> serverRowsList = new ArrayList<>();
    private final Map<String, PingInfo> serverPings = new HashMap<>();
    private boolean serverPingsPending = false;

    private static final class PingInfo {
        boolean done;
        double rttMs = -1;
        String error = "";
    }

    private static final class ServerRow {
        String value;
        boolean isAuto;
        boolean selected;
        boolean selectionInitialized;
        LinearLayout root;
        TextView name;
        TextView ping;
        TextView check;
    }

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            updateUi();
            maybeAutoRefreshSubscription();
            handler.postDelayed(this, 200);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("atp", MODE_PRIVATE);
        handler = new Handler(Looper.getMainLooper());
        subscriptionUrl = prefs.getString(PREF_SUB_URL, "");
        subIntervalMinutes = normalizeSubInterval(prefs.getInt(PREF_SUB_INTERVAL, 15));
        String deviceName = prefs.getString(PREF_DEVICE_ID, "");
        if (deviceName == null || deviceName.trim().isEmpty()) {
            String model = Build.MODEL == null || Build.MODEL.trim().isEmpty()
                    ? "Android" : Build.MODEL.trim();
            deviceName = "Android · " + model + " · "
                    + String.format(Locale.US, "%04x", new Random().nextInt(0x10000));
            prefs.edit().putString(PREF_DEVICE_ID, deviceName).apply();
        }
        AtpNative.setDeviceName(deviceName);

        getWindow().setStatusBarColor(COLOR_BG);
        getWindow().setNavigationBarColor(COLOR_BG);
        getWindow().getDecorView().setSystemUiVisibility(0);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COLOR_BG);
        root.setFitsSystemWindows(true);
        buildMain(root);
        buildSetup(root);
        buildSettingsButton(root);
        setContentView(root);

        if (storedKey().isEmpty()) {
            showSetup(false);
        } else {
            loadCatalog();
            showMain();
        }
    }

    @Override
    protected void onDestroy() {
        dismissServerDialog();
        super.onDestroy();
    }

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private Typeface medium() {
        return Typeface.create("sans-serif-medium", Typeface.NORMAL);
    }

    private Typeface regular() {
        return Typeface.create("sans-serif", Typeface.NORMAL);
    }

    private GradientDrawable rounded(int color, float radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private GradientDrawable rounded(int color, float radiusDp, int strokeColor) {
        GradientDrawable drawable = rounded(color, radiusDp);
        drawable.setStroke(dp(1), strokeColor);
        return drawable;
    }

    private LinearLayout.LayoutParams lp(int width, int height, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width, height);
        params.topMargin = dp(topMargin);
        return params;
    }

    private int rippleBackground() {
        TypedValue value = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, value, true);
        return value.resourceId;
    }

    private void buildMain(FrameLayout root) {
        mainScreen = new LinearLayout(this);
        mainScreen.setOrientation(LinearLayout.VERTICAL);
        mainScreen.setGravity(Gravity.CENTER);

        serverView = new TextView(this);
        serverView.setTextColor(COLOR_TEXT_SOFT);
        serverView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        serverView.setTypeface(medium());
        serverView.setGravity(Gravity.CENTER);
        serverView.setMaxLines(1);
        serverView.setEllipsize(android.text.TextUtils.TruncateAt.END);
        serverView.setMaxWidth(dp(300));
        serverView.setPadding(dp(16), dp(8), dp(16), dp(8));
        serverView.setBackgroundResource(rippleBackground());
        serverView.setClickable(true);
        serverView.setFocusable(true);
        serverView.setContentDescription("Выбрать сервер");
        serverView.setOnClickListener(v -> showServerDialog());
        mainScreen.addView(serverView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        toggle = new ToggleView(this);
        mainScreen.addView(toggle, lp(dp(168), dp(92), 8));
        toggle.setListener(checked -> {
            if (checked) {
                beginConnect();
            } else {
                stopVpn();
            }
        });

        statusView = new TextView(this);
        statusView.setTextColor(COLOR_TEXT);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        statusView.setTypeface(medium());
        statusView.setGravity(Gravity.CENTER);
        mainScreen.addView(statusView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 16));

        pingView = new TextView(this);
        pingView.setTextColor(COLOR_SECONDARY);
        pingView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        pingView.setTypeface(Typeface.MONOSPACE);
        pingView.setGravity(Gravity.CENTER);
        pingView.setPadding(dp(14), dp(9), dp(14), dp(9));
        pingView.setBackgroundResource(rippleBackground());
        pingView.setClickable(true);
        pingView.setFocusable(true);
        pingView.setVisibility(View.GONE);
        pingView.setOnClickListener(v -> requestPing());
        mainScreen.addView(pingView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 6));

        infoView = new TextView(this);
        infoView.setTextColor(COLOR_SECONDARY);
        infoView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        infoView.setGravity(Gravity.CENTER);
        infoView.setMaxWidth(dp(320));
        infoView.setPadding(dp(12), 0, dp(12), 0);
        infoView.setVisibility(View.GONE);
        mainScreen.addView(infoView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 4));

        errorView = new TextView(this);
        errorView.setTextColor(COLOR_ERROR);
        errorView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        errorView.setGravity(Gravity.CENTER);
        errorView.setMaxWidth(dp(310));
        errorView.setVisibility(View.GONE);
        mainScreen.addView(errorView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 10));

        root.addView(mainScreen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
    }

    private void buildSettingsButton(FrameLayout root) {
        settingsButton = new TextView(this);
        settingsButton.setText("Настройки");
        settingsButton.setTextColor(COLOR_SECONDARY);
        settingsButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        settingsButton.setPadding(dp(16), dp(12), dp(16), dp(12));
        settingsButton.setClickable(true);
        settingsButton.setFocusable(true);
        settingsButton.setBackgroundResource(rippleBackground());
        settingsButton.setOnClickListener(v -> showSetup(true));
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        params.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        params.bottomMargin = dp(38);
        root.addView(settingsButton, params);
    }

    private void buildSetup(FrameLayout root) {
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(COLOR_BG);
        screen.setPadding(dp(24), dp(12), dp(24), dp(20));
        screen.setVisibility(View.GONE);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        screen.addView(scroll, scrollParams);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(0, dp(30), 0, dp(16));

        TextView keyLabel = new TextView(this);
        keyLabel.setText("Ключ или ссылка подписки");
        keyLabel.setTextColor(COLOR_SECONDARY);
        keyLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        keyLabel.setTypeface(medium());
        column.addView(keyLabel, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        LinearLayout keyRow = new LinearLayout(this);
        keyRow.setOrientation(LinearLayout.HORIZONTAL);
        keyRow.setGravity(Gravity.CENTER_VERTICAL);
        keyRow.setBackground(rounded(COLOR_FIELD_BG, 14, COLOR_FIELD_STROKE));
        keyRow.setPadding(dp(14), 0, dp(4), 0);
        column.addView(keyRow, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(54), 10));

        keyInput = new EditText(this);
        keyInput.setHint("ATP1-… или https://…/sub/…");
        keyInput.setHintTextColor(0xFF4B5567);
        keyInput.setTextColor(COLOR_TEXT);
        keyInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        keyInput.setTypeface(Typeface.MONOSPACE);
        keyInput.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        keyInput.setSingleLine(true);
        keyInput.setHorizontallyScrolling(true);
        keyInput.setGravity(Gravity.CENTER_VERTICAL);
        keyInput.setBackground(null);
        keyInput.setPadding(0, 0, 0, 0);
        keyInput.setImeOptions(EditorInfo.IME_ACTION_DONE);
        keyInput.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                saveSetup();
                return true;
            }
            return false;
        });
        LinearLayout.LayoutParams inputParams = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        keyRow.addView(keyInput, inputParams);

        ImageView scanButton = new ImageView(this);
        scanButton.setImageResource(R.drawable.ic_qr_scan);
        scanButton.setScaleType(ImageView.ScaleType.FIT_CENTER);
        scanButton.setPadding(dp(11), dp(11), dp(11), dp(11));
        scanButton.setBackgroundResource(rippleBackground());
        scanButton.setClickable(true);
        scanButton.setFocusable(true);
        scanButton.setContentDescription("Сканировать QR-код подписки");
        scanButton.setOnClickListener(v -> openQrScanner());
        keyRow.addView(scanButton, new LinearLayout.LayoutParams(dp(48), dp(48)));

        ImageView pasteButton = new ImageView(this);
        pasteButton.setImageResource(R.drawable.ic_clipboard);
        pasteButton.setScaleType(ImageView.ScaleType.FIT_CENTER);
        pasteButton.setPadding(dp(11), dp(11), dp(11), dp(11));
        pasteButton.setBackgroundResource(rippleBackground());
        pasteButton.setClickable(true);
        pasteButton.setFocusable(true);
        pasteButton.setContentDescription("Вставить из буфера обмена");
        pasteButton.setOnClickListener(v -> pasteFromClipboard());
        keyRow.addView(pasteButton, new LinearLayout.LayoutParams(dp(48), dp(48)));

        TextView protocolLabel = new TextView(this);
        protocolLabel.setText("Протокол");
        protocolLabel.setTextColor(COLOR_SECONDARY);
        protocolLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        protocolLabel.setTypeface(medium());
        column.addView(protocolLabel, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 24));

        LinearLayout protocolRow = new LinearLayout(this);
        protocolRow.setOrientation(LinearLayout.HORIZONTAL);
        protocolRow.setBackground(rounded(COLOR_FIELD_BG, 14, COLOR_FIELD_STROKE));
        protocolRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        column.addView(protocolRow, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 8));

        for (int i = 0; i < PROTOCOL_LABELS.length; i++) {
            final String value = PROTOCOL_VALUES[i];
            TextView option = new TextView(this);
            option.setText(PROTOCOL_LABELS[i]);
            option.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            option.setGravity(Gravity.CENTER);
            option.setPadding(0, dp(10), 0, dp(10));
            option.setClickable(true);
            option.setFocusable(true);
            option.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                selectProtocol(value);
            });
            LinearLayout.LayoutParams optionParams = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            protocolRow.addView(option, optionParams);
            protocolViews[i] = option;
        }

        TextView subLabel = new TextView(this);
        subLabel.setText("Обновление подписки");
        subLabel.setTextColor(COLOR_SECONDARY);
        subLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        subLabel.setTypeface(medium());
        column.addView(subLabel, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 24));

        LinearLayout subRow = new LinearLayout(this);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        subRow.setBackground(rounded(COLOR_FIELD_BG, 14, COLOR_FIELD_STROKE));
        subRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        column.addView(subRow, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 8));

        for (int i = 0; i < SUB_INTERVAL_LABELS.length; i++) {
            final int minutes = SUB_INTERVAL_VALUES[i];
            TextView option = new TextView(this);
            option.setText(SUB_INTERVAL_LABELS[i]);
            option.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            option.setGravity(Gravity.CENTER);
            option.setPadding(0, dp(10), 0, dp(10));
            option.setClickable(true);
            option.setFocusable(true);
            option.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                selectSubInterval(minutes);
            });
            LinearLayout.LayoutParams optionParams = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            subRow.addView(option, optionParams);
            subIntervalViews[i] = option;
        }

        subStatusView = new TextView(this);
        subStatusView.setTextColor(0xFF5C687A);
        subStatusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        subStatusView.setPadding(dp(2), dp(8), dp(2), 0);
        column.addView(subStatusView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        customizationSection = new LinearLayout(this);
        customizationSection.setOrientation(LinearLayout.VERTICAL);
        customizationSection.setVisibility(View.GONE);

        TextView customLabel = new TextView(this);
        customLabel.setText("Главный экран");
        customLabel.setTextColor(COLOR_SECONDARY);
        customLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        customLabel.setTypeface(medium());
        customizationSection.addView(customLabel, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 26));

        showUserSwitch = addCustomRow(customizationSection, "Имя пользователя", PREF_SHOW_USER);
        showQuotaSwitch = addCustomRow(customizationSection, "Лимит трафика", PREF_SHOW_QUOTA);
        showExpiresSwitch = addCustomRow(customizationSection, "Срок действия", PREF_SHOW_EXPIRES);
        column.addView(customizationSection, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        scroll.addView(column, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        setupError = new TextView(this);
        setupError.setTextColor(COLOR_ERROR);
        setupError.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        setupError.setGravity(Gravity.CENTER);
        setupError.setVisibility(View.GONE);
        LinearLayout.LayoutParams errorParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        errorParams.bottomMargin = dp(10);
        screen.addView(setupError, errorParams);

        LinearLayout bottomRow = new LinearLayout(this);
        bottomRow.setOrientation(LinearLayout.HORIZONTAL);
        bottomRow.setGravity(Gravity.CENTER_VERTICAL);

        cancelButton = new TextView(this);
        cancelButton.setText("Отмена");
        cancelButton.setTextColor(COLOR_SECONDARY);
        cancelButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        cancelButton.setGravity(Gravity.CENTER);
        cancelButton.setPadding(dp(14), dp(14), dp(18), dp(14));
        cancelButton.setClickable(true);
        cancelButton.setFocusable(true);
        cancelButton.setBackgroundResource(rippleBackground());
        cancelButton.setOnClickListener(v -> showMain());
        cancelButton.setVisibility(View.GONE);
        LinearLayout.LayoutParams cancelParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cancelParams.rightMargin = dp(6);
        bottomRow.addView(cancelButton, cancelParams);

        TextView saveButton = new TextView(this);
        saveButtonView = saveButton;
        saveButton.setText("Сохранить");
        saveButton.setTextColor(0xFFFFFFFF);
        saveButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        saveButton.setTypeface(medium());
        saveButton.setGravity(Gravity.CENTER);
        saveButton.setBackground(rounded(COLOR_ACCENT, 15));
        saveButton.setClickable(true);
        saveButton.setFocusable(true);
        saveButton.setOnClickListener(v -> saveSetup());
        bottomRow.addView(saveButton, new LinearLayout.LayoutParams(
                0, dp(52), 1f));

        screen.addView(bottomRow, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        root.addView(screen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        setupScreen = screen;
    }

    private void selectProtocol(String value) {
        carrierChoice = value == null ? "" : value;
        for (int i = 0; i < protocolViews.length; i++) {
            TextView option = protocolViews[i];
            boolean selected = PROTOCOL_VALUES[i].equals(carrierChoice);
            option.setTextColor(selected ? COLOR_TEXT : COLOR_SECONDARY);
            option.setTypeface(selected ? medium() : regular());
            if (selected) {
                option.setBackground(rounded(COLOR_SEGMENT_SELECTED, 10));
            } else {
                option.setBackground(null);
            }
        }
    }

    private int normalizeSubInterval(int minutes) {
        if (minutes == 60) {
            return 60;
        }
        if (minutes == 180) {
            return 180;
        }
        return 15;
    }

    private void selectSubInterval(int minutes) {
        subIntervalMinutes = normalizeSubInterval(minutes);
        prefs.edit().putInt(PREF_SUB_INTERVAL, subIntervalMinutes).apply();
        for (int i = 0; i < subIntervalViews.length; i++) {
            TextView option = subIntervalViews[i];
            boolean selected = SUB_INTERVAL_VALUES[i] == subIntervalMinutes;
            option.setTextColor(selected ? COLOR_TEXT : COLOR_SECONDARY);
            option.setTypeface(selected ? medium() : regular());
            if (selected) {
                option.setBackground(rounded(COLOR_SEGMENT_SELECTED, 10));
            } else {
                option.setBackground(null);
            }
        }
    }

    private String formatDateTime(long millis) {
        return new SimpleDateFormat("dd.MM HH:mm", Locale.US).format(new Date(millis));
    }

    private String subStatusLabel(String status) {
        if ("disabled".equals(status)) {
            return "выключена";
        }
        if ("expired".equals(status)) {
            return "истекла";
        }
        if ("quota_exceeded".equals(status)) {
            return "лимит исчерпан";
        }
        if ("unavailable".equals(status)) {
            return "нет серверов";
        }
        return status == null ? "" : status;
    }

    private void updateSubStatusView() {
        if (subStatusView == null) {
            return;
        }
        if (subscriptionUrl.isEmpty()) {
            subStatusView.setText("Вставь ссылку подписки, чтобы ключ, трафик и срок обновлялись автоматически.");
            return;
        }
        long last = prefs.getLong(PREF_SUB_LAST, 0);
        StringBuilder text = new StringBuilder(last > 0
                ? "Обновлено: " + formatDateTime(last * 1000L)
                : "Ещё не обновлялось");
        String status = prefs.getString(PREF_SUB_STATUS, "");
        if (!status.isEmpty() && !"active".equals(status)) {
            text.append(" · ").append(subStatusLabel(status));
        }
        String error = prefs.getString(PREF_SUB_ERROR, "");
        if (!error.isEmpty()) {
            text.append(" · ошибка: ").append(error);
        }
        subStatusView.setText(text.toString());
    }

    private MiniSwitch addCustomRow(LinearLayout parent, String title, String prefKey) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(2), dp(4), dp(2), dp(4));
        row.setClickable(true);
        row.setFocusable(true);
        row.setBackgroundResource(rippleBackground());

        TextView label = new TextView(this);
        label.setText(title);
        label.setTextColor(COLOR_TEXT_SOFT);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        row.addView(label, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        MiniSwitch toggle = new MiniSwitch(this);
        toggle.setContentDescription(title);
        toggle.setChecked(prefs.getBoolean(prefKey, false));
        toggle.setListener(checked -> {
            prefs.edit().putBoolean(prefKey, checked).apply();
            refreshInfoView();
        });
        row.addView(toggle, new LinearLayout.LayoutParams(dp(44), dp(30)));
        row.setOnClickListener(v -> toggle.toggle());
        parent.addView(row, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        return toggle;
    }

    private void openQrScanner() {
        keyInput.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        startActivityForResult(new Intent(this, QrScannerActivity.class), REQ_QR);
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " Б";
        }
        String[] units = {"КБ", "МБ", "ГБ", "ТБ"};
        double value = bytes;
        int index = -1;
        do {
            value /= 1024.0;
            index++;
        } while (value >= 1024.0 && index < units.length - 1);
        if (Math.abs(value - Math.rint(value)) < 0.05) {
            return String.format(Locale.US, "%.0f %s", value, units[index]);
        }
        return String.format(Locale.US, "%.1f %s", value, units[index]);
    }

    private void refreshInfoView() {
        if (infoView == null) {
            return;
        }
        List<String> parts = new ArrayList<>();
        if (prefs.getBoolean(PREF_SHOW_USER, false) && !metaUser.isEmpty()) {
            parts.add(metaUser);
        }
        if (prefs.getBoolean(PREF_SHOW_QUOTA, false)) {
            if (metaUsedBytes >= 0) {
                if (metaQuotaBytes >= 0) {
                    parts.add(formatBytes(metaUsedBytes) + " / " + formatBytes(metaQuotaBytes));
                } else {
                    parts.add(formatBytes(metaUsedBytes));
                }
            } else {
                parts.add(metaQuotaBytes >= 0 ? "лимит " + formatBytes(metaQuotaBytes) : "без лимита");
            }
        }
        if (prefs.getBoolean(PREF_SHOW_EXPIRES, false)) {
            if (metaExpiresAt > 0) {
                String date = new SimpleDateFormat("dd.MM.yyyy", Locale.US)
                        .format(new Date(metaExpiresAt * 1000L));
                parts.add("до " + date);
            } else {
                parts.add("бессрочно");
            }
        }
        if (parts.isEmpty()) {
            infoView.setText("");
            infoView.setVisibility(View.GONE);
        } else {
            infoView.setText(android.text.TextUtils.join(" · ", parts));
            infoView.setVisibility(View.VISIBLE);
        }
    }

    private void pasteFromClipboard() {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        String value = text == null ? "" : text.toString().trim();
        if (value.isEmpty()) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        keyInput.setText(value);
        keyInput.setSelection(0);
        setupError.setVisibility(View.GONE);
        keyInput.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
    }

    private String storedKey() {
        return prefs.getString("key", "");
    }

    private String storedCarrier() {
        return prefs.getString("carrier", "");
    }

    private String storedServer() {
        String value = prefs.getString(PREF_SERVER, SELECTION_AUTO);
        return value == null ? SELECTION_AUTO : value;
    }

    private boolean isAutoSelection(String value) {
        return value == null
                || value.isEmpty()
                || SELECTION_AUTO.equals(value)
                || "auto".equalsIgnoreCase(value);
    }

    /** Load the server list of the current key and drop a stale saved selection. */
    private void loadCatalog() {
        serverNames = new String[0];
        subscriptionName = "";
        metaUsedBytes = -1;
        String key = storedKey();
        if (key.isEmpty()) {
            refreshInfoView();
            return;
        }
        try {
            JSONObject result = new JSONObject(
                    AtpNative.describe(key, storedCarrier(), SELECTION_AUTO));
            if (!result.optBoolean("ok", false)) {
                return;
            }
            subscriptionName = result.optString("name", "");
            metaUser = result.isNull("user") ? "" : result.optString("user", "");
            metaQuotaBytes = result.isNull("quota_bytes") ? -1 : result.optLong("quota_bytes", -1);
            metaExpiresAt = result.isNull("expires_at") ? -1 : result.optLong("expires_at", -1);
            metaMaxDevices = result.isNull("max_devices") ? 0 : result.optInt("max_devices", 0);
            if (!subscriptionUrl.isEmpty()) {
                metaUser = prefs.getString(PREF_SUB_USER, metaUser);
                metaQuotaBytes = prefs.getLong(PREF_SUB_QUOTA, metaQuotaBytes);
                metaUsedBytes = prefs.getLong(PREF_SUB_USED, -1);
                metaExpiresAt = prefs.getLong(PREF_SUB_EXPIRES, metaExpiresAt);
                metaMaxDevices = prefs.getInt(PREF_SUB_MAX_DEVICES, metaMaxDevices);
            }
            refreshInfoView();
            JSONArray array = result.optJSONArray("servers");
            if (array != null) {
                List<String> names = new ArrayList<>();
                for (int i = 0; i < array.length(); i++) {
                    JSONObject item = array.optJSONObject(i);
                    if (item == null) {
                        continue;
                    }
                    String name = item.optString("name", "");
                    if (!name.isEmpty()) {
                        names.add(name);
                    }
                }
                serverNames = names.toArray(new String[0]);
            }
            String selection = storedServer();
            if (!isAutoSelection(selection)) {
                boolean found = false;
                for (String name : serverNames) {
                    if (name.equals(selection)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    prefs.edit().putString(PREF_SERVER, SELECTION_AUTO).apply();
                }
            }
        } catch (Exception ignored) {
        }
    }

    private String currentServerLabel() {
        if (serverNames.length == 1) {
            return serverNames[0];
        }
        String selection = storedServer();
        String current = VpnState.server;
        if (!isAutoSelection(selection)) {
            if ("connected".equals(VpnState.state)
                    && current != null
                    && !current.isEmpty()
                    && !current.equals(selection)) {
                return selection + " → " + current;
            }
            return selection;
        }
        if (current != null && !current.isEmpty()) {
            return "Авто · " + current;
        }
        return "Авто";
    }

    private void showSetup(boolean editing) {
        editingSetup = editing;
        mainScreen.setVisibility(View.GONE);
        settingsButton.setVisibility(View.GONE);
        setupScreen.setVisibility(View.VISIBLE);
        setupError.setVisibility(View.GONE);
        cancelButton.setVisibility(editing ? View.VISIBLE : View.GONE);
        if (customizationSection != null) {
            customizationSection.setVisibility(editing ? View.VISIBLE : View.GONE);
        }
        String input = subscriptionUrl.isEmpty() ? storedKey() : subscriptionUrl;
        keyInput.setText(input);
        keyInput.setSelection(0);
        selectProtocol(storedCarrier());
        selectSubInterval(subIntervalMinutes);
        updateSubStatusView();
    }

    private void showMain() {
        setupScreen.setVisibility(View.GONE);
        mainScreen.setVisibility(View.VISIBLE);
        settingsButton.setVisibility(View.VISIBLE);
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(keyInput.getWindowToken(), 0);
        }
        updateUi();
    }

    private void showSetupError(String message) {
        setupError.setText(message);
        setupError.setVisibility(View.VISIBLE);
    }

    private boolean isSubscriptionUrl(String value) {
        String v = value == null ? "" : value.trim().toLowerCase(Locale.US);
        return v.startsWith("https://") || v.startsWith("http://");
    }

    private void setSaveBusy(boolean busy) {
        if (saveButtonView == null) {
            return;
        }
        saveButtonView.setText(busy ? "Обновляю…" : "Сохранить");
        saveButtonView.setAlpha(busy ? 0.6f : 1f);
        saveButtonView.setEnabled(!busy);
    }

    private void clearSubscriptionMeta(android.content.SharedPreferences.Editor editor) {
        editor.remove(PREF_SUB_URL)
                .remove(PREF_SUB_USER)
                .remove(PREF_SUB_QUOTA)
                .remove(PREF_SUB_USED)
                .remove(PREF_SUB_EXPIRES)
                .remove(PREF_SUB_ACTIVE)
                .remove(PREF_SUB_MAX_DEVICES)
                .remove(PREF_SUB_STATUS)
                .remove(PREF_SUB_ERROR)
                .remove(PREF_SUB_LAST);
    }

    private void saveSetup() {
        String key = keyInput.getText().toString().trim();
        if (key.isEmpty()) {
            showSetupError("Вставьте ключ или ссылку подписки");
            return;
        }
        if (isSubscriptionUrl(key)) {
            saveSubscriptionSetup(key);
            return;
        }
        if (!key.startsWith("ATP1-")) {
            showSetupError("Нужен ключ ATP1-… или ссылка подписки https://…/sub/…");
            return;
        }
        try {
            JSONObject result = new JSONObject(
                    AtpNative.describe(key, carrierChoice, SELECTION_AUTO));
            if (!result.optBoolean("ok", false)) {
                showSetupError(result.optString("error", "Некорректный ключ подписки"));
                return;
            }
        } catch (Exception e) {
            showSetupError("Не удалось проверить ключ: " + e.getMessage());
            return;
        }
        subscriptionUrl = "";
        android.content.SharedPreferences.Editor editor = prefs.edit();
        editor.putString("key", key).putString("carrier", carrierChoice);
        clearSubscriptionMeta(editor);
        editor.apply();
        loadCatalog();
        if (VpnState.isActive()) {
            sendStopIntent();
        }
        VpnState.set("disconnected", -1, -1, "");
        showMain();
    }

    private void saveSubscriptionSetup(final String url) {
        if (subRefreshing) {
            return;
        }
        subRefreshing = true;
        lastSubAttemptMs = System.currentTimeMillis();
        setSaveBusy(true);
        setupError.setVisibility(View.GONE);
        new Thread(() -> {
            final String response = AtpNative.fetchSubscription(url);
            runOnUiThread(() -> {
                subRefreshing = false;
                setSaveBusy(false);
                try {
                    JSONObject obj = new JSONObject(response);
                    if (!obj.optBoolean("ok", false)) {
                        String error = obj.optString("error", "не удалось получить подписку");
                        prefs.edit().putString(PREF_SUB_ERROR, error).apply();
                        showSetupError("Не удалось получить подписку: " + error);
                        return;
                    }
                    String key = obj.optString("key", "");
                    if (key.isEmpty() || !key.startsWith("ATP1-")) {
                        showSetupError("Сервер подписки не вернул ключ");
                        return;
                    }
                    subscriptionUrl = url;
                    storeSubscriptionResult(url, obj);
                    loadCatalog();
                    if (VpnState.isActive()) {
                        sendStopIntent();
                    }
                    VpnState.set("disconnected", -1, -1, "");
                    showMain();
                    maybeAutoRefreshSubscription();
                } catch (Exception e) {
                    showSetupError("Не удалось разобрать ответ подписки: " + e.getMessage());
                }
            });
        }, "atp-sub-save").start();
    }

    private void storeSubscriptionResult(String url, JSONObject obj) {
        String key = obj.optString("key", "");
        JSONObject user = obj.optJSONObject("user");
        if (user == null) {
            user = new JSONObject();
        }
        long quota = user.isNull("quota_bytes") ? -1 : user.optLong("quota_bytes", -1);
        long used = user.optLong("used_bytes", 0);
        long expires = user.isNull("expires_at") ? -1 : user.optLong("expires_at", -1);
        int active = user.optInt("active_leases", 0);
        int maxDevices = user.optInt("max_devices", 0);
        String status = obj.optString("status", "active");
        prefs.edit()
                .putString("key", key)
                .putString("carrier", carrierChoice)
                .putString(PREF_SUB_URL, url)
                .putString(PREF_SUB_USER, user.optString("name", ""))
                .putLong(PREF_SUB_QUOTA, quota)
                .putLong(PREF_SUB_USED, used)
                .putLong(PREF_SUB_EXPIRES, expires)
                .putInt(PREF_SUB_ACTIVE, active)
                .putInt(PREF_SUB_MAX_DEVICES, maxDevices)
                .putString(PREF_SUB_STATUS, status)
                .putString(PREF_SUB_ERROR, "")
                .putLong(PREF_SUB_LAST, System.currentTimeMillis() / 1000L)
                .apply();
        metaUser = user.optString("name", "");
        metaQuotaBytes = quota;
        metaUsedBytes = used;
        metaExpiresAt = expires;
        metaMaxDevices = maxDevices;
    }

    private void refreshSubscription(final boolean manual) {
        if (subscriptionUrl.isEmpty() || subRefreshing) {
            return;
        }
        final String url = subscriptionUrl;
        subRefreshing = true;
        lastSubAttemptMs = System.currentTimeMillis();
        updateServerDialog();
        updateSubStatusView();
        new Thread(() -> {
            final String response = AtpNative.fetchSubscription(url);
            runOnUiThread(() -> {
                subRefreshing = false;
                try {
                    JSONObject obj = new JSONObject(response);
                    if (obj.optBoolean("ok", false) && !obj.optString("key", "").isEmpty()) {
                        storeSubscriptionResult(url, obj);
                        loadCatalog();
                        updateSubStatusView();
                        if (serverDialog != null && serverDialog.isShowing()) {
                            showServerDialog();
                        }
                        if (manual) {
                            String status = obj.optString("status", "active");
                            Toast.makeText(MainActivity.this,
                                    "active".equals(status) ? "Подписка обновлена"
                                            : "Подписка: " + subStatusLabel(status),
                                    Toast.LENGTH_SHORT).show();
                        }
                    } else {
                        String error = obj.optString("error", "не удалось обновить подписку");
                        prefs.edit().putString(PREF_SUB_ERROR, error).apply();
                        updateSubStatusView();
                        updateServerDialog();
                        if (manual) {
                            Toast.makeText(MainActivity.this,
                                    "Не удалось обновить: " + error, Toast.LENGTH_SHORT).show();
                        }
                    }
                } catch (Exception e) {
                    subRefreshing = false;
                    updateServerDialog();
                    if (manual) {
                        Toast.makeText(MainActivity.this,
                                "Не удалось обновить подписку", Toast.LENGTH_SHORT).show();
                    }
                }
            });
        }, "atp-sub-refresh").start();
    }

    private void maybeAutoRefreshSubscription() {
        if (subscriptionUrl.isEmpty() || subRefreshing) {
            return;
        }
        long now = System.currentTimeMillis();
        if (lastSubAttemptMs > 0 && now - lastSubAttemptMs < 60_000L) {
            return;
        }
        long last = prefs.getLong(PREF_SUB_LAST, 0) * 1000L;
        long interval = subIntervalMinutes * 60_000L;
        if (last == 0 || now - last >= interval) {
            refreshSubscription(false);
        }
    }

    private void beginConnect() {
        if (storedKey().isEmpty()) {
            showSetup(false);
            return;
        }
        toggle.setChecked(true);
        VpnState.set("connecting", -1, -1, "");
        updateUi();
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            sendStartIntent();
        }
    }

    private void sendStartIntent() {
        try {
            Intent intent = new Intent(this, AtpVpnService.class);
            intent.setAction(AtpVpnService.ACTION_START);
            startForegroundService(intent);
        } catch (Exception e) {
            VpnState.set("error", -1, -1, "Не удалось запустить VPN: " + e.getMessage());
            updateUi();
        }
    }

    private void sendStopIntent() {
        try {
            Intent intent = new Intent(this, AtpVpnService.class);
            intent.setAction(AtpVpnService.ACTION_STOP);
            startService(intent);
        } catch (Exception e) {
            stopService(new Intent(this, AtpVpnService.class));
            VpnState.set("disconnected", -1, -1, "");
            updateUi();
        }
    }

    private void stopVpn() {
        toggle.setChecked(false);
        sendStopIntent();
    }

    private void requestPing() {
        if (!"connected".equals(VpnState.state) || VpnState.pingPending) {
            return;
        }
        VpnState.pingPending = true;
        AtpNative.requestPing();
        pingView.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        updateUi();
    }

    // -----------------------------------------------------------------------
    // Server picker
    // -----------------------------------------------------------------------

    private void showServerDialog() {
        if (storedKey().isEmpty()) {
            showSetup(false);
            return;
        }
        loadCatalog();
        dismissServerDialog();
        serverRowsList.clear();
        serverPings.clear();
        serverPingsPending = false;

        final Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        FrameLayout root = new FrameLayout(this);
        root.setPadding(dp(14), dp(14), dp(14), dp(22));

        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(rounded(COLOR_PANEL, 22, COLOR_FIELD_STROKE));
        panel.setPadding(dp(14), dp(12), dp(14), dp(14));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        String titleText = "Сервер";
        if (serverNames.length > 1) {
            titleText = "Сервер · " + serverNames.length;
        }
        title.setText(titleText);
        title.setTextColor(COLOR_SECONDARY);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        title.setTypeface(medium());
        title.setPadding(dp(6), dp(4), 0, dp(4));
        header.addView(title, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        refreshSubButton = new TextView(this);
        refreshSubButton.setText("Обновить");
        refreshSubButton.setTextColor(COLOR_ACCENT);
        refreshSubButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        refreshSubButton.setTypeface(medium());
        refreshSubButton.setPadding(dp(6), dp(8), dp(6), dp(8));
        refreshSubButton.setBackgroundResource(rippleBackground());
        refreshSubButton.setClickable(true);
        refreshSubButton.setFocusable(true);
        refreshSubButton.setVisibility(subscriptionUrl.isEmpty() ? View.GONE : View.VISIBLE);
        refreshSubButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            refreshSubscription(true);
        });
        header.addView(refreshSubButton, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        pingAllButton = new TextView(this);
        pingAllButton.setText("Пропинговать все");
        pingAllButton.setTextColor(COLOR_ACCENT);
        pingAllButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        pingAllButton.setTypeface(medium());
        pingAllButton.setPadding(dp(10), dp(8), dp(10), dp(8));
        pingAllButton.setBackgroundResource(rippleBackground());
        pingAllButton.setClickable(true);
        pingAllButton.setFocusable(true);
        pingAllButton.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            triggerPingAll();
        });
        header.addView(pingAllButton, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        panel.addView(header, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        ScrollView scroll = new ScrollView(this);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout rows = new LinearLayout(this);
        rows.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(rows, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        addServerRow(rows, "Авто", SELECTION_AUTO, true);
        for (String name : serverNames) {
            addServerRow(rows, name, name, false);
        }
        int maxHeight = Math.round(getResources().getDisplayMetrics().heightPixels * 0.52f);
        int estimated = dp(54) * (serverNames.length + 1);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                estimated > maxHeight ? maxHeight : LinearLayout.LayoutParams.WRAP_CONTENT);
        scrollParams.topMargin = dp(4);
        panel.addView(scroll, scrollParams);

        root.addView(panel, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        dialog.setContentView(root);

        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(0x00000000));
            WindowManager.LayoutParams params = window.getAttributes();
            params.width = WindowManager.LayoutParams.MATCH_PARENT;
            params.height = WindowManager.LayoutParams.WRAP_CONTENT;
            params.gravity = Gravity.BOTTOM;
            params.dimAmount = 0.6f;
            window.setAttributes(params);
            window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
        }
        dialog.setOnDismissListener(d -> {
            if (serverDialog == dialog) {
                serverDialog = null;
                pingAllButton = null;
                refreshSubButton = null;
                serverRowsList.clear();
            }
        });
        serverDialog = dialog;
        dialog.show();
        updateServerDialog();
        triggerPingAll();
    }

    private void addServerRow(LinearLayout parent, String label, String value, boolean isAuto) {
        ServerRow row = new ServerRow();
        row.value = value;
        row.isAuto = isAuto;

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setGravity(Gravity.CENTER_VERTICAL);
        root.setPadding(dp(12), dp(11), dp(10), dp(11));
        root.setClickable(true);
        root.setFocusable(true);
        root.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            selectServer(value);
        });
        row.root = root;

        TextView name = new TextView(this);
        name.setText(label);
        name.setTextColor(COLOR_TEXT_SOFT);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        name.setMaxLines(1);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        row.name = name;
        root.addView(name, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView ping = new TextView(this);
        ping.setTextColor(COLOR_SECONDARY);
        ping.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        ping.setTypeface(Typeface.MONOSPACE);
        ping.setGravity(Gravity.END);
        ping.setPadding(dp(8), 0, dp(8), 0);
        row.ping = ping;
        root.addView(ping, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        TextView check = new TextView(this);
        check.setTextColor(COLOR_ACCENT);
        check.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        check.setTypeface(medium());
        check.setGravity(Gravity.CENTER);
        row.check = check;
        root.addView(check, new LinearLayout.LayoutParams(dp(22), dp(26)));

        parent.addView(root, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        serverRowsList.add(row);
    }

    private void triggerPingAll() {
        if (storedKey().isEmpty()) {
            return;
        }
        try {
            JSONObject result = new JSONObject(
                    AtpNative.startPingAll(storedKey(), storedCarrier()));
            if (result.optBoolean("ok", false)) {
                serverPingsPending = true;
                serverPings.clear();
                updateServerDialog();
            }
        } catch (Exception ignored) {
        }
    }

    private void updateServerDialog() {
        if (serverDialog == null || !serverDialog.isShowing()) {
            return;
        }
        Map<String, PingInfo> pings = new HashMap<>();
        boolean pending = false;
        try {
            JSONObject snapshot = new JSONObject(AtpNative.pingsJson());
            pending = snapshot.optBoolean("pending", false);
            JSONArray results = snapshot.optJSONArray("results");
            if (results != null) {
                for (int i = 0; i < results.length(); i++) {
                    JSONObject item = results.optJSONObject(i);
                    if (item == null) {
                        continue;
                    }
                    PingInfo info = new PingInfo();
                    info.done = item.optBoolean("done", false);
                    info.rttMs = item.isNull("rtt_ms") ? -1 : item.optDouble("rtt_ms", -1);
                    info.error = item.isNull("error") ? "" : item.optString("error", "");
                    pings.put(item.optString("name", ""), info);
                }
            }
        } catch (Exception ignored) {
        }
        serverPings.clear();
        serverPings.putAll(pings);
        serverPingsPending = pending;

        String selection = storedServer();
        for (ServerRow row : serverRowsList) {
            boolean selected = row.isAuto ? isAutoSelection(selection) : row.value.equals(selection);
            if (!row.selectionInitialized || row.selected != selected) {
                row.selectionInitialized = true;
                row.selected = selected;
                row.name.setTextColor(selected ? COLOR_TEXT : COLOR_TEXT_SOFT);
                row.name.setTypeface(selected ? medium() : regular());
                setTextIfChanged(row.check, selected ? "✓" : "");
                if (selected) {
                    row.root.setBackground(rounded(COLOR_ROW_SELECTED, 12));
                } else {
                    row.root.setBackground(null);
                }
            }
            if (row.isAuto) {
                if (row.ping.getVisibility() != View.GONE) {
                    row.ping.setVisibility(View.GONE);
                }
            } else {
                if (row.ping.getVisibility() != View.VISIBLE) {
                    row.ping.setVisibility(View.VISIBLE);
                }
                PingInfo info = pings.get(row.value);
                String text;
                if (info == null || !info.done) {
                    text = pending ? "…" : "—";
                } else if (info.rttMs > 0) {
                    text = String.format(Locale.US, "%.0f мс", info.rttMs);
                } else {
                    text = "—";
                }
                setTextIfChanged(row.ping, text);
            }
        }
        if (pingAllButton != null) {
            setTextIfChanged(pingAllButton, pending ? "Пинг…" : "Пропинговать все");
            if (pingAllButton.isEnabled() == pending) {
                pingAllButton.setEnabled(!pending);
                pingAllButton.setAlpha(pending ? 0.55f : 1f);
            }
        }
        if (refreshSubButton != null) {
            int visibility = subscriptionUrl.isEmpty() ? View.GONE : View.VISIBLE;
            if (refreshSubButton.getVisibility() != visibility) {
                refreshSubButton.setVisibility(visibility);
            }
            setTextIfChanged(refreshSubButton, subRefreshing ? "…" : "Обновить");
            if (refreshSubButton.isEnabled() == subRefreshing) {
                refreshSubButton.setEnabled(!subRefreshing);
                refreshSubButton.setAlpha(subRefreshing ? 0.55f : 1f);
            }
        }
    }

    private void setTextIfChanged(TextView view, CharSequence text) {
        if (view == null) {
            return;
        }
        CharSequence current = view.getText();
        if (current == null || !current.toString().contentEquals(text)) {
            view.setText(text);
        }
    }

    private void dismissServerDialog() {
        if (serverDialog != null) {
            try {
                serverDialog.dismiss();
            } catch (Exception ignored) {
            }
            serverDialog = null;
        }
        pingAllButton = null;
        refreshSubButton = null;
        serverRowsList.clear();
    }

    private void selectServer(String value) {
        prefs.edit().putString(PREF_SERVER, value).apply();
        boolean wasActive = VpnState.isActive();
        dismissServerDialog();
        updateUi();
        if (wasActive) {
            reconnectToSelectedServer();
        }
    }

    /** Stop the current VPN session and connect again using the newly selected server. */
    private void reconnectToSelectedServer() {
        sendStopIntent();
        final int[] attempts = {0};
        Runnable wait = new Runnable() {
            @Override
            public void run() {
                if (VpnState.isActive() && attempts[0] < 30) {
                    attempts[0]++;
                    handler.postDelayed(this, 120);
                    return;
                }
                if (!VpnState.isActive() && !storedKey().isEmpty()) {
                    beginConnect();
                }
            }
        };
        handler.postDelayed(wait, 150);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                sendStartIntent();
            } else {
                VpnState.set("disconnected", -1, -1, "");
                updateUi();
            }
        } else if (requestCode == REQ_QR && resultCode == RESULT_OK && data != null) {
            String text = data.getStringExtra(QrScannerActivity.EXTRA_TEXT);
            if (text != null && !text.trim().isEmpty()) {
                keyInput.setText(text.trim());
                keyInput.setSelection(0);
                setupError.setVisibility(View.GONE);
                keyInput.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (serverDialog != null && serverDialog.isShowing()) {
            dismissServerDialog();
            return;
        }
        if (setupScreen.getVisibility() == View.VISIBLE && editingSetup) {
            showMain();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.removeCallbacks(uiTick);
        handler.post(uiTick);
        maybeAutoRefreshSubscription();
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(uiTick);
    }

    private void updateUi() {
        if (mainScreen.getVisibility() != View.VISIBLE) {
            return;
        }
        serverView.setText(currentServerLabel() + "  ▾");
        String state = VpnState.state;
        boolean active = VpnState.isActive();
        if (toggle.isChecked() != active) {
            toggle.setChecked(active);
        }
        if ("connected".equals(state)) {
            statusView.setText("Подключено");
            pingView.setVisibility(View.VISIBLE);
            if (VpnState.pingPending) {
                pingView.setText("Пинг…");
            } else if (VpnState.rttMs > 0) {
                pingView.setText(String.format(Locale.US, "Пинг %.0f мс", VpnState.rttMs));
            } else {
                pingView.setText("Пинг — нажми");
            }
            errorView.setVisibility(View.GONE);
        } else if ("connecting".equals(state)) {
            String message = VpnState.message;
            if (message != null && message.contains("Выбор сервера")) {
                statusView.setText("Выбор сервера…");
            } else if (message != null && !message.isEmpty() && !"connecting".equals(message)) {
                statusView.setText("Переподключение…");
            } else {
                statusView.setText("Подключение…");
            }
            pingView.setVisibility(View.GONE);
            errorView.setVisibility(View.GONE);
        } else if ("error".equals(state)) {
            statusView.setText("Ошибка");
            pingView.setVisibility(View.GONE);
            String message = VpnState.message;
            errorView.setText(message == null || message.isEmpty() ? "Не удалось подключиться" : message);
            errorView.setVisibility(View.VISIBLE);
        } else {
            statusView.setText("Отключено");
            pingView.setVisibility(View.GONE);
            errorView.setVisibility(View.GONE);
        }
        updateServerDialog();
    }
}

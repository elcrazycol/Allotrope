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

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;
    private static final int REQ_QR = 1002;

    private static final String SELECTION_AUTO = "__auto__";
    private static final String PREF_SERVER = "server";
    private static final String PREF_SHOW_USER = "show_user";
    private static final String PREF_SHOW_QUOTA = "show_quota";
    private static final String PREF_SHOW_EXPIRES = "show_expires";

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
    private TextView setupError;
    private TextView cancelButton;

    private String carrierChoice = "";
    private boolean editingSetup = false;

    // Server catalog + picker state.
    private String[] serverNames = new String[0];
    private String subscriptionName = "";
    private String metaUser = "";
    private long metaQuotaBytes = -1;
    private long metaExpiresAt = -1;
    private int metaMaxDevices = 0;
    private Dialog serverDialog;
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
        LinearLayout root;
        TextView name;
        TextView ping;
        TextView check;
    }

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            updateUi();
            handler.postDelayed(this, 200);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("atp", MODE_PRIVATE);
        handler = new Handler(Looper.getMainLooper());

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
        keyLabel.setText("Ключ подписки");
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
        keyInput.setHint("ATP1-…");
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
            parts.add(metaQuotaBytes >= 0 ? "лимит " + formatBytes(metaQuotaBytes) : "без лимита");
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
        String key = storedKey();
        if (key.isEmpty()) {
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
        String key = storedKey();
        keyInput.setText(key);
        keyInput.setSelection(0);
        selectProtocol(storedCarrier());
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

    private void saveSetup() {
        String key = keyInput.getText().toString().trim();
        if (key.isEmpty()) {
            showSetupError("Вставьте ключ подписки");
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
        prefs.edit()
                .putString("key", key)
                .putString("carrier", carrierChoice)
                .apply();
        loadCatalog();
        if (VpnState.isActive()) {
            sendStopIntent();
        }
        VpnState.set("disconnected", -1, -1, "");
        showMain();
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
            row.name.setTextColor(selected ? COLOR_TEXT : COLOR_TEXT_SOFT);
            row.name.setTypeface(selected ? medium() : regular());
            row.check.setText(selected ? "✓" : "");
            if (selected) {
                row.root.setBackground(rounded(COLOR_ROW_SELECTED, 12));
            } else {
                row.root.setBackground(null);
            }
            if (row.isAuto) {
                row.ping.setVisibility(View.GONE);
            } else {
                row.ping.setVisibility(View.VISIBLE);
                PingInfo info = pings.get(row.value);
                String text;
                if (info == null || !info.done) {
                    text = pending ? "…" : "—";
                } else if (info.rttMs > 0) {
                    text = String.format(Locale.US, "%.0f мс", info.rttMs);
                } else {
                    text = "—";
                }
                row.ping.setText(text);
            }
        }
        if (pingAllButton != null) {
            pingAllButton.setText(pending ? "Пинг…" : "Пропинговать все");
            pingAllButton.setEnabled(!pending);
            pingAllButton.setAlpha(pending ? 0.55f : 1f);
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
